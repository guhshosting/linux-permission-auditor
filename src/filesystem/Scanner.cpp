// SPDX-License-Identifier: MIT
#include "lpa/Scanner.hpp"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "lpa/Mode.hpp"

namespace lpa {

namespace {
// Defends against pathological depth (e.g. a maliciously deep directory
// tree) causing unbounded recursion / stack growth. Real filesystems never
// approach this in practice.
constexpr int kMaxDepth = 4096;

std::string joinPath(const std::string &parent, const std::string &name) {
  if (parent == "/") {
    return "/" + name;
  }
  return parent + "/" + name;
}
} // namespace

Scanner::Scanner(ScanOptions options)
    : options_(std::move(options)), mounts_(MountTable::load()) {}

unsigned long long Scanner::inodeKey(dev_t dev, ino_t ino) {
  // Combine device and inode into a single 64-bit key. Collisions across
  // wildly different devices are astronomically unlikely for cycle
  // detection purposes and even a false-positive "cycle" merely stops one
  // redundant symlink descent rather than corrupting results.
  return (static_cast<unsigned long long>(dev) << 32) ^
         static_cast<unsigned long long>(ino);
}

FileRecord Scanner::buildRecord(const std::string &path, const struct stat &st,
                                 bool isSymlinkItself) {
  FileRecord rec;
  rec.path = path;
  rec.type = isSymlinkItself ? FileType::Symlink : fileTypeFromMode(st.st_mode);
  rec.mode = st.st_mode;
  rec.uid = st.st_uid;
  rec.gid = st.st_gid;
  rec.size = st.st_size;
  rec.dev = st.st_dev;
  rec.ino = st.st_ino;
  rec.nlink = st.st_nlink;
  rec.suid = hasSuid(st.st_mode);
  rec.sgid = hasSgid(st.st_mode);
  rec.sticky = hasSticky(st.st_mode);
  rec.userName = ownership_.resolveUser(st.st_uid);
  rec.groupName = ownership_.resolveGroup(st.st_gid);

  if (rec.type == FileType::Symlink) {
    std::vector<char> buf(4096);
    ssize_t n = readlink(path.c_str(), buf.data(), buf.size() - 1);
    if (n >= 0) {
      buf[static_cast<size_t>(n)] = '\0';
      rec.symlinkTarget = std::string(buf.data());
    }
    struct stat targetSt{};
    if (stat(path.c_str(), &targetSt) != 0) {
      rec.symlinkBroken = true;
    }
  }

  if (options_.collectAcl &&
      (rec.type == FileType::Regular || rec.type == FileType::Directory)) {
    rec.acl = queryAcl(path, rec.type == FileType::Directory);
  }

  return rec;
}

void Scanner::walk(const std::string &path, int depth,
                    const RecordCallback &onRecord, const ErrorCallback &onError,
                    const VerboseCallback &onVerbose) {
  if (depth > kMaxDepth) {
    ScanError err{path, 0, "maximum traversal depth exceeded"};
    onError(err);
    return;
  }

  if (options_.exclusions.isExcluded(path)) {
    stats_.excludedPaths++;
    return;
  }

  struct stat st{};
  if (lstat(path.c_str(), &st) != 0) {
    stats_.permissionErrors++;
    ScanError err{path, errno, std::strerror(errno)};
    onError(err);
    return;
  }

  const bool isSymlink = S_ISLNK(st.st_mode);
  FileRecord rec = buildRecord(path, st, isSymlink);

  if (depth == 0) {
    rootDevice_ = st.st_dev;
  }

  bool descend = false;
  bool isDirectoryForTraversal = false;

  if (isSymlink) {
    stats_.symlinksScanned++;
    if (options_.followSymlinks) {
      struct stat targetSt{};
      if (stat(path.c_str(), &targetSt) == 0 && S_ISDIR(targetSt.st_mode)) {
        unsigned long long key = inodeKey(targetSt.st_dev, targetSt.st_ino);
        if (visitedInodes_.count(key) != 0) {
          rec.symlinkIsCycle = true;
          if (onVerbose) {
            onVerbose("Symlink cycle detected, not descending: " + path);
          }
        } else {
          visitedInodes_.insert(key);
          descend = true;
          isDirectoryForTraversal = true;
          // Use the resolved target's device for mount-boundary checks.
          st = targetSt;
        }
      }
    }
  } else if (S_ISDIR(st.st_mode)) {
    stats_.directoriesScanned++;
    isDirectoryForTraversal = true;
    descend = true;

    unsigned long long key = inodeKey(st.st_dev, st.st_ino);
    if (!visitedInodes_.insert(key).second) {
      // Already visited this exact directory inode (can happen via bind
      // mounts / hardlinked directories on unusual filesystems); skip to
      // avoid double counting or looping.
      descend = false;
    }
  } else {
    stats_.filesScanned++;
  }

  if (isDirectoryForTraversal && depth > 0 && !options_.crossFilesystem &&
      st.st_dev != rootDevice_) {
    rec.isMountBoundary = true;
    if (auto mp = mounts_.findByDevice(st.st_dev)) {
      rec.mountFsType = mp->fsType;
    }
    stats_.mountBoundariesSkipped++;
    descend = false;
    if (onVerbose) {
      onVerbose("Skipping mount point (separate filesystem, use "
                "--cross-filesystem to include): " +
                path);
    }
  }

  onRecord(rec);

  if (!descend) {
    return;
  }

  DIR *dir = opendir(path.c_str());
  if (dir == nullptr) {
    stats_.permissionErrors++;
    ScanError err{path, errno, std::strerror(errno)};
    onError(err);
    return;
  }

  // readdir() does not reset errno on success, and any syscall performed
  // while processing an entry (ACL queries, nested lstat calls, etc.) can
  // clobber errno before we get back around to the next readdir() call.
  // To reliably detect a real readdir() failure we must reset errno
  // immediately before each call and inspect it immediately after, with
  // no other syscalls in between.
  for (;;) {
    errno = 0;
    struct dirent *const entry = readdir(dir);
    if (entry == nullptr) {
      if (errno != 0) {
        stats_.permissionErrors++;
        ScanError err{path, errno, std::strerror(errno)};
        onError(err);
      }
      break;
    }
    const std::string name = entry->d_name;
    if (name == "." || name == "..") {
      continue;
    }
    walk(joinPath(path, name), depth + 1, onRecord, onError, onVerbose);
  }
  closedir(dir);
}

ScanStats Scanner::run(const std::string &rootPath,
                        const RecordCallback &onRecord,
                        const ErrorCallback &onError,
                        const VerboseCallback &onVerbose) {
  stats_ = ScanStats{};
  visitedInodes_.clear();
  walk(rootPath, 0, onRecord, onError, onVerbose);
  return stats_;
}

} // namespace lpa
