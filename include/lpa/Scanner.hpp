// SPDX-License-Identifier: MIT
// Filesystem traversal engine.
//
// Design notes (see docs/ARCHITECTURE.md for the full rationale):
//  * Uses lstat() (never stat()) as the default metadata source so
//    symlinks are reported as themselves, not resolved.
//  * Traversal never follows symlinks unless --follow-symlinks is given;
//    when it is, a visited (dev,ino) set provides cycle protection.
//  * Mount boundaries are detected by comparing each directory's st_dev to
//    the device of the scan root (equivalent to find(1)'s -xdev), and
//    annotated with human-readable mount point/fstype via MountTable.
//  * Permission-denied directories are reported through the error
//    callback and skipped -- they never abort the overall scan.
//  * Results are streamed via callback rather than accumulated into one
//    big vector, keeping memory usage bounded on multi-million-file trees.
#pragma once

#include <functional>
#include <string>
#include <unordered_set>
#include <vector>

#include "lpa/Exclusions.hpp"
#include "lpa/FileRecord.hpp"
#include "lpa/MountTable.hpp"
#include "lpa/Ownership.hpp"

namespace lpa {

struct ScanOptions {
  bool followSymlinks = false;
  bool crossFilesystem = false;
  bool collectAcl = true;
  ExclusionSet exclusions;
};

struct ScanStats {
  unsigned long long filesScanned = 0;
  unsigned long long directoriesScanned = 0;
  unsigned long long symlinksScanned = 0;
  unsigned long long otherScanned = 0;
  unsigned long long permissionErrors = 0;
  unsigned long long mountBoundariesSkipped = 0;
  unsigned long long excludedPaths = 0;
};

struct ScanError {
  std::string path;
  int errnoValue = 0;
  std::string message;
};

class Scanner {
public:
  explicit Scanner(ScanOptions options);

  using RecordCallback = std::function<void(const FileRecord &)>;
  using ErrorCallback = std::function<void(const ScanError &)>;
  using VerboseCallback = std::function<void(const std::string &)>;

  // Walks `rootPath` depth-first, invoking onRecord for every non-excluded
  // entry encountered (including rootPath itself) and onError for any
  // path that could not be inspected. Returns aggregate statistics.
  ScanStats run(const std::string &rootPath, const RecordCallback &onRecord,
                const ErrorCallback &onError,
                const VerboseCallback &onVerbose = {});

private:
  ScanOptions options_;
  MountTable mounts_;
  OwnershipResolver ownership_;
  ScanStats stats_;
  dev_t rootDevice_ = 0;
  // (dev, ino) pairs already visited while following symlinks, to prevent
  // infinite loops on symlink cycles.
  std::unordered_set<unsigned long long> visitedInodes_;

  void walk(const std::string &path, int depth, const RecordCallback &onRecord,
            const ErrorCallback &onError, const VerboseCallback &onVerbose);

  FileRecord buildRecord(const std::string &path, const struct stat &st,
                          bool isSymlinkItself);
  static unsigned long long inodeKey(dev_t dev, ino_t ino);
};

} // namespace lpa
