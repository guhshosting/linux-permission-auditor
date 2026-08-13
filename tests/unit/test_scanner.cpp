// SPDX-License-Identifier: MIT
// Scanner tests use controlled temporary filesystem fixtures (created with
// mkdtemp under the system temp directory) rather than the developer's
// real filesystem, per the project's testing requirements.
#include "lpa/Scanner.hpp"

#include "lpa/Mode.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>

#include "TestFramework.hpp"

using namespace lpa;

namespace {

class TempDir {
public:
  TempDir() {
    char tmpl[] = "/tmp/lpa_unittest_XXXXXX";
    char *result = mkdtemp(tmpl);
    if (!result) {
      throw std::runtime_error("mkdtemp failed");
    }
    path_ = result;
  }
  ~TempDir() {
    std::string cmd = "rm -rf '" + path_ + "'";
    if (std::system(cmd.c_str()) != 0) {
      // Best-effort cleanup; nothing sensible to do in a destructor if it
      // fails, but check the result explicitly to satisfy warn_unused_result.
    }
  }
  const std::string &path() const { return path_; }

private:
  std::string path_;
};

void makeFile(const std::string &path, mode_t mode) {
  int fd = ::open(path.c_str(), O_CREAT | O_WRONLY, 0600);
  if (fd < 0) throw std::runtime_error("open failed for " + path);
  ::close(fd);
  if (chmod(path.c_str(), mode) != 0) {
    throw std::runtime_error("chmod failed for " + path);
  }
}

void makeDir(const std::string &path, mode_t mode) {
  if (mkdir(path.c_str(), mode) != 0) {
    throw std::runtime_error("mkdir failed for " + path);
  }
  if (chmod(path.c_str(), mode) != 0) {
    throw std::runtime_error("chmod failed for " + path);
  }
}

struct ScanRun {
  ScanStats stats;
  std::vector<FileRecord> records;
  std::vector<ScanError> errors;
};

ScanRun runScan(const std::string &root, ScanOptions opts = {}) {
  Scanner scanner(opts);
  ScanRun run;
  run.stats = scanner.run(
      root, [&](const FileRecord &r) { run.records.push_back(r); },
      [&](const ScanError &e) { run.errors.push_back(e); });
  return run;
}

const FileRecord *findByPath(const ScanRun &run, const std::string &path) {
  for (const auto &r : run.records) {
    if (r.path == path) return &r;
  }
  return nullptr;
}

} // namespace

LPA_TEST(scanner_finds_regular_files_and_dirs) {
  TempDir dir;
  makeFile(dir.path() + "/a.txt", 0644);
  makeDir(dir.path() + "/sub", 0755);
  makeFile(dir.path() + "/sub/b.txt", 0600);

  auto run = runScan(dir.path());
  LPA_ASSERT(findByPath(run, dir.path() + "/a.txt") != nullptr);
  LPA_ASSERT(findByPath(run, dir.path() + "/sub") != nullptr);
  LPA_ASSERT(findByPath(run, dir.path() + "/sub/b.txt") != nullptr);
  LPA_ASSERT_EQ(run.stats.filesScanned, 2ull);
}

LPA_TEST(scanner_reports_suid_sgid_sticky_bits) {
  TempDir dir;
  makeFile(dir.path() + "/suidfile", 04755);
  makeFile(dir.path() + "/sgidfile", 02755);
  makeDir(dir.path() + "/stickydir", 01777);

  auto run = runScan(dir.path());
  auto *suid = findByPath(run, dir.path() + "/suidfile");
  auto *sgid = findByPath(run, dir.path() + "/sgidfile");
  auto *sticky = findByPath(run, dir.path() + "/stickydir");
  LPA_ASSERT(suid && suid->suid);
  LPA_ASSERT(sgid && sgid->sgid);
  LPA_ASSERT(sticky && sticky->sticky);
}

LPA_TEST(scanner_detects_world_writable) {
  TempDir dir;
  makeFile(dir.path() + "/worldwritable", 0666);
  makeDir(dir.path() + "/wwdir", 0777);

  auto run = runScan(dir.path());
  auto *f = findByPath(run, dir.path() + "/worldwritable");
  auto *d = findByPath(run, dir.path() + "/wwdir");
  LPA_ASSERT(f && isWorldWritable(f->mode));
  LPA_ASSERT(d && isWorldWritable(d->mode));
}

LPA_TEST(scanner_symlink_not_followed_by_default) {
  TempDir dir;
  makeDir(dir.path() + "/target", 0755);
  makeFile(dir.path() + "/target/inside.txt", 0644);
  std::string link = dir.path() + "/link";
  if (symlink((dir.path() + "/target").c_str(), link.c_str()) != 0) {
    throw std::runtime_error("symlink failed");
  }

  auto run = runScan(dir.path());
  auto *l = findByPath(run, link);
  LPA_ASSERT(l != nullptr);
  LPA_ASSERT(l->type == FileType::Symlink);
  // Because symlinks are not followed by default, the file inside the
  // symlinked target directory must NOT appear via the link path.
  LPA_ASSERT(findByPath(run, link + "/inside.txt") == nullptr);
}

LPA_TEST(scanner_broken_symlink_flagged) {
  TempDir dir;
  std::string link = dir.path() + "/broken";
  if (symlink((dir.path() + "/does-not-exist").c_str(), link.c_str()) != 0) {
    throw std::runtime_error("symlink failed");
  }
  auto run = runScan(dir.path());
  auto *l = findByPath(run, link);
  LPA_ASSERT(l != nullptr);
  LPA_ASSERT(l->symlinkBroken);
}

LPA_TEST(scanner_follow_symlinks_with_cycle_protection) {
  TempDir dir;
  makeDir(dir.path() + "/a", 0755);
  std::string loopLink = dir.path() + "/a/loop";
  if (symlink((dir.path() + "/a").c_str(), loopLink.c_str()) != 0) {
    throw std::runtime_error("symlink failed");
  }

  ScanOptions opts;
  opts.followSymlinks = true;
  // Must terminate (not hang) and must not crash/infinite-loop.
  auto run = runScan(dir.path(), opts);
  auto *l = findByPath(run, loopLink);
  LPA_ASSERT(l != nullptr);
  LPA_ASSERT(l->symlinkIsCycle);
}

LPA_TEST(scanner_permission_denied_dir_reported_not_fatal) {
  TempDir dir;
  makeDir(dir.path() + "/secret", 0000);
  makeFile(dir.path() + "/visible.txt", 0644);

  auto run = runScan(dir.path());
  // The scan must still see the sibling file...
  LPA_ASSERT(findByPath(run, dir.path() + "/visible.txt") != nullptr);
  // ...and report (not silently swallow, not crash on) the denied dir.
  bool foundError = false;
  for (const auto &e : run.errors) {
    if (e.path == dir.path() + "/secret") foundError = true;
  }
  LPA_ASSERT(foundError);

  // Restore permissions so TempDir's rm -rf can clean up (running as a
  // non-root test user, an unreadable+unexecutable dir may otherwise
  // block cleanup of its contents -- there are none here, but be safe).
  chmod((dir.path() + "/secret").c_str(), 0700);
}

LPA_TEST(scanner_exclude_option_skips_subtree) {
  TempDir dir;
  makeDir(dir.path() + "/excluded", 0755);
  makeFile(dir.path() + "/excluded/hidden.txt", 0644);
  makeFile(dir.path() + "/kept.txt", 0644);

  ScanOptions opts;
  opts.exclusions.add(dir.path() + "/excluded");
  auto run = runScan(dir.path(), opts);
  LPA_ASSERT(findByPath(run, dir.path() + "/kept.txt") != nullptr);
  LPA_ASSERT(findByPath(run, dir.path() + "/excluded/hidden.txt") == nullptr);
  LPA_ASSERT(run.stats.excludedPaths >= 1ull);
}

LPA_TEST(scanner_unknown_uid_gid_via_chown) {
  TempDir dir;
  std::string path = dir.path() + "/orphan.txt";
  makeFile(path, 0644);
  // Only root can chown to an arbitrary uid; if this test process is not
  // root, skip gracefully rather than failing the whole suite.
  if (chown(path.c_str(), 999999, 999999) != 0) {
    std::cout << "[SKIP] scanner_unknown_uid_gid_via_chown: chown requires "
                 "root privileges in this environment\n";
    return;
  }
  auto run = runScan(dir.path());
  auto *f = findByPath(run, path);
  LPA_ASSERT(f != nullptr);
  LPA_ASSERT_EQ(f->uid, static_cast<uid_t>(999999));
  LPA_ASSERT(!f->userName.has_value());
  LPA_ASSERT(!f->groupName.has_value());
}
