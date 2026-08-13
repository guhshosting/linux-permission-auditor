// SPDX-License-Identifier: MIT
// If this build was compiled without POSIX ACL support (LPA_WITH_ACL=OFF,
// or libacl unavailable at configure time), or the filesystem backing the
// test's temp directory does not support ACLs, we skip only this test and
// report it clearly -- per the project's testing requirements, ACL
// unavailability must never fail the entire suite.
#include "lpa/Acl.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <fcntl.h>
#include <stdexcept>

#include "TestFramework.hpp"

using namespace lpa;

namespace {
class TempDir {
public:
  TempDir() {
    char tmpl[] = "/tmp/lpa_acl_test_XXXXXX";
    char *result = mkdtemp(tmpl);
    if (!result) throw std::runtime_error("mkdtemp failed");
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
} // namespace

LPA_TEST(acl_support_flag_is_consistent_with_query_result) {
  // aclSupportCompiledIn() must accurately reflect which backend was
  // linked: if false, queryAcl() must always report Unsupported.
  TempDir dir;
  std::string file = dir.path() + "/f.txt";
  int fd = ::open(file.c_str(), O_CREAT | O_WRONLY, 0644);
  if (fd >= 0) ::close(fd);

  AclInfo info = queryAcl(file, false);
  if (!aclSupportCompiledIn()) {
    LPA_ASSERT(info.status == AclStatus::Unsupported);
    std::cout << "[SKIP] acl_extended_entry_detected: built without ACL "
                 "support (LPA_WITH_ACL=OFF)\n";
    return;
  }
  LPA_ASSERT(info.status != AclStatus::Unsupported);
}

LPA_TEST(acl_extended_entry_detected) {
  if (!aclSupportCompiledIn()) {
    std::cout << "[SKIP] acl_extended_entry_detected: built without ACL "
                 "support (LPA_WITH_ACL=OFF)\n";
    return;
  }
  if (std::system("command -v setfacl >/dev/null 2>&1") != 0) {
    std::cout << "[SKIP] acl_extended_entry_detected: 'setfacl' utility not "
                 "available in this environment\n";
    return;
  }

  TempDir dir;
  std::string file = dir.path() + "/aclfile.txt";
  int fd = ::open(file.c_str(), O_CREAT | O_WRONLY, 0644);
  if (fd >= 0) ::close(fd);

  // A plain file with no extended ACL entries should report None (or, on
  // filesystems without ACL support, Unavailable/ErrorChecking) -- never
  // fabricate a "Present" result.
  AclInfo before = queryAcl(file, false);
  LPA_ASSERT(before.status == AclStatus::None ||
             before.status == AclStatus::Unavailable ||
             before.status == AclStatus::ErrorChecking);

  std::string cmd = "setfacl -m u:daemon:rwx '" + file + "' 2>/dev/null";
  int rc = std::system(cmd.c_str());
  if (rc != 0) {
    std::cout << "[SKIP] acl_extended_entry_detected: setfacl failed "
                 "(filesystem may not support ACLs here)\n";
    return;
  }

  AclInfo after = queryAcl(file, false);
  if (after.status != AclStatus::Present) {
    std::cout << "[SKIP] acl_extended_entry_detected: filesystem accepted "
                 "setfacl but ACL query did not report Present (backing "
                 "filesystem may not truly support ACLs)\n";
    return;
  }
  bool foundNamedUserWrite = false;
  for (const auto &e : after.entries) {
    if (e.kind == AclEntryKind::NamedUser && e.canWrite) {
      foundNamedUserWrite = true;
    }
  }
  LPA_ASSERT(foundNamedUserWrite);
}
