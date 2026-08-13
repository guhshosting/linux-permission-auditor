// SPDX-License-Identifier: MIT
#include "lpa/Analyzer.hpp"

#include "lpa/Mode.hpp"
#include "TestFramework.hpp"

using namespace lpa;

namespace {

FileRecord makeRecord(std::string path, FileType type, mode_t perm, uid_t uid,
                       gid_t gid) {
  FileRecord rec;
  rec.path = std::move(path);
  rec.type = type;
  rec.mode = perm;
  rec.uid = uid;
  rec.gid = gid;
  rec.userName = uid == 0 ? std::optional<std::string>("root")
                          : std::optional<std::string>("someuser");
  rec.groupName = gid == 0 ? std::optional<std::string>("root")
                           : std::optional<std::string>("somegroup");
  rec.suid = hasSuid(perm);
  rec.sgid = hasSgid(perm);
  rec.sticky = hasSticky(perm);
  return rec;
}

bool hasCode(const std::vector<Finding> &findings, FindingCode code) {
  for (const auto &f : findings) {
    if (f.code == code) {
      return true;
    }
  }
  return false;
}

Severity severityFor(const std::vector<Finding> &findings, FindingCode code) {
  for (const auto &f : findings) {
    if (f.code == code) {
      return f.severity;
    }
  }
  throw std::runtime_error("code not found");
}

} // namespace

LPA_TEST(tmp_sticky_world_writable_is_expected_info) {
  Analyzer analyzer;
  auto rec = makeRecord("/tmp", FileType::Directory, S_IFDIR | 01777, 0, 0);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::WorldWritableDirStickyExpected));
  LPA_ASSERT(severityFor(findings, FindingCode::WorldWritableDirStickyExpected) ==
             Severity::Info);
}

LPA_TEST(arbitrary_world_writable_dir_without_sticky_is_warning) {
  Analyzer analyzer;
  auto rec = makeRecord("/some/directory", FileType::Directory,
                         S_IFDIR | 0777, 1000, 1000);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::WorldWritableDirNoSticky));
  LPA_ASSERT(severityFor(findings, FindingCode::WorldWritableDirNoSticky) ==
             Severity::Warning);
}

LPA_TEST(world_writable_executable_is_critical) {
  Analyzer analyzer;
  auto rec = makeRecord("/opt/tool/run.sh", FileType::Regular,
                         S_IFREG | 0777, 1000, 1000);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::WorldWritableExecutable));
  LPA_ASSERT(severityFor(findings, FindingCode::WorldWritableExecutable) ==
             Severity::Critical);
}

LPA_TEST(suid_writable_by_group_is_critical) {
  Analyzer analyzer;
  auto rec = makeRecord("/opt/example/tool", FileType::Regular,
                         S_IFREG | S_ISUID | 0775, 0, 0);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::SuidWritableByOthers));
  LPA_ASSERT(severityFor(findings, FindingCode::SuidWritableByOthers) ==
             Severity::Critical);
}

LPA_TEST(suid_in_system_location_owned_by_root_recognized) {
  Analyzer analyzer;
  auto rec = makeRecord("/usr/bin/sudo", FileType::Regular,
                         S_IFREG | S_ISUID | 0755, 0, 0);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::SuidRecognizedSystemBinary));
  LPA_ASSERT(severityFor(findings, FindingCode::SuidRecognizedSystemBinary) ==
             Severity::Info);
  // Must not also be flagged critical/warning for the same reasons.
  LPA_ASSERT(!hasCode(findings, FindingCode::SuidOutsideSystemLocations));
  LPA_ASSERT(!hasCode(findings, FindingCode::SuidUnexpectedOwner));
}

LPA_TEST(suid_outside_system_locations_is_warning_not_critical) {
  Analyzer analyzer;
  // root-owned, not writable by others, but in a non-standard directory.
  auto rec = makeRecord("/opt/example/tool", FileType::Regular,
                         S_IFREG | S_ISUID | 0755, 0, 0);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::SuidOutsideSystemLocations));
  LPA_ASSERT(severityFor(findings, FindingCode::SuidOutsideSystemLocations) ==
             Severity::Warning);
  LPA_ASSERT(!hasCode(findings, FindingCode::SuidUnexpectedOwner));
}

LPA_TEST(suid_owned_by_ordinary_user_is_critical) {
  Analyzer analyzer;
  auto rec = makeRecord("/home/alice/bin/tool", FileType::Regular,
                         S_IFREG | S_ISUID | 0755, 1500, 1500);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::SuidUnexpectedOwner));
  LPA_ASSERT(severityFor(findings, FindingCode::SuidUnexpectedOwner) ==
             Severity::Critical);
}

LPA_TEST(sgid_directory_is_info_with_inheritance_note) {
  Analyzer analyzer;
  auto rec = makeRecord("/srv/shared", FileType::Directory,
                         S_IFDIR | S_ISGID | 0775, 0, 100);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::SgidDirectoryInheritance));
  LPA_ASSERT(severityFor(findings, FindingCode::SgidDirectoryInheritance) ==
             Severity::Info);
}

LPA_TEST(unknown_uid_and_gid_produce_warnings) {
  Analyzer analyzer;
  FileRecord rec;
  rec.path = "/data/orphan";
  rec.type = FileType::Regular;
  rec.mode = S_IFREG | 0644;
  rec.uid = 5555;
  rec.gid = 5555;
  // userName/groupName left as nullopt -> unresolvable.
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::UnknownOwnerUid));
  LPA_ASSERT(hasCode(findings, FindingCode::UnknownOwnerGid));
  LPA_ASSERT(severityFor(findings, FindingCode::UnknownOwnerUid) ==
             Severity::Warning);
}

LPA_TEST(sensitive_file_exceeding_expected_perms_is_critical) {
  Analyzer analyzer;
  auto rec = makeRecord("/etc/shadow", FileType::Regular, S_IFREG | 0644, 0, 0);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::SensitiveFileExposed));
  LPA_ASSERT(severityFor(findings, FindingCode::SensitiveFileExposed) ==
             Severity::Critical);
}

LPA_TEST(sensitive_file_within_expected_perms_not_flagged) {
  Analyzer analyzer;
  auto rec = makeRecord("/etc/shadow", FileType::Regular, S_IFREG | 0640, 0,
                         42 /* shadow group */);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(!hasCode(findings, FindingCode::SensitiveFileExposed));
}

LPA_TEST(ordinary_file_produces_no_findings) {
  Analyzer analyzer;
  auto rec = makeRecord("/home/alice/notes.txt", FileType::Regular,
                         S_IFREG | 0644, 1000, 1000);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(findings.empty());
}

LPA_TEST(broken_symlink_is_info_not_warning) {
  Analyzer analyzer;
  FileRecord rec;
  rec.path = "/tmp/dangling";
  rec.type = FileType::Symlink;
  rec.mode = S_IFLNK | 0777;
  rec.uid = 1000;
  rec.gid = 1000;
  rec.userName = "someuser";
  rec.groupName = "somegroup";
  rec.symlinkBroken = true;
  rec.symlinkTarget = "/does/not/exist";
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::SymlinkBroken));
  LPA_ASSERT(severityFor(findings, FindingCode::SymlinkBroken) == Severity::Info);
}

LPA_TEST(acl_broadening_write_is_warning) {
  Analyzer analyzer;
  auto rec = makeRecord("/srv/data/file", FileType::Regular, S_IFREG | 0640,
                         0, 0);
  rec.acl.status = AclStatus::Present;
  AclEntry entry;
  entry.kind = AclEntryKind::NamedUser;
  entry.canWrite = true;
  rec.acl.entries.push_back(entry);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::AclBroadensAccess));
  LPA_ASSERT(severityFor(findings, FindingCode::AclBroadensAccess) ==
             Severity::Warning);
}

LPA_TEST(acl_present_without_write_broadening_is_info) {
  Analyzer analyzer;
  auto rec = makeRecord("/srv/data/file2", FileType::Regular, S_IFREG | 0640,
                         0, 0);
  rec.acl.status = AclStatus::Present;
  AclEntry entry;
  entry.kind = AclEntryKind::NamedUser;
  entry.canWrite = false;
  entry.canRead = true;
  rec.acl.entries.push_back(entry);
  auto findings = analyzer.analyze(rec);
  LPA_ASSERT(hasCode(findings, FindingCode::AclPresentNoBroadenedAccess));
  LPA_ASSERT(!hasCode(findings, FindingCode::AclBroadensAccess));
}
