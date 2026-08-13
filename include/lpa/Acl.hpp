// SPDX-License-Identifier: MIT
// POSIX ACL detection, abstracted behind a small interface so the rest of
// the codebase never depends on whether libacl is available at build time,
// and never shells out to `getfacl`.
#pragma once

#include <optional>
#include <string>
#include <vector>

namespace lpa {

enum class AclEntryKind { NamedUser, NamedGroup, Mask, Other, Unknown };

struct AclEntry {
  AclEntryKind kind = AclEntryKind::Unknown;
  bool isDefault = false; // default (inherited) ACL vs. access ACL
  std::optional<int> id;  // uid or gid for NamedUser/NamedGroup
  std::optional<std::string> name; // resolved name, if available
  bool canRead = false;
  bool canWrite = false;
  bool canExecute = false;
};

enum class AclStatus {
  NotChecked,     // analysis did not attempt ACL detection for this entry
  Unsupported,    // built without ACL support
  Unavailable,    // filesystem/kernel does not support ACLs for this path
  ErrorChecking,  // an unexpected error occurred while querying
  None,           // checked, no extended ACL present
  Present         // checked, extended ACL present (entries populated)
};

struct AclInfo {
  AclStatus status = AclStatus::NotChecked;
  std::vector<AclEntry> entries; // only meaningful when status == Present
};

// Returns whether this build was compiled with POSIX ACL support.
bool aclSupportCompiledIn();

// Queries extended ACL information for `path` (the path itself, not
// following symlinks for the query target -- callers should only invoke
// this for non-symlink files/directories they intend to inspect).
AclInfo queryAcl(const std::string &path, bool isDirectory);

} // namespace lpa
