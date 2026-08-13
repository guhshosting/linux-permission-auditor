// SPDX-License-Identifier: MIT
// libacl-backed implementation of the Acl abstraction. Only compiled when
// LPA_WITH_ACL is enabled (see CMakeLists.txt / packaging docs). Uses the
// POSIX.1e ACL API (acl_get_file, acl_extended_file, ...) directly -- this
// is the reliable Linux API the project spec calls for, so we never shell
// out to `getfacl`.
#include "lpa/Acl.hpp"

#include <acl/libacl.h>
#include <sys/acl.h>
#include <sys/types.h>

#include "lpa/Ownership.hpp"

namespace lpa {

bool aclSupportCompiledIn() { return true; }

namespace {

AclEntry buildEntry(acl_entry_t entry, bool isDefault,
                     OwnershipResolver &resolver) {
  AclEntry out;
  out.isDefault = isDefault;

  acl_tag_t tag = ACL_UNDEFINED_TAG;
  acl_get_tag_type(entry, &tag);

  switch (tag) {
  case ACL_USER: {
    out.kind = AclEntryKind::NamedUser;
    if (uid_t *uidp = static_cast<uid_t *>(acl_get_qualifier(entry))) {
      out.id = static_cast<int>(*uidp);
      out.name = resolver.resolveUser(*uidp);
      acl_free(static_cast<void *>(uidp));
    }
    break;
  }
  case ACL_GROUP: {
    out.kind = AclEntryKind::NamedGroup;
    if (gid_t *gidp = static_cast<gid_t *>(acl_get_qualifier(entry))) {
      out.id = static_cast<int>(*gidp);
      out.name = resolver.resolveGroup(*gidp);
      acl_free(static_cast<void *>(gidp));
    }
    break;
  }
  case ACL_MASK:
    out.kind = AclEntryKind::Mask;
    break;
  case ACL_OTHER:
    out.kind = AclEntryKind::Other;
    break;
  default:
    out.kind = AclEntryKind::Unknown;
    break;
  }

  acl_permset_t permset;
  if (acl_get_permset(entry, &permset) == 0) {
    out.canRead = acl_get_perm(permset, ACL_READ) == 1;
    out.canWrite = acl_get_perm(permset, ACL_WRITE) == 1;
    out.canExecute = acl_get_perm(permset, ACL_EXECUTE) == 1;
  }

  return out;
}

void collectAcl(acl_t acl, bool isDefault, OwnershipResolver &resolver,
                 std::vector<AclEntry> &out) {
  if (acl == nullptr) {
    return;
  }
  acl_entry_t entry;
  int rc = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
  while (rc == 1) {
    AclEntry built = buildEntry(entry, isDefault, resolver);
    // Only report entries that are interesting for a permission audit:
    // named users/groups (which broaden or narrow access beyond the
    // classic owner/group/other model) and the mask entry (which limits
    // effective permissions for named entries).
    if (built.kind == AclEntryKind::NamedUser ||
        built.kind == AclEntryKind::NamedGroup ||
        built.kind == AclEntryKind::Mask) {
      out.push_back(built);
    }
    rc = acl_get_entry(acl, ACL_NEXT_ENTRY, &entry);
  }
}

} // namespace

AclInfo queryAcl(const std::string &path, bool isDirectory) {
  AclInfo info;

  int extended = acl_extended_file(path.c_str());
  if (extended < 0) {
    // ENOTSUP / ENOSYS / EACCES / ENOENT etc. -- filesystem doesn't
    // support ACLs, or we otherwise couldn't check. Report gracefully
    // rather than treating this as a hard scan error.
    info.status = AclStatus::Unavailable;
    return info;
  }
  if (extended == 0) {
    info.status = AclStatus::None;
    return info;
  }

  info.status = AclStatus::Present;
  OwnershipResolver resolver;

  acl_t access = acl_get_file(path.c_str(), ACL_TYPE_ACCESS);
  collectAcl(access, false, resolver, info.entries);
  if (access != nullptr) {
    acl_free(access);
  }

  if (isDirectory) {
    acl_t def = acl_get_file(path.c_str(), ACL_TYPE_DEFAULT);
    collectAcl(def, true, resolver, info.entries);
    if (def != nullptr) {
      acl_free(def);
    }
  }

  return info;
}

} // namespace lpa
