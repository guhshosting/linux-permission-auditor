// SPDX-License-Identifier: MIT
// Stub implementation used when the project is built without libacl
// (LPA_WITH_ACL=OFF). ACL detection gracefully reports "unsupported"
// rather than failing the whole audit.
#include "lpa/Acl.hpp"

namespace lpa {

bool aclSupportCompiledIn() { return false; }

AclInfo queryAcl(const std::string & /*path*/, bool /*isDirectory*/) {
  AclInfo info;
  info.status = AclStatus::Unsupported;
  return info;
}

} // namespace lpa
