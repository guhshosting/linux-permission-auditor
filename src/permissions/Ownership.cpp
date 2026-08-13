// SPDX-License-Identifier: MIT
#include "lpa/Ownership.hpp"

#include <grp.h>
#include <pwd.h>

#include <vector>

namespace lpa {

std::optional<std::string> OwnershipResolver::resolveUser(uid_t uid) {
  auto it = userCache_.find(uid);
  if (it != userCache_.end()) {
    return it->second;
  }

  std::vector<char> buf(1024);
  struct passwd pwd{};
  struct passwd *result = nullptr;
  int rc = 0;
  for (;;) {
    rc = getpwuid_r(uid, &pwd, buf.data(), buf.size(), &result);
    if (rc == ERANGE) {
      buf.resize(buf.size() * 2);
      continue;
    }
    break;
  }

  std::optional<std::string> resolved;
  if (rc == 0 && result != nullptr) {
    resolved = std::string(result->pw_name);
  }
  userCache_.emplace(uid, resolved);
  return resolved;
}

std::optional<std::string> OwnershipResolver::resolveGroup(gid_t gid) {
  auto it = groupCache_.find(gid);
  if (it != groupCache_.end()) {
    return it->second;
  }

  std::vector<char> buf(1024);
  struct group grp{};
  struct group *result = nullptr;
  int rc = 0;
  for (;;) {
    rc = getgrgid_r(gid, &grp, buf.data(), buf.size(), &result);
    if (rc == ERANGE) {
      buf.resize(buf.size() * 2);
      continue;
    }
    break;
  }

  std::optional<std::string> resolved;
  if (rc == 0 && result != nullptr) {
    resolved = std::string(result->gr_name);
  }
  groupCache_.emplace(gid, resolved);
  return resolved;
}

} // namespace lpa
