// SPDX-License-Identifier: MIT
// UID/GID -> name resolution with caching. Uses the reentrant
// getpwuid_r/getgrgid_r POSIX APIs rather than spawning `id`/`getent`.
#pragma once

#include <sys/types.h>

#include <optional>
#include <string>
#include <unordered_map>

namespace lpa {

class OwnershipResolver {
public:
  // Returns the username for uid, or std::nullopt if the UID does not map
  // to any entry in the system's user database (nsswitch-resolved).
  std::optional<std::string> resolveUser(uid_t uid);

  // Returns the group name for gid, or std::nullopt if unresolvable.
  std::optional<std::string> resolveGroup(gid_t gid);

private:
  std::unordered_map<uid_t, std::optional<std::string>> userCache_;
  std::unordered_map<gid_t, std::optional<std::string>> groupCache_;
};

} // namespace lpa
