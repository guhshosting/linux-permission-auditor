// SPDX-License-Identifier: MIT
#include "lpa/Ownership.hpp"

#include <climits>
#include <unistd.h>

#include "TestFramework.hpp"

using namespace lpa;

LPA_TEST(resolve_current_user_and_group) {
  OwnershipResolver resolver;
  auto user = resolver.resolveUser(getuid());
  auto group = resolver.resolveGroup(getgid());
  // The current process's own uid/gid must resolve to something on any
  // normally configured Linux system.
  LPA_ASSERT(user.has_value());
  LPA_ASSERT(group.has_value());
  LPA_ASSERT(!user->empty());
  LPA_ASSERT(!group->empty());
}

LPA_TEST(resolve_root_uid_gid) {
  OwnershipResolver resolver;
  auto user = resolver.resolveUser(0);
  auto group = resolver.resolveGroup(0);
  LPA_ASSERT(user.has_value());
  LPA_ASSERT_EQ(*user, std::string("root"));
  LPA_ASSERT(group.has_value());
}

LPA_TEST(unknown_uid_gid_returns_nullopt) {
  OwnershipResolver resolver;
  // UINT_MAX-ish values are exceedingly unlikely to be assigned on any
  // real system, and are commonly used as sentinel "no such account" ids.
  auto user = resolver.resolveUser(static_cast<uid_t>(2000000000));
  auto group = resolver.resolveGroup(static_cast<gid_t>(2000000000));
  LPA_ASSERT(!user.has_value());
  LPA_ASSERT(!group.has_value());
}

LPA_TEST(resolution_is_cached_and_consistent) {
  OwnershipResolver resolver;
  auto first = resolver.resolveUser(0);
  auto second = resolver.resolveUser(0);
  LPA_ASSERT(first.has_value());
  LPA_ASSERT(second.has_value());
  LPA_ASSERT_EQ(*first, *second);
}
