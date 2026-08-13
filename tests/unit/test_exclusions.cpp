// SPDX-License-Identifier: MIT
#include "lpa/Exclusions.hpp"

#include "TestFramework.hpp"

using namespace lpa;

LPA_TEST(normalize_strips_trailing_slash) {
  LPA_ASSERT_EQ(normalizePath("/tmp/foo/"), std::string("/tmp/foo"));
  LPA_ASSERT_EQ(normalizePath("/tmp/foo"), std::string("/tmp/foo"));
  LPA_ASSERT_EQ(normalizePath("/"), std::string("/"));
  LPA_ASSERT_EQ(normalizePath("///"), std::string("/"));
}

LPA_TEST(exclusion_exact_and_nested_match) {
  ExclusionSet set;
  set.add("/proc");
  LPA_ASSERT(set.isExcluded("/proc"));
  LPA_ASSERT(set.isExcluded("/proc/1/mem"));
  LPA_ASSERT(!set.isExcluded("/proc2"));
  LPA_ASSERT(!set.isExcluded("/procfoo/bar"));
  LPA_ASSERT(!set.isExcluded("/usr/proc"));
}

LPA_TEST(exclusion_defaults_cover_pseudo_filesystems) {
  ExclusionSet set;
  set.addDefaults();
  LPA_ASSERT(set.isExcluded("/proc"));
  LPA_ASSERT(set.isExcluded("/sys"));
  LPA_ASSERT(set.isExcluded("/dev"));
  LPA_ASSERT(set.isExcluded("/run"));
  LPA_ASSERT(!set.isExcluded("/home"));
  LPA_ASSERT(!set.isExcluded("/tmp"));
}

LPA_TEST(exclusion_trailing_slash_in_query_normalized) {
  ExclusionSet set;
  set.add("/var/lib");
  LPA_ASSERT(set.isExcluded("/var/lib/"));
  LPA_ASSERT(set.isExcluded("/var/lib/docker"));
}
