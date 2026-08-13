// SPDX-License-Identifier: MIT
#include "lpa/KnownPaths.hpp"

#include "TestFramework.hpp"

using namespace lpa;

LPA_TEST(common_system_locations) {
  LPA_ASSERT(isCommonSystemLocation("/usr/bin/sudo"));
  LPA_ASSERT(isCommonSystemLocation("/bin/mount"));
  LPA_ASSERT(isCommonSystemLocation("/usr/sbin/foo"));
  LPA_ASSERT(!isCommonSystemLocation("/opt/example/tool"));
  LPA_ASSERT(!isCommonSystemLocation("/home/user/bin/tool"));
}

LPA_TEST(recognized_suid_binaries) {
  LPA_ASSERT(isRecognizedSystemSuidBinary("sudo"));
  LPA_ASSERT(isRecognizedSystemSuidBinary("passwd"));
  LPA_ASSERT(isRecognizedSystemSuidBinary("su"));
  LPA_ASSERT(!isRecognizedSystemSuidBinary("totally-custom-tool"));
}

LPA_TEST(expected_world_writable_sticky_locations) {
  LPA_ASSERT(isExpectedWorldWritableSticky("/tmp"));
  LPA_ASSERT(isExpectedWorldWritableSticky("/var/tmp"));
  LPA_ASSERT(!isExpectedWorldWritableSticky("/some/directory"));
  LPA_ASSERT(!isExpectedWorldWritableSticky("/home/user/tmp"));
}

LPA_TEST(sensitive_file_rules_exact_paths) {
  auto shadow = sensitiveFileRuleFor("/etc/shadow");
  LPA_ASSERT(shadow.has_value());
  LPA_ASSERT(shadow->maxAllowedPerm <= 0640u);

  auto sudoers = sensitiveFileRuleFor("/etc/sudoers");
  LPA_ASSERT(sudoers.has_value());
  LPA_ASSERT(sudoers->maxAllowedPerm <= 0440u);

  auto passwd = sensitiveFileRuleFor("/etc/passwd");
  LPA_ASSERT(passwd.has_value());

  auto none = sensitiveFileRuleFor("/etc/not-a-sensitive-file.conf");
  LPA_ASSERT(!none.has_value());
}

LPA_TEST(sensitive_file_rules_ssh_patterns) {
  auto hostKey = sensitiveFileRuleFor("/etc/ssh/ssh_host_rsa_key");
  LPA_ASSERT(hostKey.has_value());

  auto personalKey = sensitiveFileRuleFor("/home/alice/.ssh/id_rsa");
  LPA_ASSERT(personalKey.has_value());
  LPA_ASSERT(personalKey->maxAllowedPerm <= 0600u);

  auto pubKey = sensitiveFileRuleFor("/home/alice/.ssh/id_rsa.pub");
  // Public keys are not sensitive -- they are meant to be world-readable.
  LPA_ASSERT(!pubKey.has_value());
}

LPA_TEST(system_id_threshold) {
  LPA_ASSERT_EQ(kSystemIdThreshold, 1000u);
}
