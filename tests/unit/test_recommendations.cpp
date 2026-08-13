// SPDX-License-Identifier: MIT
#include "lpa/Recommendations.hpp"

#include "TestFramework.hpp"

using namespace lpa;

namespace {
// Every enumerator in FindingCode, kept in sync manually with Finding.hpp.
// If a new code is added without a case in Recommendations.cpp, the
// switch there will still compile (no `default`), so this loop is the
// real safety net ensuring every code returns *something* non-empty.
constexpr FindingCode kAllCodes[] = {
    FindingCode::WorldWritableExecutable,
    FindingCode::WorldWritableFileOwnedByRoot,
    FindingCode::WorldWritableDirNoSticky,
    FindingCode::WorldWritableDirStickyExpected,
    FindingCode::SuidWritableByOthers,
    FindingCode::SgidWritableByOthers,
    FindingCode::SuidOutsideSystemLocations,
    FindingCode::SgidOutsideSystemLocations,
    FindingCode::SuidUnexpectedOwner,
    FindingCode::SuidRecognizedSystemBinary,
    FindingCode::SgidDirectoryInheritance,
    FindingCode::UnknownOwnerUid,
    FindingCode::UnknownOwnerGid,
    FindingCode::RootOwnedNonSystemGroup,
    FindingCode::SensitiveFileExposed,
    FindingCode::AclBroadensAccess,
    FindingCode::AclPresentNoBroadenedAccess,
    FindingCode::SymlinkCycleDetected,
    FindingCode::SymlinkBroken,
};
} // namespace

LPA_TEST(every_finding_code_has_nonempty_recommendation) {
  for (auto code : kAllCodes) {
    std::string text = recommendationFor(code, "/some/path");
    LPA_ASSERT(!text.empty());
  }
}

LPA_TEST(benign_codes_recommend_no_action) {
  LPA_ASSERT(recommendationFor(FindingCode::WorldWritableDirStickyExpected,
                                "/tmp")
                 .find("No action") != std::string::npos);
  LPA_ASSERT(recommendationFor(FindingCode::SuidRecognizedSystemBinary,
                                "/usr/bin/sudo")
                 .find("No action") != std::string::npos);
}

LPA_TEST(does_not_claim_malicious_for_suid) {
  // Spec requirement: never claim an executable is malicious merely
  // because it is SUID.
  for (auto code : {FindingCode::SuidUnexpectedOwner,
                     FindingCode::SuidOutsideSystemLocations,
                     FindingCode::SuidRecognizedSystemBinary}) {
    std::string text = recommendationFor(code, "/opt/example/tool");
    LPA_ASSERT(text.find("malicious") == std::string::npos);
  }
}

LPA_TEST(critical_writable_suid_recommendation_is_actionable) {
  std::string text =
      recommendationFor(FindingCode::SuidWritableByOthers, "/opt/tool");
  LPA_ASSERT(!text.empty());
  LPA_ASSERT(text.find("write") != std::string::npos ||
             text.find("Remove") != std::string::npos);
}
