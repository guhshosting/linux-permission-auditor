// SPDX-License-Identifier: MIT
#include "lpa/Report.hpp"

#include "TestFramework.hpp"

using namespace lpa;

namespace {
Finding makeFinding(Severity sev) {
  Finding f;
  f.severity = sev;
  f.code = FindingCode::SuidRecognizedSystemBinary;
  f.title = "test";
  return f;
}
} // namespace

LPA_TEST(summarize_counts_each_severity) {
  std::vector<Finding> findings = {
      makeFinding(Severity::Critical), makeFinding(Severity::Critical),
      makeFinding(Severity::Warning),  makeFinding(Severity::Info),
      makeFinding(Severity::Info),     makeFinding(Severity::Info),
  };
  Summary s = summarize(findings);
  LPA_ASSERT_EQ(s.critical, 2ull);
  LPA_ASSERT_EQ(s.warning, 1ull);
  LPA_ASSERT_EQ(s.info, 3ull);
}

LPA_TEST(summarize_empty_findings) {
  std::vector<Finding> findings;
  Summary s = summarize(findings);
  LPA_ASSERT_EQ(s.critical, 0ull);
  LPA_ASSERT_EQ(s.warning, 0ull);
  LPA_ASSERT_EQ(s.info, 0ull);
}

LPA_TEST(command_kind_names_are_stable) {
  LPA_ASSERT_EQ(commandKindName(CommandKind::Audit), std::string("audit"));
  LPA_ASSERT_EQ(commandKindName(CommandKind::Files), std::string("files"));
  LPA_ASSERT_EQ(commandKindName(CommandKind::Suid), std::string("suid"));
  LPA_ASSERT_EQ(commandKindName(CommandKind::Sgid), std::string("sgid"));
  LPA_ASSERT_EQ(commandKindName(CommandKind::WorldWritable),
                std::string("world-writable"));
  LPA_ASSERT_EQ(commandKindName(CommandKind::Report), std::string("report"));
}
