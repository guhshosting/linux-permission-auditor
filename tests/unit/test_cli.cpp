// SPDX-License-Identifier: MIT
#include "lpa/Cli.hpp"

#include <vector>

#include "TestFramework.hpp"

using namespace lpa;

namespace {

// Builds an argv-style array (including argv[0]) from a list of string
// arguments and calls parseArgs the same way main() would.
CliOptions parse(std::vector<std::string> args) {
  std::vector<std::string> full;
  full.push_back("linux-permission-auditor");
  for (auto &a : args) full.push_back(a);

  std::vector<char *> argv;
  for (auto &s : full) argv.push_back(const_cast<char *>(s.c_str()));

  return parseArgs(static_cast<int>(argv.size()), argv.data());
}

} // namespace

LPA_TEST(no_args_is_usage_error) {
  auto opts = parse({});
  LPA_ASSERT(opts.action == Action::UsageError);
}

LPA_TEST(help_flag_variants) {
  LPA_ASSERT(parse({"--help"}).action == Action::Help);
  LPA_ASSERT(parse({"-h"}).action == Action::Help);
}

LPA_TEST(version_command_and_flag) {
  LPA_ASSERT(parse({"version"}).action == Action::Version);
  LPA_ASSERT(parse({"--version"}).action == Action::Version);
}

LPA_TEST(unknown_command_is_usage_error) {
  auto opts = parse({"frobnicate"});
  LPA_ASSERT(opts.action == Action::UsageError);
  LPA_ASSERT(!opts.errorMessage.empty());
}

LPA_TEST(each_documented_command_parses) {
  LPA_ASSERT(parse({"audit"}).command == CommandKind::Audit);
  LPA_ASSERT(parse({"files"}).command == CommandKind::Files);
  LPA_ASSERT(parse({"suid"}).command == CommandKind::Suid);
  LPA_ASSERT(parse({"sgid"}).command == CommandKind::Sgid);
  LPA_ASSERT(parse({"world-writable"}).command == CommandKind::WorldWritable);
  LPA_ASSERT(parse({"report"}).command == CommandKind::Report);
  for (auto &cmd : {"audit", "files", "suid", "sgid", "world-writable",
                     "report"}) {
    LPA_ASSERT(parse({cmd}).action == Action::Run);
  }
}

LPA_TEST(positional_path_captured) {
  auto opts = parse({"audit", "/some/path"});
  LPA_ASSERT_EQ(opts.pipeline.rootPath, std::string("/some/path"));
}

LPA_TEST(extra_positional_argument_is_error) {
  auto opts = parse({"audit", "/a", "/b"});
  LPA_ASSERT(opts.action == Action::UsageError);
}

LPA_TEST(flag_value_space_and_equals_forms) {
  auto a = parse({"audit", "--format", "json"});
  LPA_ASSERT_EQ(a.format, std::string("json"));
  auto b = parse({"audit", "--format=markdown"});
  LPA_ASSERT_EQ(b.format, std::string("markdown"));
}

LPA_TEST(invalid_format_is_usage_error) {
  auto opts = parse({"audit", "--format", "yaml"});
  LPA_ASSERT(opts.action == Action::UsageError);
}

LPA_TEST(boolean_flags_set_expected_fields) {
  auto opts = parse({"audit", "--follow-symlinks", "--cross-filesystem",
                      "--verbose", "--quiet", "--no-color"});
  LPA_ASSERT(opts.pipeline.followSymlinks);
  LPA_ASSERT(opts.pipeline.crossFilesystem);
  LPA_ASSERT(opts.verbose);
  LPA_ASSERT(opts.quiet);
  LPA_ASSERT(!opts.colorForced);
}

LPA_TEST(repeated_exclude_accumulates) {
  auto opts = parse({"audit", "--exclude", "/mnt", "--exclude", "/media"});
  LPA_ASSERT_EQ(opts.pipeline.extraExclusions.size(), static_cast<size_t>(2));
  LPA_ASSERT_EQ(opts.pipeline.extraExclusions[0], std::string("/mnt"));
  LPA_ASSERT_EQ(opts.pipeline.extraExclusions[1], std::string("/media"));
}

LPA_TEST(output_file_option) {
  auto opts = parse({"audit", "--output", "/tmp/out.txt"});
  LPA_ASSERT(opts.outputFile.has_value());
  LPA_ASSERT_EQ(*opts.outputFile, std::string("/tmp/out.txt"));
}

LPA_TEST(unknown_option_is_usage_error) {
  auto opts = parse({"audit", "--not-a-real-flag"});
  LPA_ASSERT(opts.action == Action::UsageError);
}

LPA_TEST(per_command_help) {
  auto opts = parse({"suid", "--help"});
  LPA_ASSERT(opts.action == Action::Help);
  LPA_ASSERT_EQ(opts.helpTopic, std::string("suid"));
}
