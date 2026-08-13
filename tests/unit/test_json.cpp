// SPDX-License-Identifier: MIT
#include "lpa/JsonWriter.hpp"

#include <sstream>

#include "TestFramework.hpp"
#include "lpa/OutputFormatter.hpp"

using namespace lpa;

namespace {

// Extremely small well-formedness check: braces/brackets balance, and the
// string does not end mid-structure. This project intentionally avoids a
// JSON parsing dependency, so tests validate structure this way plus
// targeted substring checks for expected fields.
bool bracesBalanced(const std::string &s) {
  int depth = 0;
  bool inString = false;
  bool escaped = false;
  for (char c : s) {
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == '"') {
        inString = false;
      }
      continue;
    }
    if (c == '"') {
      inString = true;
    } else if (c == '{' || c == '[') {
      depth++;
    } else if (c == '}' || c == ']') {
      depth--;
      if (depth < 0) return false;
    }
  }
  return depth == 0 && !inString;
}

} // namespace

LPA_TEST(json_writer_basic_object) {
  std::ostringstream oss;
  JsonWriter w(oss);
  w.beginObject();
  w.field("name", std::string("value"));
  w.field("count", 42);
  w.field("flag", true);
  w.endObject();
  std::string result = oss.str();
  LPA_ASSERT(bracesBalanced(result));
  LPA_ASSERT(result.find("\"name\":\"value\"") != std::string::npos);
  LPA_ASSERT(result.find("\"count\":42") != std::string::npos);
  LPA_ASSERT(result.find("\"flag\":true") != std::string::npos);
}

LPA_TEST(json_writer_array_of_scalars) {
  std::ostringstream oss;
  JsonWriter w(oss);
  w.beginArray();
  w.value(1);
  w.value(2);
  w.value(3);
  w.endArray();
  std::string result = oss.str();
  LPA_ASSERT(bracesBalanced(result));
  LPA_ASSERT_EQ(result, std::string("[1,2,3]"));
}

LPA_TEST(json_writer_nested_object_array) {
  std::ostringstream oss;
  JsonWriter w(oss);
  w.beginObject();
  w.key("items");
  w.beginArray();
  w.beginObject();
  w.field("a", 1);
  w.endObject();
  w.beginObject();
  w.field("a", 2);
  w.endObject();
  w.endArray();
  w.endObject();
  std::string result = oss.str();
  LPA_ASSERT(bracesBalanced(result));
  LPA_ASSERT(result.find("\"items\":[{\"a\":1},{\"a\":2}]") != std::string::npos);
}

LPA_TEST(json_writer_escapes_special_characters) {
  std::ostringstream oss;
  JsonWriter w(oss);
  w.beginObject();
  w.field("path", std::string("/tmp/weird \"name\"\\with\\backslash"));
  w.endObject();
  std::string result = oss.str();
  LPA_ASSERT(bracesBalanced(result));
  LPA_ASSERT(result.find("\\\"name\\\"") != std::string::npos);
  LPA_ASSERT(result.find("\\\\with\\\\backslash") != std::string::npos);
}

LPA_TEST(json_writer_empty_object_and_array) {
  std::ostringstream oss;
  JsonWriter w(oss);
  w.beginObject();
  w.key("empty_obj");
  w.beginObject();
  w.endObject();
  w.key("empty_arr");
  w.beginArray();
  w.endArray();
  w.endObject();
  std::string result = oss.str();
  LPA_ASSERT(bracesBalanced(result));
  LPA_ASSERT(result.find("\"empty_obj\":{}") != std::string::npos);
  LPA_ASSERT(result.find("\"empty_arr\":[]") != std::string::npos);
}

LPA_TEST(render_json_top_level_is_well_formed_object) {
  PipelineResult result;
  PipelineOptions opts;
  opts.rootPath = "/tmp/example";
  OutputOptions outOpts;

  std::ostringstream oss;
  renderJson(oss, CommandKind::Audit, result, opts, outOpts);
  std::string text = oss.str();
  LPA_ASSERT(bracesBalanced(text));
  LPA_ASSERT(!text.empty());
  LPA_ASSERT(text.front() == '{');
  // Required top-level fields per the spec's JSON schema.
  LPA_ASSERT(text.find("\"auditor\"") != std::string::npos);
  LPA_ASSERT(text.find("\"version\"") != std::string::npos);
  LPA_ASSERT(text.find("\"timestamp\"") != std::string::npos);
  LPA_ASSERT(text.find("\"root_path\":\"/tmp/example\"") != std::string::npos);
  LPA_ASSERT(text.find("\"statistics\"") != std::string::npos);
  LPA_ASSERT(text.find("\"summary\"") != std::string::npos);
  LPA_ASSERT(text.find("\"findings\"") != std::string::npos);
}
