// SPDX-License-Identifier: MIT
#include "lpa/JsonWriter.hpp"

#include <cstdio>

namespace lpa {

std::string JsonWriter::escape(const std::string &s) {
  std::string out;
  out.reserve(s.size() + 2);
  for (unsigned char c : s) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      if (c < 0x20) {
        char buf[8];
        std::snprintf(buf, sizeof(buf), "\\u%04x", c);
        out += buf;
      } else {
        out += static_cast<char>(c);
      }
    }
  }
  return out;
}

// Every value-producing call (scalar value, or the start of a nested
// container) must go through this first. It handles two independent
// concerns: (1) suppressing the separator immediately after a key() call
// (the key's own leading comma already accounted for the pair), and
// (2) emitting a comma before any element in a container that already has
// at least one element.
void JsonWriter::writeSeparatorIfNeeded() {
  if (pendingKey_) {
    pendingKey_ = false;
    return;
  }
  if (firstElementStack_.empty()) {
    return;
  }
  if (!firstElementStack_.back()) {
    out_ << ",";
  } else {
    firstElementStack_.back() = false;
  }
}

void JsonWriter::beginContainer(char c) {
  writeSeparatorIfNeeded();
  out_ << c;
  firstElementStack_.push_back(true);
}

void JsonWriter::endContainer(char c) {
  firstElementStack_.pop_back();
  out_ << c;
}

void JsonWriter::key(const std::string &k) {
  writeSeparatorIfNeeded();
  out_ << '"' << escape(k) << "\":";
  pendingKey_ = true;
}

void JsonWriter::value(const std::string &v) {
  writeSeparatorIfNeeded();
  out_ << '"' << escape(v) << '"';
}

void JsonWriter::value(long long v) {
  writeSeparatorIfNeeded();
  out_ << v;
}

void JsonWriter::value(unsigned long long v) {
  writeSeparatorIfNeeded();
  out_ << v;
}

void JsonWriter::value(bool v) {
  writeSeparatorIfNeeded();
  out_ << (v ? "true" : "false");
}

void JsonWriter::nullValue() {
  writeSeparatorIfNeeded();
  out_ << "null";
}

} // namespace lpa
