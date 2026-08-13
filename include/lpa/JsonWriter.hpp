// SPDX-License-Identifier: MIT
// A tiny, dependency-free streaming JSON writer. Deliberately minimal --
// this project avoids pulling in a third-party JSON library for the small
// amount of structured output it needs to produce.
#pragma once

#include <ostream>
#include <string>
#include <vector>

namespace lpa {

class JsonWriter {
public:
  explicit JsonWriter(std::ostream &out) : out_(out) {}

  void beginObject() { beginContainer('{'); }
  void endObject() { endContainer('}'); }
  void beginArray() { beginContainer('['); }
  void endArray() { endContainer(']'); }

  // Emits `"key":` (with appropriate comma/indent handling), to be
  // followed by one of the value-writing calls below.
  void key(const std::string &k);

  void value(const std::string &v);
  void value(const char *v) { value(std::string(v)); }
  void value(long long v);
  void value(unsigned long long v);
  void value(int v) { value(static_cast<long long>(v)); }
  void value(unsigned int v) { value(static_cast<unsigned long long>(v)); }
  void value(bool v);
  void nullValue();

  // Convenience: key + value in one call.
  void field(const std::string &k, const std::string &v) {
    key(k);
    value(v);
  }
  void field(const std::string &k, const char *v) {
    key(k);
    value(v);
  }
  void field(const std::string &k, long long v) {
    key(k);
    value(v);
  }
  void field(const std::string &k, unsigned long long v) {
    key(k);
    value(v);
  }
  void field(const std::string &k, int v) {
    key(k);
    value(v);
  }
  void field(const std::string &k, unsigned int v) {
    key(k);
    value(v);
  }
  void field(const std::string &k, bool v) {
    key(k);
    value(v);
  }

  static std::string escape(const std::string &s);

private:
  std::ostream &out_;
  std::vector<bool> firstElementStack_;
  bool pendingKey_ = false;

  void beginContainer(char c);
  void endContainer(char c);
  void writeSeparatorIfNeeded();
};

} // namespace lpa
