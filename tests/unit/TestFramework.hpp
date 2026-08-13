// SPDX-License-Identifier: MIT
// A minimal, dependency-free unit test harness. Deliberately tiny -- this
// project avoids pulling in a third-party test framework for what is a
// modest, fixed set of assertions.
#pragma once

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace lpa::test {

struct TestCase {
  std::string name;
  std::function<void()> fn;
};

inline std::vector<TestCase> &registry() {
  static std::vector<TestCase> r;
  return r;
}

struct Registrar {
  Registrar(const std::string &name, std::function<void()> fn) {
    registry().push_back({name, std::move(fn)});
  }
};

class AssertionFailure : public std::exception {
public:
  explicit AssertionFailure(std::string msg) : msg_(std::move(msg)) {}
  const char *what() const noexcept override { return msg_.c_str(); }

private:
  std::string msg_;
};

inline int runAll() {
  int failures = 0;
  for (const auto &tc : registry()) {
    try {
      tc.fn();
      std::cout << "[PASS] " << tc.name << "\n";
    } catch (const AssertionFailure &e) {
      std::cout << "[FAIL] " << tc.name << ": " << e.what() << "\n";
      failures++;
    } catch (const std::exception &e) {
      std::cout << "[FAIL] " << tc.name << " (exception): " << e.what() << "\n";
      failures++;
    }
  }
  std::cout << "\n" << registry().size() << " tests, " << failures
            << " failed\n";
  return failures == 0 ? 0 : 1;
}

} // namespace lpa::test

#define LPA_TEST(name)                                                       \
  static void lpa_test_##name();                                             \
  static ::lpa::test::Registrar lpa_registrar_##name(#name, lpa_test_##name); \
  static void lpa_test_##name()

#define LPA_ASSERT(cond)                                                     \
  do {                                                                       \
    if (!(cond)) {                                                          \
      std::ostringstream oss;                                               \
      oss << "assertion failed: " #cond " at " << __FILE__ << ":" << __LINE__; \
      throw ::lpa::test::AssertionFailure(oss.str());                       \
    }                                                                        \
  } while (0)

#define LPA_ASSERT_EQ(a, b)                                                  \
  do {                                                                       \
    if (!((a) == (b))) {                                                    \
      std::ostringstream oss;                                               \
      oss << "assertion failed: " #a " == " #b " (got '" << (a)             \
          << "' vs '" << (b) << "') at " << __FILE__ << ":" << __LINE__;    \
      throw ::lpa::test::AssertionFailure(oss.str());                       \
    }                                                                        \
  } while (0)
