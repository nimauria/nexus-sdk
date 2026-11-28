#pragma once
// Minimal self-registering test harness (no external framework).
#include "nexus/error.hpp"
#include <filesystem>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace test {

struct Case {
  const char *name;
  void (*fn)();
};

std::vector<Case> &registry();
/// Fixture directory (fixtures/interop), set by main().
const std::filesystem::path &fixtures();
/// Number of individual checks executed (for the summary line).
unsigned long long &check_count();

struct Registrar {
  Registrar(const char *name, void (*fn)()) { registry().push_back({name, fn}); }
};

struct Failure : std::runtime_error {
  using std::runtime_error::runtime_error;
};

[[noreturn]] inline void fail(const char *file, int line, const std::string &message) {
  std::ostringstream text;
  text << file << ":" << line << ": " << message;
  throw Failure(text.str());
}

template <typename A, typename B> std::string describe(const A &a, const B &b) {
  std::ostringstream text;
  text << "\n    left:  " << a << "\n    right: " << b;
  return text.str();
}

} // namespace test

#define TEST_CASE(name)                                                                            \
  static void name();                                                                              \
  static const ::test::Registrar name##_registrar(#name, &name);                                   \
  static void name()

#define CHECK(cond)                                                                                \
  do {                                                                                             \
    ++::test::check_count();                                                                       \
    if (!(cond))                                                                                   \
      ::test::fail(__FILE__, __LINE__, "CHECK(" #cond ") failed");                                 \
  } while (0)

/// Operands are copied: `a` may refer into a temporary (e.g. `*optional_returning_call()`).
#define CHECK_EQ(a, b)                                                                             \
  do {                                                                                             \
    ++::test::check_count();                                                                       \
    const auto check_a_ = (a);                                                                     \
    const auto check_b_ = (b);                                                                     \
    if (!(check_a_ == check_b_))                                                                   \
      ::test::fail(__FILE__, __LINE__,                                                             \
                   "CHECK_EQ(" #a ", " #b ") failed" + ::test::describe(check_a_, check_b_));      \
  } while (0)

/// Expects `expr` to throw nexus::Error with `expected` code. `context` is
/// added to the failure message (e.g. a fixture variant name).
#define CHECK_ERROR_CTX(expected, context, expr)                                                   \
  do {                                                                                             \
    ++::test::check_count();                                                                       \
    bool check_threw_ = false;                                                                     \
    try {                                                                                          \
      expr;                                                                                        \
    } catch (const ::nexus::Error &check_error_) {                                                 \
      check_threw_ = true;                                                                         \
      if (check_error_.code() != (expected))                                                       \
        ::test::fail(__FILE__, __LINE__,                                                           \
                     std::string(context) + ": expected nexus::Error(" +                           \
                         ::nexus::to_string(expected) + ") but got " +                             \
                         ::nexus::to_string(check_error_.code()) + ": " + check_error_.what());    \
    }                                                                                              \
    if (!check_threw_)                                                                             \
      ::test::fail(__FILE__, __LINE__,                                                             \
                   std::string(context) + ": expected nexus::Error(" +                             \
                       ::nexus::to_string(expected) + ") but nothing was thrown");                 \
  } while (0)

#define CHECK_ERROR(expected, expr) CHECK_ERROR_CTX(expected, #expr, expr)
