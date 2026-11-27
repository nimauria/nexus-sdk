#include "harness.hpp"
#include <chrono>
#include <cstdio>
#include <iostream>

namespace test {
std::vector<Case> &registry() {
  static std::vector<Case> cases;
  return cases;
}
static std::filesystem::path fixture_root;
const std::filesystem::path &fixtures() { return fixture_root; }
unsigned long long &check_count() {
  static unsigned long long count = 0;
  return count;
}
} // namespace test

// Usage: nexus_client_tests [fixtures-dir] [name-filter]
int main(int argc, char **argv) {
  test::fixture_root = argc > 1 ? std::filesystem::u8path(argv[1])
                                : std::filesystem::u8path(NEXUS_CLIENT_FIXTURES_DIR);
  const std::string filter = argc > 2 ? argv[2] : "";
  if (!std::filesystem::exists(test::fixture_root / "manifest.json")) {
    std::cerr << "Interop fixtures not found in " << test::fixture_root.u8string()
              << "\nPass the fixtures directory (fixtures/interop in the nexus-sdk repository) as the first argument.\n";
    return 2;
  }
  int passed = 0, failed = 0;
  const auto started = std::chrono::steady_clock::now();
  for (const auto &test_case : test::registry()) {
    if (!filter.empty() && std::string(test_case.name).find(filter) == std::string::npos)
      continue;
    try {
      test_case.fn();
      ++passed;
      std::cout << "[pass] " << test_case.name << "\n";
    } catch (const test::Failure &failure) {
      ++failed;
      std::cout << "[FAIL] " << test_case.name << "\n  " << failure.what() << "\n";
    } catch (const nexus::Error &error) {
      ++failed;
      std::cout << "[FAIL] " << test_case.name << "\n  unexpected nexus::Error("
                << nexus::to_string(error.code()) << "): " << error.what() << "\n";
    } catch (const std::exception &error) {
      ++failed;
      std::cout << "[FAIL] " << test_case.name << "\n  unexpected exception: " << error.what()
                << "\n";
    }
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - started)
                           .count();
  std::cout << "\n" << passed << " passed, " << failed << " failed, " << test::check_count()
            << " checks (" << elapsed << " ms)\n";
  return failed == 0 && passed > 0 ? 0 : 1;
}
