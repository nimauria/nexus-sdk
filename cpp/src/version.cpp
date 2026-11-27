#include "nexus/version.hpp"
#include "nexus/error.hpp"
#include <algorithm>
#include <optional>
#include <string>
#include <vector>

namespace nexus {
namespace {

struct Parsed {
  std::vector<std::string_view> numbers;
  std::vector<std::string_view> pre;
};

bool all_digits(std::string_view text) noexcept {
  return !text.empty() &&
         std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

std::vector<std::string_view> split(std::string_view text, char delimiter) {
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  while (true) {
    const auto at = text.find(delimiter, start);
    parts.push_back(text.substr(start, at == std::string_view::npos ? std::string_view::npos
                                                                    : at - start));
    if (at == std::string_view::npos)
      return parts;
    start = at + 1;
  }
}

std::optional<Parsed> parse(std::string_view text) {
  if (text.empty() || text.size() > 128 || text.find('+') != std::string_view::npos)
    return std::nullopt;
  const auto dash = text.find('-');
  Parsed parsed;
  parsed.numbers = split(text.substr(0, dash), '.');
  if (parsed.numbers.size() > 8)
    return std::nullopt;
  for (const auto part : parsed.numbers)
    if (!all_digits(part) || part.size() > 18)
      return std::nullopt;
  if (dash != std::string_view::npos) {
    parsed.pre = split(text.substr(dash + 1), '.');
    for (const auto part : parsed.pre) {
      if (part.empty())
        return std::nullopt;
      for (const char c : part)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              c == '-'))
          return std::nullopt;
    }
    if (parsed.pre.front().front() == '-')
      return std::nullopt;
  }
  return parsed;
}

int compare_numeric(std::string_view a, std::string_view b) noexcept {
  const auto trim = [](std::string_view s) {
    const auto first = s.find_first_not_of('0');
    return first == std::string_view::npos ? std::string_view{} : s.substr(first);
  };
  a = trim(a);
  b = trim(b);
  if (a.size() != b.size())
    return a.size() < b.size() ? -1 : 1;
  const int c = a.compare(b);
  return c < 0 ? -1 : (c > 0 ? 1 : 0);
}

int compare_pre(const std::vector<std::string_view> &a, const std::vector<std::string_view> &b) {
  // A version without a prerelease ranks higher than one with (semver rule).
  if (a.empty() && b.empty())
    return 0;
  if (a.empty())
    return 1;
  if (b.empty())
    return -1;
  for (std::size_t i = 0; i < std::max(a.size(), b.size()); ++i) {
    if (i >= a.size())
      return -1;
    if (i >= b.size())
      return 1;
    const bool xn = all_digits(a[i]);
    const bool yn = all_digits(b[i]);
    if (xn && yn) {
      const int d = compare_numeric(a[i], b[i]);
      if (d != 0)
        return d;
    } else if (xn) {
      return -1;
    } else if (yn) {
      return 1;
    } else if (a[i] != b[i]) {
      return a[i] < b[i] ? -1 : 1;
    }
  }
  return 0;
}

} // namespace

bool is_valid_version(std::string_view version) noexcept {
  try {
    return parse(version).has_value();
  } catch (...) {
    return false;
  }
}

int compare_versions(std::string_view a, std::string_view b) {
  const auto x = parse(a);
  const auto y = parse(b);
  if (!x || !y)
    throw Error(ErrorCode::invalid_argument,
                "Invalid version \"" + std::string(!x ? a : b) + "\"");
  const auto length = std::max(x->numbers.size(), y->numbers.size());
  for (std::size_t i = 0; i < length; ++i) {
    const std::string_view p = i < x->numbers.size() ? x->numbers[i] : std::string_view("0");
    const std::string_view q = i < y->numbers.size() ? y->numbers[i] : std::string_view("0");
    const int d = compare_numeric(p, q);
    if (d != 0)
      return d;
  }
  return compare_pre(x->pre, y->pre);
}

} // namespace nexus
