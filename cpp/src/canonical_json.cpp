#include "nexus/canonical_json.hpp"
#include "nexus/error.hpp"
#include <algorithm>
#include <vector>

namespace nexus {

bool is_safe_integer(const nlohmann::json &value) noexcept {
  if (value.is_number_unsigned())
    return value.get<std::uint64_t>() <= static_cast<std::uint64_t>(max_safe_integer);
  if (value.is_number_integer()) {
    const auto v = value.get<std::int64_t>();
    return v >= -max_safe_integer && v <= max_safe_integer;
  }
  return false;
}

namespace {

void quote(std::string &out, const std::string &text) {
  out.push_back('"');
  for (const char c : text) {
    if (c == '\\' || c == '"')
      out.push_back('\\');
    out.push_back(c);
  }
  out.push_back('"');
}

bool ascii_key(const std::string &key) noexcept {
  return std::all_of(key.begin(), key.end(), [](char c) {
    const auto u = static_cast<unsigned char>(c);
    return u >= 0x20 && u <= 0x7e;
  });
}

void encode(std::string &out, const nlohmann::json &value, int depth) {
  if (depth > 256)
    throw Error(ErrorCode::malformed, "Canonical JSON nesting is too deep.");
  switch (value.type()) {
  case nlohmann::json::value_t::null:
    out += "null";
    return;
  case nlohmann::json::value_t::boolean:
    out += value.get<bool>() ? "true" : "false";
    return;
  case nlohmann::json::value_t::number_integer:
  case nlohmann::json::value_t::number_unsigned:
    if (!is_safe_integer(value))
      throw Error(ErrorCode::malformed, "Canonical JSON permits only safe integers.");
    out += value.is_number_unsigned() ? std::to_string(value.get<std::uint64_t>())
                                      : std::to_string(value.get<std::int64_t>());
    return;
  case nlohmann::json::value_t::number_float:
    throw Error(ErrorCode::malformed, "Canonical JSON permits only safe integers.");
  case nlohmann::json::value_t::string:
    quote(out, value.get_ref<const std::string &>());
    return;
  case nlohmann::json::value_t::array: {
    out.push_back('[');
    bool first = true;
    for (const auto &item : value) {
      if (!first)
        out.push_back(',');
      first = false;
      encode(out, item, depth + 1);
    }
    out.push_back(']');
    return;
  }
  case nlohmann::json::value_t::object: {
    // nlohmann's default object is a std::map (already byte-ordered), but sort
    // explicitly so the encoder stays correct for any json flavour.
    std::vector<const std::string *> keys;
    keys.reserve(value.size());
    for (auto it = value.begin(); it != value.end(); ++it)
      keys.push_back(&it.key());
    std::sort(keys.begin(), keys.end(),
              [](const std::string *a, const std::string *b) { return *a < *b; });
    out.push_back('{');
    bool first = true;
    for (const auto *key : keys) {
      if (!ascii_key(*key))
        throw Error(ErrorCode::malformed, "Object key \"" + *key + "\" is not ASCII.");
      if (!first)
        out.push_back(',');
      first = false;
      quote(out, *key);
      out.push_back(':');
      encode(out, value.at(*key), depth + 1);
    }
    out.push_back('}');
    return;
  }
  default:
    throw Error(ErrorCode::malformed, "Value cannot be canonicalized.");
  }
}

} // namespace

std::string canonicalize(const nlohmann::json &value) {
  std::string out;
  encode(out, value, 0);
  return out;
}

} // namespace nexus
