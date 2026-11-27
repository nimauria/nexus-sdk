#pragma once
// OLPC canonical JSON, byte-identical to typescript/tuf/src/canonical.ts:
// object keys sorted by byte value and restricted to printable ASCII
// (0x20-0x7e), no insignificant whitespace, integers only (|n| <= 2^53-1),
// and inside strings only `"` and `\` are escaped; every other character,
// including control characters and non-ASCII text, is emitted as raw UTF-8.
#include <nlohmann/json.hpp>
#include <string>

namespace nexus {

/// Throws nexus::Error(ErrorCode::malformed) for floats, unsafe integers,
/// non-ASCII object keys or values that are not plain JSON.
std::string canonicalize(const nlohmann::json &value);

/// Largest integer that JavaScript represents exactly (Number.MAX_SAFE_INTEGER).
inline constexpr long long max_safe_integer = 9007199254740991LL;

/// True when `value` is a JSON integer within the JavaScript safe range.
bool is_safe_integer(const nlohmann::json &value) noexcept;

} // namespace nexus
