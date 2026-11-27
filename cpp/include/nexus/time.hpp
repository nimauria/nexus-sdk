#pragma once
// UTC timestamps as integer seconds since the Unix epoch.
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace nexus {

using UnixSeconds = std::int64_t;
/// Clock used for every expiry decision; tests inject a fixed clock.
using Clock = std::function<UnixSeconds()>;

UnixSeconds system_now();

/// Parses `YYYY-MM-DDTHH:MM:SSZ` (the TUF expiry format). When
/// `allow_fraction` is true an optional `.fff...` before `Z` is accepted and
/// truncated (JavaScript `toISOString()` output). Calendar values are
/// validated strictly; nullopt on any deviation.
std::optional<UnixSeconds> parse_utc(std::string_view text, bool allow_fraction = false);

/// Formats as `YYYY-MM-DDTHH:MM:SSZ`.
std::string format_utc(UnixSeconds seconds);

} // namespace nexus
