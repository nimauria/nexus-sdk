#pragma once
// Version ordering compatible with typescript/client/src/versions.ts for both
// Nexus schemes: `semver` (MAJOR.MINOR.PATCH[-pre]) and `dotted` (1-8
// numeric components, e.g. 1.6.1.5, with optional -pre). Build metadata
// ("+build") is rejected, exactly like the server.
#include <string_view>

namespace nexus {

bool is_valid_version(std::string_view version) noexcept;

/// Returns -1, 0 or 1. Missing trailing numeric components compare as zero;
/// a version without prerelease ranks above the same version with one;
/// prerelease identifiers follow SemVer 2.0 precedence.
/// Throws Error(invalid_argument) for invalid versions.
int compare_versions(std::string_view a, std::string_view b);

} // namespace nexus
