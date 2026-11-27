#pragma once
// Internal helpers shared by the HTTP-facing parts of the SDK.
#include "nexus/error.hpp"
#include "nexus/transport.hpp"
#include "nexus/tuf.hpp"
#include <string>

namespace nexus::detail {

/// Validates a product/component slug: ^[a-z][a-z0-9-]*[a-z0-9]$, 2..64 chars.
bool valid_slug(const std::string &value) noexcept;

/// Base URL without trailing slash. Throws Error(invalid_argument) if not http(s).
std::string normalized_base(const std::string &base_url);

/// Standard Nexus request headers: Nexus-Protocol, Accept, Authorization, User-Agent.
HttpHeaders standard_headers(const ServerConfig &config);

/// Calls the transport, converting any thrown non-nexus exception into
/// Error(network) and rejecting bodies above request.max_body_bytes.
HttpResponse send(HttpTransport &transport, const HttpRequest &request);

/// Throws the typed error for a non-2xx response:
/// 400 + error.code "unsupported_protocol" -> unsupported_protocol,
/// 401/403 -> unauthorized, 404 -> not_found, 408/429/5xx -> server_unavailable,
/// anything else -> http_error.
[[noreturn]] void throw_for_status(const HttpResponse &response, const std::string &what);

} // namespace nexus::detail
