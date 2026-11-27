#pragma once
// Typed errors for the Nexus C++ client SDK.
#include <stdexcept>
#include <string>

namespace nexus {

/// Error codes. The first group mirrors `TufErrorCode` in typescript/tuf/src/client.ts
/// exactly (same spelling via to_string); the second group covers transport,
/// protocol and installation concerns that only exist on the client side.
enum class ErrorCode {
  // --- TUF verification (shared with the TypeScript reference) ---
  malformed,
  bad_signature,
  version_mismatch,
  rollback,
  expired,
  hash_mismatch,
  length_mismatch,
  too_large,
  unavailable,
  not_found,
  // --- Client / protocol ---
  network,              ///< Transport failure (DNS, TLS, reset, timeout). Retryable.
  server_unavailable,   ///< HTTP 429/5xx. Retryable; keep running installed components.
  unsupported_protocol, ///< HTTP 400 `unsupported_protocol`: the client is too old/new.
  unauthorized,         ///< HTTP 401/403: missing/invalid installation token or licence.
  http_error,           ///< Any other unexpected HTTP status.
  offer_mismatch,       ///< Update offer disagrees with signed TUF target metadata.
  downgrade,            ///< Offer is not newer than the installed version.
  io_error,             ///< Local filesystem failure.
  cancelled,            ///< Caller cancelled the operation.
  invalid_argument,     ///< Caller supplied an invalid value (version, slug, path...).
};

/// Stable snake_case identifier, e.g. "bad_signature". Matches the TS codes.
const char *to_string(ErrorCode code) noexcept;

class Error : public std::runtime_error {
public:
  Error(ErrorCode code, const std::string &message, int http_status = 0)
      : std::runtime_error(message), code_(code), http_status_(http_status) {}

  ErrorCode code() const noexcept { return code_; }
  /// HTTP status that caused the error, or 0.
  int http_status() const noexcept { return http_status_; }
  /// True for temporary conditions where retrying later may succeed
  /// (network, server_unavailable). Security failures are never retryable
  /// in the sense of "try the same bytes again".
  bool retryable() const noexcept {
    return code_ == ErrorCode::network || code_ == ErrorCode::server_unavailable;
  }

private:
  ErrorCode code_;
  int http_status_;
};

} // namespace nexus
