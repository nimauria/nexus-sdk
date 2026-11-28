#pragma once
// Typed errors for the Nexus C++ client SDK.
#include <stdexcept>
#include <string>
#include <utility>

namespace nexus {

/// Error codes. The first group mirrors `TufErrorCode` in typescript/tuf/src/client.ts
/// exactly (same spelling via to_string); the second group covers transport,
/// protocol and installation concerns that only exist on the client side; the
/// third group is the lockdown of licensed products (docs/PROTOCOL.md §Lockdown),
/// spelled like the TypeScript client's codes.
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
  // --- Lockdown of licensed products and licensing (NexusClient) ---
  response_signature_invalid, ///< A5: a response is not signed for this request; it was ignored.
  endpoint_not_allowed,       ///< A2: the API or download URL is not in the signed endpoints.json.
  api_keys_unavailable,       ///< A5: the signed targets carry no usable nexus/api-keys.json.
  installation_key_missing,   ///< A6: credentials of a keyed installation without its key: register again.
  not_registered,             ///< The call needs a registered installation.
  licensing_keys_unavailable, ///< The signed targets carry no usable nexus/licensing-keys.json.
  lease_invalid,              ///< Nexus returned a lease that failed verification.
};

/// Stable snake_case identifier, e.g. "bad_signature". Matches the TS codes.
const char *to_string(ErrorCode code) noexcept;

class Error : public std::runtime_error {
public:
  Error(ErrorCode code, const std::string &message, int http_status = 0,
        std::string server_code = {})
      : std::runtime_error(message), code_(code), http_status_(http_status),
        server_code_(std::move(server_code)) {}

  ErrorCode code() const noexcept { return code_; }
  /// HTTP status that caused the error, or 0.
  int http_status() const noexcept { return http_status_; }
  /// `error.code` of a Nexus error response (e.g. "installation_key_required",
  /// "invalid_challenge", "replayed_request"), or empty.
  const std::string &server_code() const noexcept { return server_code_; }
  /// True for temporary conditions where retrying later may succeed
  /// (network, server_unavailable). Security failures are never retryable
  /// in the sense of "try the same bytes again".
  bool retryable() const noexcept {
    return code_ == ErrorCode::network || code_ == ErrorCode::server_unavailable;
  }

private:
  ErrorCode code_;
  int http_status_;
  std::string server_code_;
};

} // namespace nexus
