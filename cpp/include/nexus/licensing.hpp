#pragma once
// Licence lease verification for restricted products (docs/PROTOCOL.md,
// "Licence lease"). Licensing keys are trusted only through the signed TUF
// target `nexus/licensing-keys.json`; a lease is a TUF-style envelope signed
// by one of those keys over canonical JSON.
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <nlohmann/json.hpp>
#include "nexus/keys.hpp"
#include "nexus/time.hpp"
#include "nexus/transport.hpp"
#include "nexus/tuf.hpp"

namespace nexus {

inline constexpr const char *licensing_keys_target = "nexus/licensing-keys.json";
inline constexpr const char *lease_type = "nexus-licence-lease";

struct LicensingKeys {
  std::vector<PublicKey> keys;
  /// Verifies `bytes` against the signed target (length + sha256) and parses
  /// `{ "keys": [TufKey, ...] }`. Throws Error(length_mismatch/hash_mismatch/malformed).
  static LicensingKeys from_target_bytes(const TargetFile &target, const std::string &bytes);
};

/// Fetches `nexus/licensing-keys.json` through the downloads endpoint
/// (`{base}/downloads/v1/{product}/{sha256}/licensing-keys.json`), verifies
/// it against freshly refreshed TUF targets and caches the verified bytes in
/// `store` under "licensing-keys" for offline use.
LicensingKeys fetch_licensing_keys(HttpTransport &transport, const ServerConfig &config,
                                   const TufClient &tuf, TrustStore &store);

/// Offline: loads the cached bytes and verifies them against the last
/// verified (possibly expired) targets. nullopt when nothing usable is cached.
std::optional<LicensingKeys> cached_licensing_keys(TufClient &tuf, TrustStore &store);

enum class LeaseState { valid, refresh_due, expired, invalid };
const char *to_string(LeaseState state) noexcept;

struct LeaseVerification {
  LeaseState state = LeaseState::invalid;
  /// verify_lease: why the lease is invalid, as text (empty otherwise).
  /// evaluate_lease / NexusClient::verify_lease: the machine-readable reason
  /// of the TypeScript client for anything but `valid` (e.g. "bad_signature",
  /// "signing_key_revoked", "licence_revoked", "refresh_due", "clock_behind").
  std::string reason;
  nlohmann::json lease;          ///< `signed` document when the signature verified.
  UnixSeconds issued_at = 0, refresh_after = 0, valid_until = 0;
  std::string licence_status;    ///< "active", "suspended", "revoked", "expired".
  std::vector<std::string> features;
};

/// Verifies a lease envelope (JSON text). Never throws for bad input: any
/// problem yields state == invalid with a reason. Checks: JSON shape,
/// `_type`, spec == 1, signature by a licensing key, installationId (and
/// product when non-empty), timestamps; then valid / refresh_due (now >=
/// refreshAfter) / expired (now >= validUntil). The licence status inside
/// the lease is reported separately; products apply their own enforcement.
LeaseVerification verify_lease(std::string_view envelope_json, const LicensingKeys &keys,
                               std::string_view installation_id, std::string_view product,
                               UnixSeconds now);

/// What a lease must match (evaluateLease in typescript/client/src/lease.ts).
struct LeaseExpectation {
  std::vector<PublicKey> keys;
  std::string product;
  std::string installation_id;
  /// Accepted ids of this installation's device key (device_key_ids), or
  /// nullopt when no device key is held.
  std::optional<std::vector<std::string>> device_key_ids;
  UnixSeconds now = 0;
  /// Tolerated clock skew for `issuedAt` in the future.
  UnixSeconds clock_skew = 300;
};

/// Pure, offline lease evaluation with the TypeScript client's rules and
/// reason codes (never throws): `malformed`, `wrong_type`, `no_trusted_keys`,
/// `bad_signature`, `unsupported_spec`, `wrong_product`, `wrong_installation`,
/// `wrong_device`, `licence_suspended` / `licence_revoked` (invalid),
/// `not_yet_valid`, `licence_expired` / `lease_expired` (expired),
/// `unknown_status`, `refresh_due`; valid has an empty reason. Unlike
/// verify_lease, a suspended or revoked licence makes the lease invalid.
LeaseVerification evaluate_lease(const nlohmann::json &envelope, const LeaseExpectation &expected);

/// Ids under which a device key may appear in `lease.deviceKeyId`: its TUF key
/// id and the SHA-256 of the raw 32-byte public key.
std::vector<std::string> device_key_ids(const std::array<std::uint8_t, 32> &raw_public_key);

/// `nexus-activation:v1:<installationId>:<KEY-UPPERCASE>`, signed by a device key at activation.
std::string activation_challenge(std::string_view installation_id, std::string_view licence_key);

} // namespace nexus
