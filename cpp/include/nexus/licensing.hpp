#pragma once
// Licence lease verification for restricted products (docs/PROTOCOL.md,
// "Licence lease"). Licensing keys are trusted only through the signed TUF
// target `nexus/licensing-keys.json`; a lease is a TUF-style envelope signed
// by one of those keys over canonical JSON.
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
  std::string reason;            ///< Why the lease is invalid (empty otherwise).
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

} // namespace nexus
