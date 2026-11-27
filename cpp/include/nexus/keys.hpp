#pragma once
// TUF keys and signed envelopes (mirrors typescript/tuf/src/keys.ts,
// metadata.ts verifyThreshold and documents.ts verifyDocument).
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <nlohmann/json.hpp>

namespace nexus {

/// An Ed25519 TUF key: {"keytype":"ed25519","scheme":"ed25519","keyval":{"public":"<64 hex>"}}.
struct PublicKey {
  std::string keyid;                    ///< sha256(canonical(json)), lowercase hex.
  std::array<std::uint8_t, 32> raw{};   ///< Raw Ed25519 public key.
  nlohmann::json json;                  ///< The key object exactly as published.
};

/// keyid = SHA-256 of the canonical JSON key object (TUF convention).
std::string key_id(const nlohmann::json &key);

/// Parses an Ed25519 TUF key. nullopt for unsupported types or malformed keys.
std::optional<PublicKey> parse_public_key(const nlohmann::json &key);

/// Verifies a hex signature (128 lowercase hex digits) over `message`.
bool verify_signature(const PublicKey &key, std::string_view message, std::string_view signature_hex);

struct RoleKeys {
  std::vector<std::string> keyids;
  long long threshold = 0;
};

/// Counts valid signatures over canonical(envelope.signed) by distinct keys
/// listed in `role` and present in `keys` (whose keyid must match their
/// content). Unknown keyids and duplicates are ignored, never double counted.
bool verify_threshold(const nlohmann::json &envelope,
                      const std::map<std::string, nlohmann::json> &keys, const RoleKeys &role);

/// Signed documents outside the TUF hierarchy (licence leases): true when
/// `signed._type == expected_type` and at least one signature is valid for
/// one of the trusted keys.
bool verify_document(const nlohmann::json &envelope, const std::vector<PublicKey> &trusted,
                     std::string_view expected_type);

} // namespace nexus
