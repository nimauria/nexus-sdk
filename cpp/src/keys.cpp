#include "nexus/keys.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include <algorithm>
#include <set>

namespace nexus {

std::string key_id(const nlohmann::json &key) { return sha256_hex(canonicalize(key)); }

std::optional<PublicKey> parse_public_key(const nlohmann::json &key) {
  try {
    if (!key.is_object() || key.value("keytype", "") != "ed25519" ||
        key.value("scheme", "") != "ed25519" || !key.contains("keyval") ||
        !key.at("keyval").is_object())
      return std::nullopt;
    const auto &keyval = key.at("keyval");
    if (!keyval.contains("public") || !keyval.at("public").is_string())
      return std::nullopt;
    const auto &hex = keyval.at("public").get_ref<const std::string &>();
    if (!is_lower_hex(hex, 64))
      return std::nullopt;
    const auto bytes = from_hex(hex);
    PublicKey result;
    std::copy(bytes->begin(), bytes->end(), result.raw.begin());
    result.json = key;
    result.keyid = key_id(key);
    return result;
  } catch (const std::exception &) {
    // Wrong JSON types or values that cannot be canonicalized.
    return std::nullopt;
  }
}

bool verify_signature(const PublicKey &key, std::string_view message,
                      std::string_view signature_hex) {
  if (!is_lower_hex(signature_hex, 128))
    return false;
  const auto bytes = from_hex(signature_hex);
  std::array<std::uint8_t, 64> signature{};
  std::copy(bytes->begin(), bytes->end(), signature.begin());
  return ed25519_verify(key.raw, message.data(), message.size(), signature);
}

namespace {
bool signatures_shape(const nlohmann::json &envelope) {
  if (!envelope.is_object() || !envelope.contains("signed") || !envelope.contains("signatures") ||
      !envelope.at("signatures").is_array())
    return false;
  for (const auto &s : envelope.at("signatures"))
    if (!s.is_object() || !s.contains("keyid") || !s.at("keyid").is_string() ||
        !s.contains("sig") || !s.at("sig").is_string())
      return false;
  return true;
}
} // namespace

bool verify_threshold(const nlohmann::json &envelope,
                      const std::map<std::string, nlohmann::json> &keys, const RoleKeys &role) {
  if (role.threshold < 1 || !signatures_shape(envelope))
    return false;
  const std::string bytes = canonicalize(envelope.at("signed"));
  std::set<std::string> valid;
  for (const auto &signature : envelope.at("signatures")) {
    const auto &keyid = signature.at("keyid").get_ref<const std::string &>();
    if (valid.count(keyid) ||
        std::find(role.keyids.begin(), role.keyids.end(), keyid) == role.keyids.end())
      continue;
    const auto found = keys.find(keyid);
    if (found == keys.end())
      continue;
    const auto key = parse_public_key(found->second);
    // A key whose id does not match its content is never trusted.
    if (!key || key->keyid != keyid)
      continue;
    if (verify_signature(*key, bytes, signature.at("sig").get_ref<const std::string &>()))
      valid.insert(keyid);
  }
  return static_cast<long long>(valid.size()) >= role.threshold;
}

bool verify_document(const nlohmann::json &envelope, const std::vector<PublicKey> &trusted,
                     std::string_view expected_type) {
  try {
    if (!signatures_shape(envelope))
      return false;
    const auto &signed_part = envelope.at("signed");
    if (!signed_part.is_object() || !signed_part.contains("_type") ||
        !signed_part.at("_type").is_string() ||
        signed_part.at("_type").get_ref<const std::string &>() != expected_type)
      return false;
    const std::string bytes = canonicalize(signed_part);
    for (const auto &signature : envelope.at("signatures")) {
      const auto &keyid = signature.at("keyid").get_ref<const std::string &>();
      for (const auto &key : trusted)
        if (key.keyid == keyid &&
            verify_signature(key, bytes, signature.at("sig").get_ref<const std::string &>()))
          return true;
    }
    return false;
  } catch (const Error &) {
    return false; // not canonicalizable
  }
}

} // namespace nexus
