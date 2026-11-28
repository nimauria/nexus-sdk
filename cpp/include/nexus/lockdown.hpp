#pragma once
// Client side of the lockdown for licensed products (docs/PROTOCOL.md
// §Lockdown), byte-compatible with typescript/client/src/lockdown.ts: the
// installation key and registration proof (A6), request signatures (A6),
// response signatures (A5), the signed endpoint configuration (A2), the
// revocation list (C) and the integrity tree digest (A7). Free products
// (`licensingMode: none`) never use any of this.
//
// These are the building blocks; nexus::NexusClient (client.hpp) applies them.
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "nexus/keys.hpp"
#include "nexus/time.hpp"

namespace nexus {

inline constexpr const char *endpoints_target = "nexus/endpoints.json";
inline constexpr const char *api_keys_target = "nexus/api-keys.json";
inline constexpr const char *revocations_target = "nexus/revocations.json";

inline constexpr const char *request_signature_header = "Nexus-Signature";
inline constexpr const char *request_nonce_header = "Nexus-Request-Nonce";
inline constexpr const char *response_signature_header = "Nexus-Response-Signature";

/// A8: a local clock this far behind the time high-water mark makes cached trust stale.
inline constexpr UnixSeconds clock_rollback_tolerance = 24 * 3600;

/// 16 random bytes from the OS CSPRNG, base64url (22 characters).
std::string new_nonce();

/// True for a protocol nonce: 16-64 characters of [A-Za-z0-9_-].
bool is_valid_nonce(std::string_view nonce) noexcept;

/// `nexus-req:v1\nMETHOD\npath?query\nts\nnonce\nsha256hex(body)` (METHOD upper-cased).
std::string request_signing_message(std::string_view method, std::string_view target,
                                    UnixSeconds ts, std::string_view nonce,
                                    std::string_view body);

/// `nexus-resp:v1\nstatus\nnonce\nts\nsha256hex(body)`
std::string response_signing_message(int status, std::string_view nonce, UnixSeconds ts,
                                     std::string_view body);

/// `nexus-register:v1\nproduct\nchallenge\npublicKey(base64url)`
std::string registration_proof_message(std::string_view product, std::string_view challenge,
                                       std::string_view public_key);

/// Parses `k=v,k=v` header parameters: keys [a-z]{1,16}, keys and values
/// trimmed. nullopt when empty, longer than 1024 characters, malformed or
/// when a key repeats.
std::optional<std::map<std::string, std::string>> parse_signature_params(std::string_view header);

/// The request target that is signed: `path?query` of an absolute URL, as it
/// appears on the request line (no fragment). "/" when the URL has no path.
std::string request_target(std::string_view url);

/// An Ed25519 key pair generated in software (A6 installation key; also
/// used for the optional licence device key). Never derived from hardware
/// identifiers. The secret is wiped when the object is destroyed.
class InstallationKey {
public:
  /// A new key from the OS CSPRNG.
  static InstallationKey generate();
  static InstallationKey from_seed(const std::array<std::uint8_t, 32> &seed);
  /// RFC 8410 PKCS#8 DER of an Ed25519 private key (the 48-byte form Node's
  /// `KeyObject.export({ format: 'der', type: 'pkcs8' })` produces).
  static std::optional<InstallationKey> from_pkcs8(std::string_view der);

  InstallationKey(const InstallationKey &other);
  InstallationKey &operator=(const InstallationKey &other);
  ~InstallationKey();

  /// RFC 8410 PKCS#8 DER (48 bytes). Secret: store it owner-only.
  std::string pkcs8() const;
  /// Raw 32-byte public key, base64url (43 characters), as sent at registration.
  const std::string &public_key() const noexcept { return public_key_b64_; }
  const std::array<std::uint8_t, 32> &raw_public_key() const noexcept { return public_; }
  /// TUF key id of the public key (`keyid` in Nexus-Signature).
  const std::string &key_id() const noexcept { return key_id_; }
  /// Ed25519 signature over the UTF-8 bytes of `message`, base64url (86 characters).
  std::string sign_text(std::string_view message) const;
  /// Registration proof over registration_proof_message(product, challenge, public_key()).
  std::string proof(std::string_view product, std::string_view challenge) const;
  /// `Nexus-Signature` value: `keyid=<id>,ts=<ts>,nonce=<nonce>,sig=<base64url>`.
  std::string signature_header(std::string_view method, std::string_view target, UnixSeconds ts,
                               std::string_view nonce, std::string_view body) const;

private:
  InstallationKey() = default;
  void init(const std::array<std::uint8_t, 32> &seed);
  std::array<std::uint8_t, 64> secret_{};
  std::array<std::uint8_t, 32> public_{};
  std::string public_key_b64_;
  std::string key_id_;
};

/// The TUF form of a raw Ed25519 public key: {"keytype","keyval":{"public":hex},"scheme"}.
nlohmann::json tuf_key_from_raw(const std::array<std::uint8_t, 32> &raw);

struct ResponseSignatureCheck {
  bool ok = false;
  /// Empty when ok; otherwise "missing", "malformed", "unknown_key" or "bad_signature".
  std::string reason;
  std::string keyid;
  UnixSeconds ts = 0;
};

/// A5: verifies a `Nexus-Response-Signature` header for the nonce of this
/// request against the trusted API keys. `body` is the exact response bytes.
ResponseSignatureCheck check_response_signature(std::string_view header, int status,
                                                std::string_view nonce, std::string_view body,
                                                const std::vector<PublicKey> &keys);

// ------------------------------------------------------------ signed documents

struct EndpointPin {
  std::string host;
  std::vector<std::string> spki_sha256;
};

/// `nexus/endpoints.json` (A2).
struct EndpointsDocument {
  long long version = 0;
  std::string product;
  std::vector<std::string> api;
  std::vector<std::string> downloads;
  std::vector<EndpointPin> pins;
};

/// `nexus/api-keys.json` (A5): active and retired API response keys.
struct ApiKeysDocument {
  long long version = 0;
  std::string product;
  std::vector<PublicKey> keys;
};

/// `nexus/revocations.json` (C).
struct RevocationsDocument {
  long long version = 0;
  std::string product;
  std::vector<std::string> licences;
  std::vector<std::string> installations;
  std::vector<std::string> installation_keys;
};

/// Parse the signed documents (the bytes must already match their signed
/// target). Throw Error(malformed) for another `_type`, another product, a
/// version below 1 or malformed fields, exactly where the TS parsers throw.
EndpointsDocument parse_endpoints(std::string_view bytes, std::string_view product);
ApiKeysDocument parse_api_keys(std::string_view bytes, std::string_view product);
RevocationsDocument parse_revocations(std::string_view bytes, std::string_view product);

/// Normalised form used to compare a configured URL with an allowlisted one:
/// lower-cased `scheme://host[:port]path` with the default port and trailing
/// slashes removed (no query, fragment or credentials). Throws
/// Error(invalid_argument) when `url` is not an absolute http(s) URL.
std::string endpoint_key(std::string_view url);

/// `scheme://host[:port]` of an absolute http(s) URL (lower-cased, default port
/// omitted). Throws Error(invalid_argument).
std::string url_origin(std::string_view url);

// ------------------------------------------------------------ integrity (A7)

struct TreeFile {
  std::string path;   ///< Archive member path (`./` prefixes and `\` are normalised).
  std::string sha256; ///< Hex SHA-256 of the file.
};

/// Tree digest of an installed package: sha256 over the lines
/// `"<path>\0<sha256hex>\n"` of every regular file, sorted by path (byte
/// order). Nexus signs the expected value as `custom.nexus.treeDigest`.
std::string tree_digest(std::vector<TreeFile> files);

} // namespace nexus
