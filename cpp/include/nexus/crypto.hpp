#pragma once
// Hashing and signature verification. Primitives come from vetted libraries
// (PicoSHA2 for SHA-256, Monocypher's crypto_ed25519_check for Ed25519);
// nothing here implements cryptography itself.
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nexus {

/// Lowercase hex encoding.
std::string to_hex(const std::uint8_t *data, std::size_t size);
/// Decodes lowercase or uppercase hex; nullopt on odd length or invalid digits.
std::optional<std::vector<std::uint8_t>> from_hex(std::string_view hex);
/// True when `text` is exactly `length` lowercase hex digits.
bool is_lower_hex(std::string_view text, std::size_t length);

/// Equality without early exit on the first differing byte (length is not secret).
bool constant_time_equal(std::string_view a, std::string_view b) noexcept;

/// Incremental SHA-256.
class Sha256 {
public:
  Sha256();
  ~Sha256();
  Sha256(const Sha256 &) = delete;
  Sha256 &operator=(const Sha256 &) = delete;
  void update(const void *data, std::size_t size);
  void update(std::string_view data) { update(data.data(), data.size()); }
  /// Finalises and returns the lowercase hex digest. The object must not be reused.
  std::string finish_hex();

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

std::string sha256_hex(std::string_view data);

struct FileDigest {
  std::uint64_t length = 0;
  std::string sha256;
};

/// Streams a file through SHA-256 in fixed-size chunks (constant memory).
/// `cancelled` is polled between chunks. Throws nexus::Error(io_error/cancelled).
FileDigest hash_file(const std::filesystem::path &path,
                     const std::function<bool()> &cancelled = {});

/// RFC 8032 Ed25519 verification (SHA-512). Returns false for any invalid input.
bool ed25519_verify(const std::array<std::uint8_t, 32> &public_key, const void *message,
                    std::size_t message_size, const std::array<std::uint8_t, 64> &signature);

/// RFC 8032 Ed25519 key pair from a 32-byte seed (Monocypher
/// crypto_ed25519_key_pair). `secret_key` is seed || public key.
void ed25519_key_pair(const std::array<std::uint8_t, 32> &seed,
                      std::array<std::uint8_t, 64> &secret_key,
                      std::array<std::uint8_t, 32> &public_key);

/// RFC 8032 Ed25519 signature (deterministic) with a secret key from ed25519_key_pair.
std::array<std::uint8_t, 64> ed25519_sign(const std::array<std::uint8_t, 64> &secret_key,
                                          const void *message, std::size_t message_size);

/// Overwrites secret material (Monocypher crypto_wipe; not optimised away).
void secure_wipe(void *data, std::size_t size) noexcept;

/// Fills `data` from the operating system's CSPRNG (BCryptGenRandom on
/// Windows, getrandom(2) / getentropy(3) or /dev/urandom elsewhere). Throws
/// Error(io_error) when no secure source is available; never falls back to a
/// weaker generator.
void secure_random(void *data, std::size_t size);

/// Base64url without padding (RFC 4648 §5), as used by the Nexus protocol.
std::string base64url_encode(const std::uint8_t *data, std::size_t size);
/// Decodes unpadded base64url. Like Node's Buffer.from(text, "base64url"),
/// unused low bits of the last character are ignored. nullopt on characters
/// outside the alphabet, padding or an impossible length (4n+1).
std::optional<std::vector<std::uint8_t>> base64url_decode(std::string_view text);

} // namespace nexus
