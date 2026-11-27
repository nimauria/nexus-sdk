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

} // namespace nexus
