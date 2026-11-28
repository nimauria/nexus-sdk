#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include <fstream>

#if defined(_MSC_VER)
#pragma warning(push, 0)
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wold-style-cast"
#if !defined(__clang__)
// GCC-only warning group: clang rejects unknown groups under -Werror.
#pragma GCC diagnostic ignored "-Wuseless-cast"
#endif
#endif
#include "picosha2/picosha2.h"
#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#include "monocypher/monocypher-ed25519.h"

namespace nexus {

std::string to_hex(const std::uint8_t *data, std::size_t size) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2);
  for (std::size_t i = 0; i < size; ++i) {
    out.push_back(digits[data[i] >> 4]);
    out.push_back(digits[data[i] & 0x0f]);
  }
  return out;
}

namespace {
int hex_value(char c) noexcept {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}
} // namespace

std::optional<std::vector<std::uint8_t>> from_hex(std::string_view hex) {
  if (hex.size() % 2 != 0)
    return std::nullopt;
  std::vector<std::uint8_t> out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = hex_value(hex[2 * i]);
    const int lo = hex_value(hex[2 * i + 1]);
    if (hi < 0 || lo < 0)
      return std::nullopt;
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return out;
}

bool is_lower_hex(std::string_view text, std::size_t length) {
  if (text.size() != length)
    return false;
  for (const char c : text)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return false;
  return true;
}

bool constant_time_equal(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size())
    return false;
  unsigned char diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i)
    diff = static_cast<unsigned char>(diff | (static_cast<unsigned char>(a[i]) ^
                                              static_cast<unsigned char>(b[i])));
  return diff == 0;
}

struct Sha256::Impl {
  picosha2::hash256_one_by_one hasher;
  bool finished = false;
};

Sha256::Sha256() : impl_(std::make_unique<Impl>()) { impl_->hasher.init(); }
Sha256::~Sha256() = default;

void Sha256::update(const void *data, std::size_t size) {
  if (impl_->finished)
    throw Error(ErrorCode::invalid_argument, "SHA-256 context already finished");
  const auto *bytes = static_cast<const unsigned char *>(data);
  impl_->hasher.process(bytes, bytes + size);
}

std::string Sha256::finish_hex() {
  if (impl_->finished)
    throw Error(ErrorCode::invalid_argument, "SHA-256 context already finished");
  impl_->finished = true;
  impl_->hasher.finish();
  std::array<std::uint8_t, 32> digest{};
  impl_->hasher.get_hash_bytes(digest.begin(), digest.end());
  return to_hex(digest.data(), digest.size());
}

std::string sha256_hex(std::string_view data) {
  Sha256 hash;
  hash.update(data);
  return hash.finish_hex();
}

FileDigest hash_file(const std::filesystem::path &path, const std::function<bool()> &cancelled) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream)
    throw Error(ErrorCode::io_error, "Cannot open file for hashing: " + path.u8string());
  std::vector<char> buffer(256 * 1024);
  Sha256 hash;
  FileDigest result;
  while (stream) {
    if (cancelled && cancelled())
      throw Error(ErrorCode::cancelled, "Hashing cancelled");
    stream.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const auto got = static_cast<std::size_t>(stream.gcount());
    hash.update(buffer.data(), got);
    result.length += got;
  }
  if (!stream.eof())
    throw Error(ErrorCode::io_error, "Error while reading file: " + path.u8string());
  result.sha256 = hash.finish_hex();
  return result;
}

bool ed25519_verify(const std::array<std::uint8_t, 32> &public_key, const void *message,
                    std::size_t message_size, const std::array<std::uint8_t, 64> &signature) {
  // Monocypher's crypto_ed25519_check: RFC 8032 Ed25519 (SHA-512); rejects
  // non-canonical S and invalid points. Returns 0 on success.
  return crypto_ed25519_check(signature.data(), public_key.data(),
                              static_cast<const std::uint8_t *>(message), message_size) == 0;
}

} // namespace nexus
