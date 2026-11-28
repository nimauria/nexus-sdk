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
#include "monocypher/monocypher.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__) && defined(__has_include) &&                                               \
    (!defined(__ANDROID__) || __ANDROID_API__ >= 28)
#if __has_include(<sys/random.h>)
#include <sys/random.h>
#define NEXUS_HAVE_GETRANDOM 1
#endif
#elif defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__)
#include <sys/random.h>
#define NEXUS_HAVE_GETENTROPY 1
#endif
#endif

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

void ed25519_key_pair(const std::array<std::uint8_t, 32> &seed,
                      std::array<std::uint8_t, 64> &secret_key,
                      std::array<std::uint8_t, 32> &public_key) {
  // crypto_ed25519_key_pair wipes the seed it is given: pass a copy.
  std::array<std::uint8_t, 32> copy = seed;
  crypto_ed25519_key_pair(secret_key.data(), public_key.data(), copy.data());
  crypto_wipe(copy.data(), copy.size());
}

std::array<std::uint8_t, 64> ed25519_sign(const std::array<std::uint8_t, 64> &secret_key,
                                          const void *message, std::size_t message_size) {
  std::array<std::uint8_t, 64> signature{};
  crypto_ed25519_sign(signature.data(), secret_key.data(),
                      static_cast<const std::uint8_t *>(message), message_size);
  return signature;
}

void secure_wipe(void *data, std::size_t size) noexcept { crypto_wipe(data, size); }

void secure_random(void *data, std::size_t size) {
  auto *out = static_cast<std::uint8_t *>(data);
#if defined(_WIN32)
  while (size > 0) {
    const ULONG chunk = size > 0x10000000u ? 0x10000000u : static_cast<ULONG>(size);
    if (!BCRYPT_SUCCESS(
            BCryptGenRandom(nullptr, out, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
      throw Error(ErrorCode::io_error, "BCryptGenRandom failed");
    out += chunk;
    size -= chunk;
  }
#else
#if defined(NEXUS_HAVE_GETRANDOM)
  while (size > 0) {
    const ssize_t got = ::getrandom(out, size, 0);
    if (got < 0) {
      if (errno == EINTR)
        continue;
      if (errno == ENOSYS)
        break; // old kernel: use /dev/urandom below
      throw Error(ErrorCode::io_error, "getrandom failed");
    }
    out += got;
    size -= static_cast<std::size_t>(got);
  }
#elif defined(NEXUS_HAVE_GETENTROPY)
  while (size > 0) {
    const std::size_t chunk = size > 256 ? 256 : size;
    if (::getentropy(out, chunk) != 0)
      throw Error(ErrorCode::io_error, "getentropy failed");
    out += chunk;
    size -= chunk;
  }
#endif
  if (size > 0) {
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
      throw Error(ErrorCode::io_error, "No secure random source is available");
    while (size > 0) {
      const ssize_t got = ::read(fd, out, size);
      if (got < 0 && errno == EINTR)
        continue;
      if (got <= 0) {
        ::close(fd);
        throw Error(ErrorCode::io_error, "Cannot read /dev/urandom");
      }
      out += got;
      size -= static_cast<std::size_t>(got);
    }
    ::close(fd);
  }
#endif
}

namespace {
constexpr char base64url_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int base64url_value(char c) noexcept {
  if (c >= 'A' && c <= 'Z')
    return c - 'A';
  if (c >= 'a' && c <= 'z')
    return c - 'a' + 26;
  if (c >= '0' && c <= '9')
    return c - '0' + 52;
  if (c == '-')
    return 62;
  if (c == '_')
    return 63;
  return -1;
}
} // namespace

std::string base64url_encode(const std::uint8_t *data, std::size_t size) {
  std::string out;
  out.reserve((size * 4 + 2) / 3);
  std::size_t i = 0;
  for (; i + 3 <= size; i += 3) {
    const std::uint32_t v = (std::uint32_t{data[i]} << 16) | (std::uint32_t{data[i + 1]} << 8) |
                            std::uint32_t{data[i + 2]};
    out.push_back(base64url_alphabet[(v >> 18) & 63]);
    out.push_back(base64url_alphabet[(v >> 12) & 63]);
    out.push_back(base64url_alphabet[(v >> 6) & 63]);
    out.push_back(base64url_alphabet[v & 63]);
  }
  if (size - i == 1) {
    const std::uint32_t v = std::uint32_t{data[i]} << 16;
    out.push_back(base64url_alphabet[(v >> 18) & 63]);
    out.push_back(base64url_alphabet[(v >> 12) & 63]);
  } else if (size - i == 2) {
    const std::uint32_t v = (std::uint32_t{data[i]} << 16) | (std::uint32_t{data[i + 1]} << 8);
    out.push_back(base64url_alphabet[(v >> 18) & 63]);
    out.push_back(base64url_alphabet[(v >> 12) & 63]);
    out.push_back(base64url_alphabet[(v >> 6) & 63]);
  }
  return out;
}

std::optional<std::vector<std::uint8_t>> base64url_decode(std::string_view text) {
  if (text.size() % 4 == 1)
    return std::nullopt;
  std::vector<std::uint8_t> out;
  out.reserve(text.size() * 3 / 4);
  std::uint32_t buffer = 0;
  int bits = 0;
  for (const char c : text) {
    const int value = base64url_value(c);
    if (value < 0)
      return std::nullopt;
    buffer = ((buffer << 6) | static_cast<std::uint32_t>(value)) & 0xffffffu;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xff));
    }
  }
  return out; // leftover bits (< 8) are ignored, as in Node
}

} // namespace nexus
