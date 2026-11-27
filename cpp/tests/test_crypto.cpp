// SHA-256 (FIPS 180-2 / NIST vectors), Ed25519 (RFC 8032 §7.1), hex, time and versions.
#include "support.hpp"

using namespace nexus;

namespace {
std::array<std::uint8_t, 32> key32(const std::string &hex) {
  const auto bytes = from_hex(hex);
  std::array<std::uint8_t, 32> out{};
  std::copy(bytes->begin(), bytes->end(), out.begin());
  return out;
}
std::array<std::uint8_t, 64> sig64(const std::string &hex) {
  const auto bytes = from_hex(hex);
  std::array<std::uint8_t, 64> out{};
  std::copy(bytes->begin(), bytes->end(), out.begin());
  return out;
}
struct Rfc8032Vector {
  const char *public_key;
  const char *message;
  const char *signature;
};
// RFC 8032 section 7.1, TEST 1-3 (public key, message, signature).
const Rfc8032Vector rfc8032[] = {
    {"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b"
     "46bd25bf5f0595bbe24655141438e7a100b"},
    {"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11"
     "d8c387b2eaeb4302aeeb00d291612bb0c00"},
    {"fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc"
     "6594a7c15e9716ed28dc027beceea1ec40a"},
};
} // namespace

TEST_CASE(sha256_nist_vectors) {
  CHECK_EQ(sha256_hex(""), std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
  CHECK_EQ(sha256_hex("abc"), std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  CHECK_EQ(sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
           std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
  // One million 'a', fed incrementally in uneven chunks.
  Sha256 hash;
  const std::string chunk(997, 'a');
  std::size_t remaining = 1000000;
  while (remaining > 0) {
    const auto n = std::min(remaining, chunk.size());
    hash.update(chunk.data(), n);
    remaining -= n;
  }
  CHECK_EQ(hash.finish_hex(),
           std::string("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

TEST_CASE(sha256_streaming_file) {
  test::TempDir dir;
  const auto file = dir.path / "payload.bin";
  std::string data;
  for (int i = 0; i < 700000; ++i)
    data.push_back(static_cast<char>((i * 7 + 3) & 0xff));
  write_file_atomic(file, data);
  const auto digest = hash_file(file);
  CHECK_EQ(digest.length, static_cast<std::uint64_t>(data.size()));
  CHECK_EQ(digest.sha256, sha256_hex(data));
  CHECK_ERROR(ErrorCode::cancelled, hash_file(file, [] { return true; }));
  CHECK_ERROR(ErrorCode::io_error, hash_file(dir.path / "missing.bin"));
}

TEST_CASE(ed25519_rfc8032_vectors) {
  for (const auto &v : rfc8032) {
    const auto message = *from_hex(v.message);
    CHECK(ed25519_verify(key32(v.public_key), message.data(), message.size(), sig64(v.signature)));
  }
}

TEST_CASE(ed25519_rejects_tampering) {
  const auto &v = rfc8032[2];
  auto message = *from_hex(v.message);
  const auto key = key32(v.public_key);
  auto signature = sig64(v.signature);
  // Flipped message bit.
  message[0] ^= 0x01;
  CHECK(!ed25519_verify(key, message.data(), message.size(), signature));
  message[0] ^= 0x01;
  // Flipped signature bits in R and in S.
  signature[3] ^= 0x40;
  CHECK(!ed25519_verify(key, message.data(), message.size(), signature));
  signature[3] ^= 0x40;
  signature[40] ^= 0x02;
  CHECK(!ed25519_verify(key, message.data(), message.size(), signature));
  signature[40] ^= 0x02;
  // Another vector's public key.
  CHECK(!ed25519_verify(key32(rfc8032[1].public_key), message.data(), message.size(), signature));
  // Non-canonical S (S + L): must be rejected (malleability).
  auto malleable = signature;
  static const std::uint8_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
                                     0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                                     0,    0,    0,    0,    0,    0,    0,    0,
                                     0,    0,    0,    0,    0,    0,    0,    0x10};
  unsigned carry = 0;
  for (int i = 0; i < 32; ++i) {
    const unsigned sum = malleable[32 + i] + L[i] + carry;
    malleable[32 + i] = static_cast<std::uint8_t>(sum & 0xff);
    carry = sum >> 8;
  }
  CHECK(!ed25519_verify(key, message.data(), message.size(), malleable));
  CHECK(ed25519_verify(key, message.data(), message.size(), signature));
}

TEST_CASE(tuf_signature_hex_rules) {
  PublicKey key;
  key.raw = key32(rfc8032[0].public_key);
  const std::string sig = rfc8032[0].signature;
  CHECK(verify_signature(key, "", sig));
  std::string upper = sig;
  std::transform(upper.begin(), upper.end(), upper.begin(),
                 [](char c) { return static_cast<char>(std::toupper(static_cast<unsigned char>(c))); });
  CHECK(!verify_signature(key, "", upper)); // TS requires lowercase hex
  CHECK(!verify_signature(key, "", sig.substr(2)));
  CHECK(!verify_signature(key, "", "zz" + sig.substr(2)));
  const auto parsed = parse_public_key(
      {{"keytype", "ed25519"}, {"scheme", "ed25519"}, {"keyval", {{"public", rfc8032[0].public_key}}}});
  CHECK(parsed.has_value());
  CHECK(!parse_public_key({{"keytype", "rsa"}, {"scheme", "ed25519"}, {"keyval", {{"public", rfc8032[0].public_key}}}}));
  CHECK(!parse_public_key({{"keytype", "ed25519"}, {"scheme", "ed25519"}, {"keyval", {{"public", "abcd"}}}}));
}

TEST_CASE(hex_helpers) {
  const std::uint8_t data[] = {0x00, 0x7f, 0x80, 0xff};
  CHECK_EQ(to_hex(data, 4), std::string("007f80ff"));
  CHECK(from_hex("007F80ff").has_value());
  CHECK(!from_hex("0").has_value());
  CHECK(!from_hex("0g").has_value());
  CHECK(is_lower_hex("00ff", 4));
  CHECK(!is_lower_hex("00FF", 4));
  CHECK(constant_time_equal("abc", "abc"));
  CHECK(!constant_time_equal("abc", "abd"));
  CHECK(!constant_time_equal("abc", "ab"));
}

TEST_CASE(utc_timestamps) {
  CHECK_EQ(*parse_utc("1970-01-01T00:00:00Z"), 0LL);
  CHECK_EQ(*parse_utc("2026-06-01T00:00:00Z"), 1780272000LL);
  CHECK_EQ(*parse_utc("2024-02-29T23:59:59Z"), 1709251199LL);
  CHECK_EQ(format_utc(1780272000), std::string("2026-06-01T00:00:00Z"));
  CHECK_EQ(format_utc(1709251199), std::string("2024-02-29T23:59:59Z"));
  CHECK(!parse_utc("2026-06-01T00:00:00.123Z").has_value());
  CHECK_EQ(*parse_utc("2026-06-01T00:00:00.999Z", true), 1780272000LL);
  CHECK(!parse_utc("2025-02-29T00:00:00Z").has_value());
  CHECK(!parse_utc("2026-13-01T00:00:00Z").has_value());
  CHECK(!parse_utc("2026-06-01T24:00:00Z").has_value());
  CHECK(!parse_utc("2026-06-01 00:00:00Z").has_value());
  CHECK(!parse_utc("2026-06-01T00:00:00+00:00").has_value());
  CHECK(!parse_utc("2026-06-01T00:00:00.Z", true).has_value());
}

TEST_CASE(version_ordering) {
  CHECK_EQ(compare_versions("1.2.0", "1.1.0"), 1);
  CHECK_EQ(compare_versions("1.1.0", "1.2.0"), -1);
  CHECK_EQ(compare_versions("1.2.0", "1.2.0"), 0);
  CHECK_EQ(compare_versions("1.10.0", "1.9.0"), 1);
  CHECK_EQ(compare_versions("1.2.0-beta.2", "1.2.0-beta.10"), -1);
  CHECK_EQ(compare_versions("1.2.0-beta", "1.2.0"), -1);
  CHECK_EQ(compare_versions("1.2.0-alpha", "1.2.0-alpha.1"), -1);
  CHECK_EQ(compare_versions("1.2.0-1", "1.2.0-alpha"), -1);
  CHECK_EQ(compare_versions("1.6.1.5", "1.6.1"), 1);  // dotted scheme
  CHECK_EQ(compare_versions("1.6", "1.6.0.0"), 0);    // missing components are zero
  CHECK_EQ(compare_versions("2026.11.3", "2026.2.30"), 1);
  CHECK(!is_valid_version("1.2.0+build.5"));
  CHECK(!is_valid_version("v1.2.0"));
  CHECK(!is_valid_version("1..2"));
  CHECK(!is_valid_version("1.2.0-"));
  CHECK(!is_valid_version(""));
  CHECK_ERROR(ErrorCode::invalid_argument, compare_versions("1.2.0", "latest"));
}
