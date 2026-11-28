// Lockdown building blocks against the TypeScript reference (lockdown/vectors.json):
// request signatures (byte-identical: Ed25519 is deterministic), registration
// proofs, response signatures, header parsing, endpoint keys, tree digests,
// signed documents and lease evaluation.
#include "support.hpp"
#include <set>

using namespace nexus;
using nlohmann::json;

namespace {

const json &vectors() {
  static const json value =
      test::fixture_json(test::manifest().at("lockdown").get<std::string>());
  return value;
}

/// The well-known test key of a label: seed = sha256(label), as PKCS#8.
InstallationKey label_key(const std::string &label) {
  static const std::uint8_t prefix[16] = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                                          0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
  const auto seed = from_hex(sha256_hex(label));
  std::string der(reinterpret_cast<const char *>(prefix), sizeof prefix);
  der.append(reinterpret_cast<const char *>(seed->data()), seed->size());
  auto key = InstallationKey::from_pkcs8(der);
  if (!key)
    throw test::Failure("PKCS#8 not accepted");
  return *key;
}

std::vector<PublicKey> api_keys() {
  std::vector<PublicKey> keys;
  for (const auto &k : vectors().at("apiKeys"))
    keys.push_back(*parse_public_key(k));
  return keys;
}

} // namespace

TEST_CASE(lockdown_installation_key_matches_typescript) {
  const auto &expected = vectors().at("installationKey");
  const auto key = label_key(expected.at("label").get<std::string>());
  CHECK_EQ(key.public_key(), expected.at("publicKey").get<std::string>());
  CHECK_EQ(to_hex(key.raw_public_key().data(), 32), expected.at("publicKeyHex").get<std::string>());
  CHECK_EQ(key.key_id(), expected.at("keyId").get<std::string>());
  // PKCS#8 round trip; anything but the 48-byte RFC 8410 form is refused.
  const auto der = key.pkcs8();
  CHECK_EQ(der.size(), std::size_t{48});
  CHECK_EQ(InstallationKey::from_pkcs8(der)->key_id(), key.key_id());
  CHECK(!InstallationKey::from_pkcs8(der.substr(1)).has_value());
  auto other = der;
  other[9] = '\x71'; // Ed448 OID
  CHECK(!InstallationKey::from_pkcs8(other).has_value());
  CHECK(!InstallationKey::from_pkcs8("").has_value());

  const auto &device = vectors().at("deviceKey");
  const auto device_key = label_key(device.at("label").get<std::string>());
  CHECK_EQ(device_key.public_key(), device.at("publicKey").get<std::string>());
  CHECK_EQ(json(device_key_ids(device_key.raw_public_key())), device.at("deviceKeyIds"));
  const auto &challenge = vectors().at("activationChallenge");
  CHECK_EQ(activation_challenge(challenge.at("installationId").get<std::string>(),
                                challenge.at("licenceKey").get<std::string>()),
           challenge.at("message").get<std::string>());
}

TEST_CASE(lockdown_request_signatures_are_byte_identical) {
  const auto key = label_key(vectors().at("installationKey").at("label").get<std::string>());
  std::size_t cases = 0;
  for (const auto &v : vectors().at("requests")) {
    const auto method = v.at("method").get<std::string>();
    const auto url = v.at("url").get<std::string>();
    const auto ts = v.at("ts").get<UnixSeconds>();
    const auto nonce = v.at("nonce").get<std::string>();
    const auto body = v.at("body").get<std::string>();
    CHECK_EQ(request_target(url), v.at("target").get<std::string>());
    CHECK_EQ(sha256_hex(body), v.at("bodySha256").get<std::string>());
    const auto message = request_signing_message(method, request_target(url), ts, nonce, body);
    CHECK_EQ(message, v.at("message").get<std::string>());
    CHECK_EQ(key.sign_text(message), v.at("signature").get<std::string>());
    CHECK_EQ(key.signature_header(method, request_target(url), ts, nonce, body),
             v.at("header").get<std::string>());
    CHECK(is_valid_nonce(nonce));
    ++cases;
  }
  CHECK(cases >= 4);
  const auto &registration = vectors().at("registration");
  const auto product = registration.at("product").get<std::string>();
  const auto challenge = registration.at("challenge").get<std::string>();
  CHECK_EQ(registration_proof_message(product, challenge, key.public_key()),
           registration.at("message").get<std::string>());
  CHECK_EQ(key.proof(product, challenge), registration.at("proof").get<std::string>());
}

TEST_CASE(lockdown_response_signatures_match_typescript) {
  const auto keys = api_keys();
  std::size_t accepted = 0;
  for (const auto &v : vectors().at("responses")) {
    const auto name = v.at("name").get<std::string>();
    const auto check =
        check_response_signature(v.at("header").get<std::string>(), v.at("status").get<int>(),
                                 v.at("nonce").get<std::string>(), v.at("body").get<std::string>(),
                                 keys);
    const auto &expected = v.at("expected");
    ++test::check_count();
    if (check.ok != expected.at("ok").get<bool>())
      test::fail(__FILE__, __LINE__, "response vector " + name + ": ok=" + std::to_string(check.ok) +
                                         " reason=" + check.reason);
    if (check.ok) {
      ++accepted;
      CHECK_EQ(check.keyid, expected.at("keyid").get<std::string>());
      CHECK_EQ(check.ts, expected.at("ts").get<UnixSeconds>());
    } else if (check.reason != expected.at("reason").get<std::string>()) {
      test::fail(__FILE__, __LINE__,
                 "response vector " + name + ": reason " + check.reason + " != " +
                     expected.at("reason").get<std::string>());
    }
  }
  CHECK_EQ(accepted, std::size_t{5});
  // No trusted keys: never accepted.
  const auto &valid = vectors().at("responses").at(0);
  CHECK_EQ(check_response_signature(valid.at("header").get<std::string>(), 200,
                                    valid.at("nonce").get<std::string>(),
                                    valid.at("body").get<std::string>(), {})
               .reason,
           std::string("unknown_key"));
}

TEST_CASE(lockdown_signature_params_endpoints_and_tree_digests) {
  for (const auto &v : vectors().at("signatureParams")) {
    const auto parsed = parse_signature_params(v.at("header").get<std::string>());
    if (v.at("params").is_null()) {
      CHECK(!parsed.has_value());
    } else {
      CHECK(parsed.has_value());
      CHECK_EQ(json(*parsed), v.at("params"));
    }
  }
  for (const auto &v : vectors().at("endpoints")) {
    CHECK_EQ(endpoint_key(v.at("url").get<std::string>()), v.at("key").get<std::string>());
    CHECK_EQ(url_origin(v.at("url").get<std::string>()), v.at("origin").get<std::string>());
  }
  CHECK_ERROR(ErrorCode::invalid_argument, (void)endpoint_key("ftp://example.org"));
  CHECK_ERROR(ErrorCode::invalid_argument, (void)endpoint_key("example.org"));
  CHECK_ERROR(ErrorCode::invalid_argument, (void)endpoint_key("https://:443/"));
  CHECK_ERROR(ErrorCode::invalid_argument, (void)endpoint_key("https://h:99999/"));
  for (const auto &v : vectors().at("treeDigests")) {
    std::vector<TreeFile> files;
    for (const auto &f : v.at("files"))
      files.push_back({f.at("path").get<std::string>(), f.at("sha256").get<std::string>()});
    CHECK_EQ(tree_digest(files), v.at("digest").get<std::string>());
  }
  CHECK_EQ(request_target("https://h.example"), std::string("/"));
  CHECK_EQ(request_target("https://h.example?x=1#f"), std::string("/?x=1"));
  CHECK_EQ(request_target("https://h.example/a/b?c#d"), std::string("/a/b?c"));
}

TEST_CASE(lockdown_documents_parse_like_typescript) {
  const auto product = test::product();
  for (const auto &v : vectors().at("documents")) {
    const auto kind = v.at("kind").get<std::string>();
    const auto name = kind + "/" + v.at("name").get<std::string>();
    const auto bytes = v.at("bytes").get<std::string>();
    const auto &expected = v.at("expected");
    if (expected.contains("error")) {
      CHECK_ERROR_CTX(ErrorCode::malformed, name,
                      kind == "endpoints"  ? (void)parse_endpoints(bytes, product)
                      : kind == "api-keys" ? (void)parse_api_keys(bytes, product)
                                           : (void)parse_revocations(bytes, product));
      continue;
    }
    if (kind == "endpoints") {
      const auto d = parse_endpoints(bytes, product);
      CHECK_EQ(d.version, expected.at("version").get<long long>());
      CHECK_EQ(json(d.api), expected.at("api"));
      CHECK_EQ(json(d.downloads), expected.at("downloads"));
      CHECK_EQ(d.pins.size(), expected.at("pins").size());
      CHECK_EQ(json(d.pins.at(0).spki_sha256), expected.at("pins").at(0).at("spkiSha256"));
    } else if (kind == "api-keys") {
      const auto d = parse_api_keys(bytes, product);
      CHECK_EQ(d.version, expected.at("version").get<long long>());
      std::vector<std::string> ids;
      for (const auto &k : d.keys)
        ids.push_back(k.keyid);
      CHECK_EQ(json(ids), expected.at("keyids"));
    } else {
      const auto d = parse_revocations(bytes, product);
      CHECK_EQ(d.version, expected.at("version").get<long long>());
      CHECK_EQ(json(d.licences), expected.at("licences"));
      CHECK_EQ(json(d.installation_keys), expected.at("installationKeys"));
    }
  }
}

TEST_CASE(lockdown_lease_evaluation_matches_typescript) {
  const auto &leases = vectors().at("leases");
  const auto document = test::fixture_json(
      test::manifest().at("licensingKeys").at("file").get<std::string>());
  LeaseExpectation expected;
  for (const auto &k : document.at("keys"))
    expected.keys.push_back(*parse_public_key(k));
  CHECK_EQ(expected.keys.at(0).keyid, leases.at("licensingKeyIds").at(0).get<std::string>());
  expected.product = leases.at("product").get<std::string>();
  expected.installation_id = leases.at("installationId").get<std::string>();
  const auto device = label_key(vectors().at("deviceKey").at("label").get<std::string>());
  std::size_t cases = 0;
  for (const auto &v : leases.at("evaluations")) {
    auto expectation = expected;
    expectation.now = *parse_utc(v.at("now").get<std::string>());
    if (v.at("device").get<bool>())
      expectation.device_key_ids = device_key_ids(device.raw_public_key());
    const auto result = evaluate_lease(test::fixture_json(v.at("file").get<std::string>()), expectation);
    const auto name = v.at("name").get<std::string>();
    const auto reason = v.at("reason").is_null() ? std::string() : v.at("reason").get<std::string>();
    ++test::check_count();
    if (to_string(result.state) != v.at("state").get<std::string>() || result.reason != reason)
      test::fail(__FILE__, __LINE__,
                 "lease evaluation " + name + ": " + to_string(result.state) + "/" + result.reason +
                     " != " + v.at("state").get<std::string>() + "/" + reason);
    ++cases;
  }
  CHECK(cases >= 10);
  // Not an object / no signatures: malformed; no keys: no_trusted_keys.
  CHECK_EQ(evaluate_lease(json::array(), expected).reason, std::string("malformed"));
  auto no_keys = expected;
  no_keys.keys.clear();
  no_keys.now = test::fixture_now();
  CHECK_EQ(evaluate_lease(test::fixture_json("lease/valid.json"), no_keys).reason,
           std::string("no_trusted_keys"));
}

TEST_CASE(lockdown_crypto_helpers) {
  // base64url: RFC 4648 vectors (unpadded), lenient trailing bits like Node.
  const std::pair<const char *, const char *> cases[] = {
      {"", ""}, {"f", "Zg"}, {"fo", "Zm8"}, {"foo", "Zm9v"}, {"foob", "Zm9vYg"},
      {"fooba", "Zm9vYmE"}, {"foobar", "Zm9vYmFy"}, {"\xfb\xff", "-_8"}};
  for (const auto &[plain, encoded] : cases) {
    const std::string text(plain);
    CHECK_EQ(base64url_encode(reinterpret_cast<const std::uint8_t *>(text.data()), text.size()),
             std::string(encoded));
    const auto decoded = base64url_decode(encoded);
    CHECK(decoded.has_value());
    CHECK_EQ(std::string(decoded->begin(), decoded->end()), text);
  }
  CHECK_EQ(base64url_decode("Zh")->size(), std::size_t{1}); // unused bits ignored
  CHECK(!base64url_decode("Z").has_value());
  CHECK(!base64url_decode("Zm9v+").has_value());
  CHECK(!base64url_decode("Zg==").has_value());
  // Nonces: 22 characters, valid syntax, never repeated.
  std::set<std::string> seen;
  for (int i = 0; i < 64; ++i) {
    const auto nonce = new_nonce();
    CHECK_EQ(nonce.size(), std::size_t{22});
    CHECK(is_valid_nonce(nonce));
    CHECK(seen.insert(nonce).second);
  }
  CHECK(!is_valid_nonce("short"));
  CHECK(!is_valid_nonce(std::string(65, 'a')));
  CHECK(!is_valid_nonce("abcdefghijklmnop="));
  // Generated keys differ, sign verifiably, and wipe nothing they still need when copied.
  const auto a = InstallationKey::generate();
  const auto b = InstallationKey::generate();
  CHECK(a.key_id() != b.key_id());
  const auto copy = a;
  const auto signature = base64url_decode(copy.sign_text("hello"));
  std::array<std::uint8_t, 64> raw{};
  std::copy(signature->begin(), signature->end(), raw.begin());
  CHECK(ed25519_verify(a.raw_public_key(), "hello", 5, raw));
  CHECK(!ed25519_verify(b.raw_public_key(), "hello", 5, raw));
}

TEST_CASE(lockdown_report_sanitising_matches_typescript) {
  std::size_t cases = 0;
  for (const auto &v : vectors().at("sanitize").at("messages")) {
    CHECK_EQ(sanitize_error_message(v.at("input").get<std::string>()),
             v.at("output").get<std::string>());
    ++cases;
  }
  for (const auto &v : vectors().at("sanitize").at("codes"))
    CHECK_EQ(sanitize_error_code(v.at("input").get<std::string>()), v.at("output").get<std::string>());
  CHECK(cases >= 10);
}
