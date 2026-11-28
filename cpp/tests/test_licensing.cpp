// Licensing keys via the signed TUF target and licence lease verification.
#include "support.hpp"

using namespace nexus;
using nlohmann::json;

namespace {

const json &lease_manifest() { return test::manifest().at("lease"); }

std::string keys_url() {
  const auto &keys = test::manifest().at("licensingKeys");
  return test::base_url() + "/downloads/v1/" + test::product() + "/" +
         keys.at("sha256").get<std::string>() + "/licensing-keys.json";
}

struct LicensingFixture : test::TufFixture {
  LicensingFixture() {
    test::serve_repo(transport);
    transport.routes[keys_url()] =
        test::make_route(200, test::fixture(test::manifest().at("licensingKeys").at("file").get<std::string>()));
  }
  LicensingKeys fetch() {
    client->refresh();
    return fetch_licensing_keys(transport, test::server_config("nxi_x.y"), *client, store);
  }
};

UnixSeconds at(const char *field) {
  return *parse_utc(lease_manifest().at(field).get<std::string>(), true);
}

} // namespace

TEST_CASE(licensing_keys_come_from_signed_target) {
  LicensingFixture f;
  const auto keys = f.fetch();
  CHECK_EQ(keys.keys.size(), std::size_t{1});
  CHECK_EQ(f.transport.log.back().url, keys_url());
  CHECK_EQ(f.transport.log.back().header("Authorization"), std::string("Bearer nxi_x.y"));
  CHECK(f.store.files.count("licensing-keys") == 1);

  // Offline (next start, no network): cached bytes are re-verified against
  // the last verified targets metadata.
  f.transport.offline = true;
  f.reset();
  const auto cached = cached_licensing_keys(*f.client, f.store);
  CHECK(cached.has_value());
  CHECK_EQ(cached->keys.front().keyid, keys.keys.front().keyid);

  // Tampered cache is ignored.
  f.store.files["licensing-keys"] += " ";
  CHECK(!cached_licensing_keys(*f.client, f.store).has_value());
}

TEST_CASE(licensing_keys_reject_unsigned_bytes) {
  {
    LicensingFixture f;
    auto &route = f.transport.routes[keys_url()];
    route.body = R"({"keys":[{"keytype":"ed25519","scheme":"ed25519","keyval":{"public":")" +
                 std::string(64, 'a') + "\"}}]}";
    CHECK_ERROR(ErrorCode::length_mismatch, (void)f.fetch());
    CHECK(f.store.files.count("licensing-keys") == 0);
  }
  {
    LicensingFixture f;
    auto &route = f.transport.routes[keys_url()];
    route.body.back() = route.body.back() == '}' ? ']' : '}';
    CHECK_ERROR(ErrorCode::hash_mismatch, (void)f.fetch());
  }
  {
    LicensingFixture f;
    // Must refresh first: licensing keys are never trusted from stale metadata.
    CHECK_ERROR(ErrorCode::unavailable,
                (void)fetch_licensing_keys(f.transport, test::server_config(), *f.client, f.store));
  }
}

TEST_CASE(lease_states_follow_the_validity_window) {
  LicensingFixture f;
  const auto keys = f.fetch();
  const auto envelope = test::fixture(lease_manifest().at("valid").get<std::string>());
  const auto id = lease_manifest().at("installationId").get<std::string>();
  const auto product = lease_manifest().at("product").get<std::string>();

  auto result = verify_lease(envelope, keys, id, product, test::fixture_now());
  CHECK(result.state == LeaseState::valid);
  CHECK(result.reason.empty());
  CHECK_EQ(result.licence_status, std::string("active"));
  CHECK_EQ(result.features.size(), std::size_t{2});
  CHECK_EQ(result.issued_at, at("issuedAt"));
  CHECK_EQ(result.valid_until, at("validUntil"));

  result = verify_lease(envelope, keys, id, product, at("refreshAfter") - 1);
  CHECK(result.state == LeaseState::valid);
  result = verify_lease(envelope, keys, id, product, at("refreshAfter"));
  CHECK(result.state == LeaseState::refresh_due);
  result = verify_lease(envelope, keys, id, "", at("validUntil") - 1);
  CHECK(result.state == LeaseState::refresh_due);
  result = verify_lease(envelope, keys, id, product, at("validUntil"));
  CHECK(result.state == LeaseState::expired);
  CHECK_EQ(std::string(to_string(result.state)), std::string("expired"));
}

TEST_CASE(lease_rejections) {
  LicensingFixture f;
  const auto keys = f.fetch();
  const auto id = lease_manifest().at("installationId").get<std::string>();
  const auto product = lease_manifest().at("product").get<std::string>();
  const auto now = test::fixture_now();
  const auto &invalid = lease_manifest().at("invalid");
  for (auto it = invalid.begin(); it != invalid.end(); ++it) {
    const auto result = verify_lease(test::fixture(it.value().get<std::string>()), keys, id, product, now);
    if (result.state != LeaseState::invalid)
      test::fail(__FILE__, __LINE__, "lease variant " + it.key() + " was accepted");
    ++test::check_count();
    CHECK(!result.reason.empty());
  }
  const auto envelope = test::fixture(lease_manifest().at("valid").get<std::string>());
  CHECK(verify_lease(envelope, keys, "00000000-0000-4000-8000-000000000000", product, now).state ==
        LeaseState::invalid);
  CHECK(verify_lease(envelope, keys, id, "xenon", now).state == LeaseState::invalid);
  CHECK(verify_lease(envelope, keys, "", product, now).state == LeaseState::invalid);
  CHECK(verify_lease(envelope, LicensingKeys{}, id, product, now).state == LeaseState::invalid);
  CHECK(verify_lease("{not json", keys, id, product, now).state == LeaseState::invalid);
  CHECK(verify_lease("[]", keys, id, product, now).state == LeaseState::invalid);
  // Signature over re-ordered/re-spaced JSON still verifies (canonical form is signed).
  auto doc = json::parse(envelope);
  CHECK(verify_lease(doc.dump(4), keys, id, product, now).state == LeaseState::valid);
  // Any change to signed content breaks it.
  doc["signed"]["validUntil"] = "2099-01-01T00:00:00Z";
  CHECK(verify_lease(doc.dump(), keys, id, product, now).state == LeaseState::invalid);
}
