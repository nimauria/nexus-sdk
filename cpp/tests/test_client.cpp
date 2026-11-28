// NexusClient against an in-memory Nexus: registration with an installation
// key (A6), signed requests, verified responses (A5), the endpoint allowlist
// (A2), integrity (A7), the time high-water mark (A8), revocations and
// key-revocation awareness (C), and free products left untouched.
#include "fake_nexus.hpp"
#include <regex>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#else
#include <sys/stat.h>
#endif

using namespace nexus;
using nlohmann::json;

namespace {

constexpr UnixSeconds hour = 3600;
const char *licence_key = "stud-ab12-cd34-ef56";

/// A licensed product whose responses are signed with api key `b` (`a` is the other trusted key).
struct Env {
  test::FakeNexus fake;
  test::TestSigner a, b;
  test::RecordingStore store;

  explicit Env(bool licensed = true) {
    fake.licensed = licensed;
    if (licensed) {
      fake.publish_api_keys({&a, &b}, 1);
      fake.api_signer = &b;
    }
    fake.publish_licensing_keys({&fake.licensing_signer}); // published for every product
    fake.publish_release("studio", "1.0.0", "studio 1.0.0");
  }

  NexusClientOptions options(TrustStore *custom = nullptr) {
    NexusClientOptions o;
    o.transport = &fake;
    o.store = custom ? custom : &store;
    o.base_url = fake.base;
    o.product = fake.product;
    o.bootstrap_root = fake.bootstrap_root();
    o.now = fake.clock.fn();
    o.user_agent = "nexus-client-tests/1";
    return o;
  }
  std::unique_ptr<NexusClient> make(TrustStore *custom = nullptr) {
    return std::make_unique<NexusClient>(options(custom));
  }
  std::unique_ptr<NexusClient> make(const std::function<void(NexusClientOptions &)> &tweak) {
    auto o = options();
    tweak(o);
    return std::make_unique<NexusClient>(std::move(o));
  }
  std::size_t metadata_requests() const { return fake.count("/tuf/timestamp.json"); }
};

UpdateCheckRequest check_request(const std::string &installed) {
  UpdateCheckRequest request;
  request.component = "studio";
  request.installed_version = installed;
  request.platform = {"linux", "x64"};
  return request;
}

InstallationRegisterRequest register_request() {
  InstallationRegisterRequest request;
  request.platform = {"linux", "x64"};
  request.version = "0.9.0";
  return request;
}

bool matches(const std::string &text, const char *pattern) {
  return std::regex_match(text, std::regex(pattern));
}

} // namespace

TEST_CASE(client_lockdown_registers_signs_and_verifies) {
  Env env;
  auto client = env.make([](NexusClientOptions &o) { o.licensed = true; });
  const auto credentials = client->register_installation(register_request());
  CHECK(is_lower_hex(credentials.key_id, 64));
  CHECK_EQ(env.fake.installations.at(credentials.installation_id).key_id, credentials.key_id);
  // Secrets are stored owner-only; the key is never derived from the machine.
  CHECK(env.store.secrets.count("installation") == 1);
  CHECK(env.store.secrets.count("installation-key") == 1);
  CHECK(env.store.secrets.count("api-keys") == 0);

  const auto result = client->check_for_update(check_request("0.9.0"));
  CHECK(result.response.status == UpdateStatus::update_available);
  CHECK_EQ(result.downloads.size(), std::size_t{1});
  const auto &check = *std::find_if(env.fake.requests.rbegin(), env.fake.requests.rend(),
                                    [](const test::FakeRequest &r) {
                                      return r.path.find("/updates/check") != std::string::npos;
                                    });
  CHECK(matches(check.header("Nexus-Signature"),
                "^keyid=[0-9a-f]{64},ts=\\d+,nonce=[A-Za-z0-9_-]{22},sig=[A-Za-z0-9_-]{86}$"));
  CHECK(matches(check.header("Nexus-Request-Nonce"), "^[A-Za-z0-9_-]{22}$"));
  CHECK(check.header("Nexus-Signature").find(check.header("Nexus-Request-Nonce")) !=
        std::string::npos);
  // Metadata requests of a keyed installation are signed too (no response nonce).
  const auto &metadata = *std::find_if(env.fake.requests.rbegin(), env.fake.requests.rend(),
                                       [](const test::FakeRequest &r) {
                                         return r.path.find("timestamp.json") != std::string::npos;
                                       });
  CHECK(!metadata.header("Nexus-Signature").empty());
  CHECK(metadata.header("Nexus-Request-Nonce").empty());

  // Verified download (A2 allows any origin when no endpoints.json is published).
  test::TempDir dir;
  const auto file = client->download(result.downloads.front(), dir.path / "studio.tar.gz");
  CHECK_EQ(file.length, std::uint64_t{12});

  // A restart signs with the persisted key.
  auto restarted = env.make();
  CHECK_EQ(restarted->load_installation()->key_id, credentials.key_id);
  CHECK(restarted->check_for_update(check_request("1.0.0")).response.status ==
        UpdateStatus::up_to_date);
  // Status, reports and the lease API are signed requests as well.
  InstallationStatusRequest status;
  status.platform = {"linux", "x64"};
  status.version = "1.0.0";
  CHECK(restarted->report_status(status).at("ok").get<bool>());
  UpdateReport report;
  report.release_id = env.fake.releases.front().release_id;
  report.to_version = "1.0.0";
  report.status = "failed";
  report.error_message = "D:\\builds\\app.exe failed, see https://x.example/a?token=1";
  restarted->report_update(report);
  const auto sent = json::parse(env.fake.requests.back().body);
  CHECK_EQ(sent.at("errorMessage").get<std::string>(), std::string("[path] failed, see [url]"));
  CHECK_EQ(sent.at("cohortKey").get<std::string>(), credentials.cohort_key);
  CHECK_EQ(env.fake.requests.back().status, 202);
}

TEST_CASE(client_learns_lockdown_from_metadata_and_retries_with_a_key) {
  {
    Env env; // no `licensed` option: verified targets list nexus/api-keys.json
    auto client = env.make();
    CHECK(!client->register_installation(register_request()).key_id.empty());
  }
  {
    Env env; // metadata unreachable at registration: the server's refusal teaches it
    env.fake.block_metadata_requests = 1;
    auto client = env.make();
    const auto credentials = client->register_installation(register_request(), false);
    CHECK(!credentials.key_id.empty());
    CHECK_EQ(env.fake.count("/register"), std::size_t{2});
    CHECK_EQ(env.store.names().count("installation"), std::size_t{0}); // persist = false
  }
  {
    Env env; // a keyed registration whose key is gone: refuse rather than send unsigned
    auto client = env.make();
    (void)client->register_installation(register_request());
    env.store.inner.files.erase("installation-key");
    auto restarted = env.make();
    CHECK_ERROR(ErrorCode::installation_key_missing,
                (void)restarted->check_for_update(check_request("1.0.0")));
  }
}

TEST_CASE(client_rejects_unsigned_forged_and_replayed_responses) {
  Env env;
  auto client = env.make([](NexusClientOptions &o) { o.licensed = true; });
  (void)client->register_installation(register_request());
  CHECK(client->check_for_update(check_request("0.9.0")).response.status ==
        UpdateStatus::update_available);

  // A proxy flipping a field keeps the old signature.
  env.fake.rewrite = [](const test::FakeRequest &r, HttpResponse &response) {
    if (r.path.find("/updates/check") != std::string::npos) {
      const auto at = response.body.find("\"mandatory\":false");
      if (at != std::string::npos)
        response.body.replace(at, 17, "\"mandatory\":true ");
    }
  };
  CHECK_ERROR(ErrorCode::response_signature_invalid,
              (void)client->check_for_update(check_request("0.9.0")));

  // A recorded response replayed for a new request (other nonce).
  HttpResponse recorded;
  env.fake.rewrite = [&](const test::FakeRequest &r, HttpResponse &response) {
    if (r.path.find("/updates/check") == std::string::npos)
      return;
    if (recorded.status == 0)
      recorded = response;
    else
      response = recorded;
  };
  (void)client->check_for_update(check_request("0.9.0"));
  CHECK_ERROR(ErrorCode::response_signature_invalid,
              (void)client->check_for_update(check_request("0.9.0")));

  // Unsigned 2xx: discarded. Unsigned errors stay errors.
  env.fake.rewrite = nullptr;
  env.fake.api_signer = nullptr;
  CHECK_ERROR(ErrorCode::response_signature_invalid,
              (void)client->check_for_update(check_request("0.9.0")));
  env.fake.mode = "http503";
  CHECK_ERROR(ErrorCode::server_unavailable,
              (void)client->check_for_update(check_request("0.9.0")));
  env.fake.mode = "up";

  // An unknown signer triggers one metadata refresh, then is refused.
  test::TestSigner rogue;
  env.fake.api_signer = &rogue;
  const auto before = env.metadata_requests();
  CHECK_ERROR(ErrorCode::response_signature_invalid,
              (void)client->check_for_update(check_request("0.9.0")));
  CHECK_EQ(env.metadata_requests(), before + 1);
  env.fake.api_signer = &env.a; // a listed key works
  CHECK(client->check_for_update(check_request("1.0.0")).response.status == UpdateStatus::up_to_date);

  // Nexus refuses a replayed request (the client never reuses a nonce).
  std::set<std::string> nonces;
  for (const auto &r : env.fake.requests)
    if (!r.header("Nexus-Request-Nonce").empty())
      CHECK(nonces.insert(r.header("Nexus-Request-Nonce")).second);
}

TEST_CASE(client_honours_signed_endpoints) {
  Env env;
  env.fake.publish_endpoints({"https://other.test"}, {"https://licensed.test"}, 1);
  auto client = env.make([](NexusClientOptions &o) { o.licensed = true; });
  CHECK_ERROR(ErrorCode::endpoint_not_allowed, (void)client->refresh_metadata());
  CHECK_ERROR(ErrorCode::endpoint_not_allowed,
              (void)client->check_for_update(check_request("0.9.0")));
  const auto refused = env.fake.count("/updates/check");
  CHECK_EQ(refused, std::size_t{0}); // nothing was sent

  // An administrator allows this endpoint (with a trailing slash and an
  // upper-case host); downloads stay restricted to the listed origins.
  env.fake.publish_endpoints({"https://LICENSED.test/"}, {"https://cdn.test"}, 2);
  (void)client->refresh_metadata();
  (void)client->register_installation(register_request());
  const auto result = client->check_for_update(check_request("0.9.0"));
  test::TempDir dir;
  CHECK_ERROR(ErrorCode::endpoint_not_allowed,
              (void)client->download(result.downloads.front(), dir.path / "x.tar.gz"));
  CHECK_EQ(client->endpoints()->version, 2LL);
  // An older endpoints document is a rollback.
  env.fake.publish_endpoints({"https://licensed.test"}, {"https://licensed.test"}, 1);
  CHECK_ERROR(ErrorCode::rollback, (void)client->refresh_metadata());
}

TEST_CASE(client_resyncs_api_keys_after_revocation_and_max_age) {
  {
    Env env;
    auto client = env.make();
    CHECK(client->check_for_update(check_request("0.9.0")).response.status ==
          UpdateStatus::update_available);
    // B is revoked: the server re-publishes the signed key set without it.
    env.fake.publish_api_keys({&env.a}, 2);
    env.fake.api_signer = &env.a;
    (void)client->check_for_update(check_request("0.9.0")); // refreshes the metadata
    env.fake.api_signer = &env.b;
    CHECK_ERROR(ErrorCode::response_signature_invalid,
                (void)client->check_for_update(check_request("0.9.0")));
    CHECK_ERROR(ErrorCode::response_signature_invalid,
                (void)env.make()->check_for_update(check_request("0.9.0"))); // after a restart
  }
  {
    Env env;
    auto client = env.make(); // signed with b, which is revoked next
    CHECK(client->check_for_update(check_request("1.0.0")).response.status == UpdateStatus::up_to_date);
    env.fake.publish_api_keys({&env.a}, 2);
    const auto before = env.metadata_requests();
    env.fake.clock.value += hour - 60;
    (void)client->check_for_update(check_request("1.0.0")); // within the bound: cached set
    CHECK_EQ(env.metadata_requests(), before);
    env.fake.clock.value += 120;
    CHECK_ERROR(ErrorCode::response_signature_invalid,
                (void)client->check_for_update(check_request("1.0.0")));
    CHECK_EQ(env.metadata_requests(), before + 1);
    env.fake.api_signer = &env.a;
    (void)client->check_for_update(check_request("1.0.0"));
    CHECK_EQ(env.metadata_requests(), before + 1);
  }
  {
    Env env; // configured bound, persisted across restarts
    env.fake.api_signer = &env.a;
    (void)env.make()->check_for_update(check_request("1.0.0"));
    const auto before = env.metadata_requests();
    auto restarted = env.make([](NexusClientOptions &o) { o.metadata_max_age_seconds = 600; });
    env.fake.clock.value += 300;
    (void)restarted->check_for_update(check_request("1.0.0"));
    CHECK_EQ(env.metadata_requests(), before);
    env.fake.clock.value += 360;
    (void)restarted->check_for_update(check_request("1.0.0"));
    CHECK_EQ(env.metadata_requests(), before + 1);
    for (const std::int64_t bad : {std::int64_t{-1}, std::int64_t{8 * 86400}})
      CHECK_ERROR(ErrorCode::invalid_argument,
                  (void)env.make([&](NexusClientOptions &o) { o.metadata_max_age_seconds = bad; }));
  }
  {
    Env env; // stale set and metadata unreachable: discard, never trust the stale set
    auto client = env.make();
    (void)client->check_for_update(check_request("1.0.0"));
    env.fake.block_metadata = true;
    (void)client->check_for_update(check_request("1.0.0")); // fresh set
    env.fake.clock.value += 2 * hour;
    CHECK_ERROR(ErrorCode::network, (void)client->check_for_update(check_request("1.0.0")));
    env.fake.block_metadata = false;
    (void)client->check_for_update(check_request("1.0.0"));
  }
}

TEST_CASE(client_leaves_free_products_unaffected) {
  Env env(false);
  env.fake.publish_licensing_keys({&env.fake.licensing_signer}); // published for every product
  auto client = env.make();
  CHECK(client->check_for_update(check_request("0.9.0")).response.status ==
        UpdateStatus::update_available);
  const auto before = env.metadata_requests();
  const auto requests = env.fake.requests.size();
  env.fake.clock.value += 3 * hour;
  CHECK(client->check_for_update(check_request("1.0.0")).response.status == UpdateStatus::up_to_date);
  CHECK_EQ(env.metadata_requests(), before);
  CHECK_EQ(env.fake.requests.size(), requests + 1); // just the update check
  const auto &last = env.fake.requests.back();
  CHECK(last.header("Nexus-Request-Nonce").empty());
  CHECK(last.header("Nexus-Signature").empty());
  CHECK_EQ(env.fake.count("/licensing-keys.json"), std::size_t{0});
  // Registration without a key; no state beyond TUF metadata and the credentials.
  const auto credentials = client->register_installation(register_request());
  CHECK(credentials.key_id.empty());
  CHECK_EQ(env.fake.count("/challenge"), std::size_t{0});
  (void)client->check_for_update(check_request("1.0.0"));
  CHECK(env.fake.requests.back().header("Nexus-Signature").empty());
  const std::set<std::string> allowed{"installation", "root", "snapshot", "targets", "timestamp"};
  for (const auto &name : env.store.names())
    if (!allowed.count(name))
      test::fail(__FILE__, __LINE__, "free product stored " + name);
  CHECK(env.store.names().count("installation") == 1);
}

TEST_CASE(client_time_high_water_mark) {
  Env env;
  auto client = env.make([](NexusClientOptions &o) { o.licensed = true; });
  (void)client->register_installation(register_request());
  (void)client->activate(licence_key);
  const auto now = env.fake.clock.value;
  CHECK_EQ(client->trusted_now(), now);
  // Setting the clock back never extends trust: expiry uses the high-water mark.
  env.fake.clock.value = now - 2 * 86400;
  auto restarted = env.make();
  CHECK(restarted->trusted_now() >= now - 60);
  const auto lease = restarted->verify_lease(std::nullopt, std::nullopt, false);
  CHECK(lease.state == LeaseState::refresh_due);
  CHECK_EQ(lease.reason, std::string("clock_behind"));
  // A signed response time ahead of the local clock moves the mark forward.
  env.fake.clock.value = now + 600;
  (void)restarted->check_for_update(check_request("1.0.0"));
  env.fake.clock.value = now;
  CHECK_EQ(restarted->trusted_now(), now + 600);
}

TEST_CASE(client_licensing_sequence_integrity_and_revocations) {
  Env env;
  const auto tree = tree_digest({{"studio/app.bin", sha256_hex("app")}});
  const auto release = env.fake.publish_release("studio", "1.1.0", "studio 1.1.0", tree);
  auto client = env.make([](NexusClientOptions &o) { o.licensed = true; });
  const auto credentials = client->register_installation(register_request());
  const auto activation = client->activate(licence_key);
  CHECK(activation.verification.state == LeaseState::valid);
  CHECK(env.store.secrets.count("lease") == 1);
  CHECK(env.store.secrets.count("device-key") == 1);
  // The lease is bound to the device key.
  CHECK(!activation.lease.at("signed").at("deviceKeyId").is_null());

  // A7: integrity attestation in the status report and the lease refresh.
  IntegrityReport integrity;
  integrity.components.push_back({"studio", "1.1.0", release.path, tree});
  InstallationStatusRequest status;
  status.platform = {"linux", "x64"};
  status.version = "1.1.0";
  status.integrity = integrity;
  CHECK_EQ(client->report_status(status).at("integrity").at("status").get<std::string>(),
           std::string("intact"));
  integrity.components.front().tree_digest = sha256_hex("other");
  status.integrity = integrity;
  CHECK_EQ(client->report_status(status).at("integrity").at("status").get<std::string>(),
           std::string("tampered"));

  // C: leaseSequence of the held lease goes back with every refresh (clone detection).
  CHECK(client->refresh_lease(integrity).state == LeaseState::valid);
  CHECK(client->refresh_lease().state == LeaseState::valid);
  CHECK_EQ(env.fake.lease_bodies.at(0).at("leaseSequence").get<long long>(), 1LL);
  CHECK(env.fake.lease_bodies.at(0).contains("integrity"));
  CHECK_EQ(env.fake.lease_bodies.at(1).at("leaseSequence").get<long long>(), 2LL);
  CHECK_EQ(env.fake.lease_bodies.at(1).at("licenceId").get<std::string>(),
           env.fake.activations.at(credentials.installation_id).licence_id);

  // C: the revocation list reaches the app with the next refresh, then works offline.
  env.fake.publish_revocations({env.fake.activations.at(credentials.installation_id).licence_id}, 1);
  CHECK(client->verify_lease(std::nullopt, std::nullopt, false).state == LeaseState::valid);
  (void)client->refresh_metadata();
  const auto revoked = client->verify_lease(std::nullopt, std::nullopt, false);
  CHECK(revoked.state == LeaseState::invalid);
  CHECK_EQ(revoked.reason, std::string("licence_revoked"));
  env.fake.mode = "offline";
  CHECK_EQ(env.make()->verify_lease().reason, std::string("licence_revoked"));
  env.fake.mode = "up";

  client->deactivate();
  CHECK(!client->cached_lease().has_value());
  CHECK_EQ(client->verify_lease().reason, std::string("no_lease"));
}

TEST_CASE(client_licensing_key_revocation) {
  Env env(false); // licensing is independent of the lockdown
  test::TestSigner k2;
  const auto k1 = &env.fake.licensing_signer;
  env.fake.publish_licensing_keys({k1});
  auto client = env.make();
  const auto credentials = client->register_installation(register_request());
  (void)client->activate(licence_key, false);
  const auto offline = [&] { return client->verify_lease(std::nullopt, std::nullopt, false); };
  CHECK(offline().state == LeaseState::valid);
  // Rotation: both keys trusted, the cached lease keeps verifying.
  env.fake.publish_licensing_keys({k1, &k2});
  (void)client->refresh_metadata();
  CHECK(offline().state == LeaseState::valid);
  // Revocation of k1; until the client refreshes it cannot know.
  env.fake.publish_licensing_keys({&k2});
  CHECK(offline().state == LeaseState::valid);
  (void)client->refresh_metadata();
  CHECK_EQ(offline().reason, std::string("signing_key_revoked"));
  CHECK(offline().lease.is_null());
  // Persisted: an offline restart reports the same.
  env.fake.mode = "offline";
  CHECK_EQ(env.make()->verify_lease().reason, std::string("signing_key_revoked"));
  env.fake.mode = "up";
  // A lease forged now with the revoked key is refused; an unrelated key stays bad_signature.
  test::FakeActivation forged_activation{"9d0c7a2e-1111-4222-8333-000000000099", "", 9};
  const auto forged = env.fake.lease_for(credentials.installation_id, forged_activation, *k1).dump();
  CHECK_EQ(client->verify_lease(forged, std::nullopt, false).reason,
           std::string("signing_key_revoked"));
  test::TestSigner rogue;
  CHECK_EQ(client->verify_lease(env.fake.lease_for(credentials.installation_id, forged_activation, rogue)
                                    .dump(),
                                std::nullopt, false)
               .reason,
           std::string("bad_signature"));

  // The server still signs with the revoked key: renewal refused, tried once per lease.
  const auto leases = env.fake.count("/licensing/v1/lease");
  CHECK_EQ(client->verify_lease().reason, std::string("signing_key_revoked"));
  CHECK_EQ(client->verify_lease().reason, std::string("signing_key_revoked"));
  CHECK_EQ(env.fake.count("/licensing/v1/lease"), leases + 1);

  // Online with the active key: a fresh instance renews it by itself.
  env.fake.licensing_signer.key = k2.key;
  auto fresh = env.make();
  const auto renewed = fresh->verify_lease();
  CHECK(renewed.state == LeaseState::valid);
  CHECK_EQ(env.fake.count("/licensing/v1/lease"), leases + 2);
  CHECK_EQ((*fresh->cached_lease()).at("signatures").at(0).at("keyid").get<std::string>(),
           k2.keyid());
}

TEST_CASE(client_verify_lease_resyncs_stale_licensing_keys) {
  Env env(false);
  test::TestSigner k2;
  env.fake.publish_licensing_keys({&env.fake.licensing_signer});
  auto client = env.make();
  (void)client->register_installation(register_request());
  (void)client->activate(licence_key, false);
  env.fake.publish_licensing_keys({&k2});
  env.fake.licensing_signer.key = k2.key;
  const auto before = env.metadata_requests();
  CHECK(client->verify_lease().state == LeaseState::valid); // within the bound: no refresh
  CHECK_EQ(env.metadata_requests(), before);
  env.fake.clock.value += hour + 1;
  env.fake.mode = "offline";
  CHECK(env.make()->verify_lease().state == LeaseState::valid); // offline: cannot learn
  env.fake.mode = "up";
  const auto leases = env.fake.count("/licensing/v1/lease");
  CHECK(client->verify_lease().state == LeaseState::valid); // re-synced, renewed
  CHECK_EQ(env.fake.count("/licensing/v1/lease"), leases + 1);
}

TEST_CASE(client_file_store_keeps_secrets_owner_only) {
  test::TempDir dir;
  Env env;
  FileTrustStore store(dir.path / "state");
  auto client = env.make(&store);
  const auto credentials = client->register_installation(register_request());
  for (const char *name : {"installation", "installation-key"}) {
    const auto path = dir.path / "state" / (std::string(name) + ".json");
    CHECK(std::filesystem::exists(path));
#ifdef _WIN32
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    CHECK_EQ(GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, &dacl, nullptr, &descriptor),
             static_cast<DWORD>(ERROR_SUCCESS));
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    GetSecurityDescriptorControl(descriptor, &control, &revision);
    CHECK((control & SE_DACL_PROTECTED) != 0);
    CHECK(dacl != nullptr);
    CHECK_EQ(static_cast<int>(dacl->AceCount), 2);
    LocalFree(descriptor);
#else
    struct stat info {};
    CHECK_EQ(::stat(path.c_str(), &info), 0);
    CHECK_EQ(static_cast<int>(info.st_mode & 0777), 0600);
#endif
  }
  // Non-secret state keeps the default permissions; a restart loads the key.
  FileTrustStore reopened(dir.path / "state");
  auto restarted = env.make(&reopened);
  CHECK_EQ(restarted->load_installation()->token, credentials.token);
  CHECK(restarted->check_for_update(check_request("1.0.0")).response.status ==
        UpdateStatus::up_to_date);
}

TEST_CASE(client_sanitizes_reports_and_validates_options) {
  CHECK_EQ(sanitize_error_message("open /home/user/x.txt: denied by ops@corp.example"),
           std::string("open [path] denied by [email]"));
  CHECK_EQ(sanitize_error_message("a\r\n\tb   c"), std::string("a b c"));
  CHECK_EQ(sanitize_error_message("see ../secret/file and \\\\server\\share"),
           std::string("see [path] and [path]"));
  CHECK_EQ(sanitize_error_message(std::string(600, 'x')).size(), std::size_t{499 + 3});
  CHECK_EQ(sanitize_error_code("Verify_Failed"), std::string("verify_failed"));
  CHECK_EQ(sanitize_error_code("bad code!"), std::string("unknown"));
  Env env;
  CHECK_ERROR(ErrorCode::invalid_argument,
              (void)env.make([](NexusClientOptions &o) { o.product = "Bad"; }));
  CHECK_ERROR(ErrorCode::invalid_argument,
              (void)env.make([](NexusClientOptions &o) { o.base_url = "https://u:p@x.test"; }));
  CHECK_ERROR(ErrorCode::invalid_argument,
              (void)env.make([](NexusClientOptions &o) { o.transport = nullptr; }));
  auto client = env.make();
  CHECK_ERROR(ErrorCode::not_registered, (void)client->activate(licence_key));
  CHECK_ERROR(ErrorCode::invalid_argument, (void)client->activate("short"));
  CHECK_EQ(client->verify_lease().reason, std::string("no_lease"));
}
