// TUF client workflow against the TypeScript-generated repository fixtures.
#include "support.hpp"

using namespace nexus;
using nlohmann::json;

namespace {
const json &expected() { return test::manifest().at("expected"); }
} // namespace

TEST_CASE(tuf_refresh_with_root_rotation) {
  test::TufFixture f;
  test::serve_repo(f.transport);
  f.client->refresh();
  CHECK(f.client->refreshed());
  CHECK_EQ(f.client->root_version(), expected().at("rootVersion").get<long long>());
  CHECK_EQ(f.client->targets_version(), expected().at("targetsVersion").get<long long>());
  // Rotation fetched 2.root.json, then probed 3.root.json (404 ends the chain).
  CHECK_EQ(f.transport.count(test::tuf_url("2.root.json")), std::size_t{1});
  CHECK_EQ(f.transport.count(test::tuf_url("3.root.json")), std::size_t{1});
  // Every metadata request carries the protocol header.
  for (const auto &request : f.transport.log)
    CHECK_EQ(request.header("Nexus-Protocol"), std::string("1"));

  std::vector<std::string> paths;
  for (const auto &target : f.client->targets())
    paths.push_back(target.path);
  std::sort(paths.begin(), paths.end());
  std::vector<std::string> want;
  for (const auto &p : expected().at("targets"))
    want.push_back(p.get<std::string>());
  CHECK(paths == want);

  const auto &artifact = test::manifest().at("artifacts").at("launcherNew");
  const auto target = f.client->get_target(artifact.at("targetPath").get<std::string>());
  CHECK(target.has_value());
  CHECK_EQ(target->length, artifact.at("length").get<std::uint64_t>());
  CHECK_EQ(target->sha256, artifact.at("sha256").get<std::string>());
  const auto info = target->nexus();
  CHECK(info.has_value());
  CHECK_EQ(info->component, std::string("launcher"));
  CHECK_EQ(info->version, std::string("1.2.0"));
  CHECK_EQ(info->release_id, artifact.at("releaseId").get<std::string>());
  CHECK_EQ(info->os, std::string("windows"));
  CHECK(!f.client->get_target("launcher/9.9.9/missing.zip").has_value());

  // Trusted state was persisted for every role.
  for (const char *role : {"root", "timestamp", "snapshot", "targets"})
    CHECK(f.store.files.count(role) == 1);
  CHECK_EQ(f.store.files.at("root"), test::fixture("repo/2.root.json"));
}

TEST_CASE(tuf_second_refresh_reuses_trusted_targets) {
  test::TufFixture f;
  test::serve_repo(f.transport);
  f.client->refresh();
  f.client->refresh();
  CHECK_EQ(f.transport.count(test::tuf_url("2.targets.json")), std::size_t{1});
  CHECK_EQ(f.transport.count(test::tuf_url("timestamp.json")), std::size_t{2});
  CHECK_EQ(f.transport.count(test::tuf_url("2.root.json")), std::size_t{1});
}

TEST_CASE(tuf_state_survives_restart_with_file_store) {
  test::TempDir dir;
  FileTrustStore store(dir.path / "trust");
  {
    test::TufFixture f(&store);
    test::serve_repo(f.transport);
    f.client->refresh();
  }
  CHECK(std::filesystem::exists(dir.path / "trust" / "root.json"));
  CHECK(std::filesystem::exists(dir.path / "trust" / "targets.json"));
  // No temporary files are left behind by atomic writes.
  for (const auto &entry : std::filesystem::directory_iterator(dir.path / "trust"))
    CHECK(entry.path().filename().u8string().find(".tmp-") == std::string::npos);

  test::TufFixture f(&store);
  test::serve_repo(f.transport);
  f.client->load();
  CHECK_EQ(f.client->root_version(), 2LL); // stored root wins over the older bootstrap
  f.client->refresh();
  CHECK_EQ(f.transport.count(test::tuf_url("2.root.json")), std::size_t{0});
  CHECK_EQ(f.transport.count(test::tuf_url("2.targets.json")), std::size_t{0});

  // Rollback protection survives the restart.
  test::TufFixture g(&store);
  test::serve_repo(g.transport, {{"timestamp.json", "variants/timestamp-rollback/timestamp.json"}});
  CHECK_ERROR(ErrorCode::rollback, g.client->refresh());
}

TEST_CASE(tuf_tampered_variants_rejected_with_expected_codes) {
  const auto &variants = test::manifest().at("variants");
  CHECK(variants.size() >= 15);
  for (const auto &variant : variants) {
    const auto name = variant.at("name").get<std::string>();
    const auto code = variant.at("error").get<std::string>();
    test::TufFixture f;
    if (variant.at("phase") == "after-main") {
      test::serve_repo(f.transport);
      f.client->refresh();
    }
    test::serve_repo(f.transport, test::variant_files(variant));
    bool threw = false;
    try {
      f.client->refresh();
    } catch (const Error &error) {
      threw = true;
      if (code != to_string(error.code()))
        test::fail(__FILE__, __LINE__,
                   "variant " + name + ": expected " + code + ", got " + to_string(error.code()) +
                       " (" + error.what() + ")");
    }
    ++test::check_count();
    if (!threw)
      test::fail(__FILE__, __LINE__, "variant " + name + ": refresh unexpectedly succeeded");
    CHECK(!f.client->refreshed());
    CHECK_ERROR_CTX(ErrorCode::unavailable, name,
                    (void)f.client->get_target("launcher/1.2.0/anything.zip"));
  }
}

TEST_CASE(tuf_fast_forward_recovery_after_timestamp_key_rotation) {
  const auto &ff = test::manifest().at("fastForward");
  test::TufFixture f;
  // Phase 1: only root v1 exists; a compromised v1 timestamp key pushed v99.
  test::serve_repo(f.transport, {{"timestamp.json", ff.at("timestampV99").get<std::string>()}},
                   {"2.root.json"});
  f.client->refresh();
  CHECK_EQ(f.client->root_version(), 1LL);
  CHECK_EQ(f.client->targets_version(), 1LL);

  // Phase 2a: without key rotation, the fast-forwarded version blocks progress.
  test::serve_repo(f.transport, {{"timestamp.json", ff.at("timestampV2OldKey").get<std::string>()}},
                   {"2.root.json"});
  CHECK_ERROR(ErrorCode::rollback, f.client->refresh());

  // Phase 2b: root v2 rotates the timestamp key; the client forgets v99 and recovers.
  test::serve_repo(f.transport);
  f.client->refresh();
  CHECK_EQ(f.client->root_version(), 2LL);
  CHECK_EQ(f.client->targets_version(), 2LL);
  const auto stored = json::parse(f.store.files.at("timestamp"));
  CHECK_EQ(stored.at("signed").at("version").get<long long>(), 2LL);
}

TEST_CASE(tuf_expiry_uses_injected_clock) {
  // Root expiry.
  {
    test::TufFixture f;
    test::serve_repo(f.transport);
    f.clock.value = *parse_utc(expected().at("rootExpires").get<std::string>());
    CHECK_ERROR(ErrorCode::expired, f.client->refresh());
  }
  // Timestamp expiry (7 days after the fixture clock).
  {
    test::TufFixture f;
    test::serve_repo(f.transport);
    f.clock.value = test::fixture_now() + 8 * 86400;
    CHECK_ERROR(ErrorCode::expired, f.client->refresh());
  }
  // One second before timestamp expiry is still fine.
  {
    test::TufFixture f;
    test::serve_repo(f.transport);
    f.clock.value = test::fixture_now() + 7 * 86400 - 1;
    f.client->refresh();
    CHECK(f.client->refreshed());
  }
}

TEST_CASE(tuf_offline_targets_report_expiry) {
  test::TufFixture f;
  test::serve_repo(f.transport);
  f.client->refresh();

  // A new process without network access.
  f.transport.offline = true;
  f.reset();
  CHECK_ERROR(ErrorCode::network, f.client->refresh());
  auto offline = f.client->offline_targets();
  CHECK(offline.has_value());
  CHECK_EQ(offline->version, 2LL);
  CHECK(!offline->expired);
  CHECK(offline->find(test::manifest().at("artifacts").at("launcherNew").at("targetPath").get<std::string>())
            .has_value());
  // get_target() refuses stale data; offline_targets() is the explicit path.
  CHECK_ERROR(ErrorCode::unavailable, (void)f.client->get_target("x"));

  f.clock.value = *parse_utc(expected().at("targetsExpires").get<std::string>());
  offline = f.client->offline_targets();
  CHECK(offline.has_value());
  CHECK(offline->expired);

  // Verify an installed file against the cached signed target.
  test::TempDir dir;
  const auto &artifact = test::manifest().at("artifacts").at("launcherOld");
  const auto file = dir.path / "installed.zip";
  write_file_atomic(file, test::fixture(artifact.at("file").get<std::string>()));
  const auto target = offline->find(artifact.at("targetPath").get<std::string>());
  CHECK(target.has_value());
  verify_target_file(*target, file);
  write_file_atomic(file, "corrupted");
  CHECK_ERROR(ErrorCode::length_mismatch, verify_target_file(*target, file));
}

TEST_CASE(tuf_discards_corrupt_local_state) {
  test::TufFixture f;
  f.store.save("root", "garbage");
  f.store.save("timestamp", "{\"signed\":{}}");
  f.store.save("snapshot", test::fixture("variants/timestamp-forged-signature/timestamp.json"));
  test::serve_repo(f.transport);
  f.client->load();
  CHECK(f.store.files.count("root") == 0);
  CHECK(f.store.files.count("timestamp") == 0);
  CHECK(f.store.files.count("snapshot") == 0);
  f.client->refresh();
  CHECK_EQ(f.client->root_version(), 2LL);
}

TEST_CASE(tuf_rejects_invalid_bootstrap_root) {
  test::FakeTransport transport;
  MemoryTrustStore store;
  HttpMetadataSource source(transport, test::server_config());
  TufClientOptions options;
  options.source = &source;
  options.store = &store;
  options.now = [] { return test::fixture_now(); };
  // Root v2 signed by only one of its own two keys is not self-signed.
  options.bootstrap_root = test::fixture("variants/root-new-threshold-not-met/2.root.json");
  TufClient bad(options);
  CHECK_ERROR(ErrorCode::bad_signature, bad.load());
  options.bootstrap_root = "not json";
  TufClient garbage(options);
  CHECK_ERROR(ErrorCode::malformed, garbage.load());
  // A later root can also be the shipped anchor.
  options.bootstrap_root = test::fixture("repo/2.root.json");
  TufClient later(options);
  test::serve_repo(transport);
  later.refresh();
  CHECK_EQ(later.root_version(), 2LL);
}

TEST_CASE(tuf_maps_transport_failures) {
  {
    test::TufFixture f;
    test::serve_repo(f.transport);
    f.transport.routes[test::tuf_url("timestamp.json")].status = 503;
    CHECK_ERROR(ErrorCode::server_unavailable, f.client->refresh());
  }
  {
    test::TufFixture f;
    test::serve_repo(f.transport, {}, {"timestamp.json"});
    CHECK_ERROR(ErrorCode::not_found, f.client->refresh());
  }
  {
    test::TufFixture f;
    test::serve_repo(f.transport);
    f.transport.routes[test::tuf_url("2.snapshot.json")].network_error = true;
    try {
      f.client->refresh();
      test::fail(__FILE__, __LINE__, "expected a network error");
    } catch (const Error &error) {
      CHECK(error.code() == ErrorCode::network);
      CHECK(error.retryable());
    }
  }
  {
    // A root larger than 512 KiB is refused before parsing.
    test::TufFixture f;
    test::serve_repo(f.transport);
    f.transport.routes[test::tuf_url("2.root.json")].body.append(600 * 1024, ' ');
    CHECK_ERROR(ErrorCode::too_large, f.client->refresh());
  }
}

TEST_CASE(tuf_max_root_rotations_is_honoured) {
  test::FakeTransport transport;
  MemoryTrustStore store;
  HttpMetadataSource source(transport, test::server_config());
  TufClientOptions options;
  options.source = &source;
  options.store = &store;
  options.now = [] { return test::fixture_now(); };
  options.bootstrap_root = test::fixture("repo/1.root.json");
  options.max_root_rotations = 1;
  TufClient client(options);
  test::serve_repo(transport);
  client.refresh();
  CHECK_EQ(client.root_version(), 2LL);
  CHECK_EQ(transport.count(test::tuf_url("3.root.json")), std::size_t{0});
}
