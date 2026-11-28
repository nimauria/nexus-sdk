// Update checks, offer validation against TUF, resumable verified downloads, update plans.
#include "support.hpp"

using namespace nexus;
using nlohmann::json;

namespace {

const char *token = "nxi_0b7e7c43-5d3c-4a43-9f61-7d8e1f2a3b4c.s3cr3t";

std::string check_url() {
  return test::base_url() + "/api/distribution/v1/products/" + test::product() + "/updates/check";
}

UpdateCheckRequest fixture_request() {
  UpdateCheckRequest request;
  request.component = "launcher";
  request.installed_version = "1.1.0";
  request.channel = "stable";
  request.platform = {"windows", "x64"};
  request.updater_version = "1.0.0";
  request.installed_components = {{"runtime", "1.9.0"}};
  request.cohort_key = "6f1c8a5e-2b7d-4c3a-9e8f-0a1b2c3d4e5f";
  return request;
}

struct UpdateFixture : test::TufFixture {
  UpdateClient updates{transport, test::server_config(token), *client};
  UpdateFixture() {
    test::serve_repo(transport);
    respond(test::fixture("responses/update-available.json"));
  }
  void respond(const std::string &body, int status = 200) {
    transport.routes[check_url()] = test::make_route(status, body);
  }
  void respond(const json &document) { respond(document.dump()); }
};

const json &artifact(const char *name) { return test::manifest().at("artifacts").at(name); }

ReleaseOffer offer_for(const json &response_doc) {
  return UpdateCheckResponse::parse(response_doc).update->release;
}

} // namespace

TEST_CASE(update_request_matches_protocol_fixture) {
  CHECK_EQ(fixture_request().to_json(), test::fixture_json("responses/update-check-request.json"));
  UpdateCheckRequest fresh;
  fresh.component = "launcher";
  fresh.platform = {"linux", "x64"};
  const auto body = fresh.to_json();
  CHECK(body.at("installedVersion").is_null());
  CHECK(!body.contains("installedComponents"));
  CHECK_EQ(body.at("protocol").get<int>(), 1);
  UpdateCheckRequest invalid = fresh;
  invalid.component = "Launcher";
  CHECK_ERROR(ErrorCode::invalid_argument, (void)invalid.to_json());
}

TEST_CASE(update_check_sends_headers_and_parses_response) {
  UpdateFixture f;
  const auto response = f.updates.check(fixture_request());
  CHECK(response.status == UpdateStatus::update_available);
  CHECK(response.update.has_value());
  CHECK_EQ(response.update->release.version, std::string("1.2.0"));
  CHECK_EQ(response.update->requires_releases.size(), std::size_t{1});
  CHECK_EQ(response.metadata_root_version, 2LL);
  CHECK_EQ(response.policy.at("mode").get<std::string>(), std::string("approval"));
  const auto &request = f.transport.log.back();
  CHECK_EQ(request.method, std::string("POST"));
  CHECK_EQ(request.url, check_url());
  CHECK_EQ(request.header("Nexus-Protocol"), std::string("1"));
  CHECK_EQ(request.header("Authorization"), std::string("Bearer ") + token);
  CHECK_EQ(request.header("Content-Type"), std::string("application/json"));
  CHECK_EQ(json::parse(request.body), fixture_request().to_json());
  // check() alone never touches TUF.
  CHECK_EQ(f.transport.count(test::tuf_url("timestamp.json")), std::size_t{0});
}

TEST_CASE(update_check_and_verify_accepts_signed_offers) {
  UpdateFixture f;
  const auto result = f.updates.check_and_verify(fixture_request());
  CHECK_EQ(result.downloads.size(), std::size_t{2});
  // `requires` first, then the release itself.
  CHECK_EQ(result.downloads[0].release.component, std::string("runtime"));
  CHECK_EQ(result.downloads[1].release.component, std::string("launcher"));
  const auto &launcher = result.downloads[1];
  CHECK_EQ(launcher.target.sha256, artifact("launcherNew").at("sha256").get<std::string>());
  CHECK_EQ(launcher.download_url,
           test::base_url() + "/downloads/v1/" +
               artifact("launcherNew").at("file").get<std::string>().substr(10));
}

TEST_CASE(update_up_to_date_skips_tuf) {
  UpdateFixture f;
  f.respond(test::fixture("responses/up-to-date.json"));
  const auto result = f.updates.check_and_verify(fixture_request());
  CHECK(result.response.status == UpdateStatus::up_to_date);
  CHECK(result.downloads.empty());
  CHECK_EQ(f.transport.count(test::tuf_url("timestamp.json")), std::size_t{0});
}

TEST_CASE(update_check_error_statuses) {
  UpdateFixture f;
  f.respond(test::fixture("responses/unsupported-protocol.json"), 400);
  CHECK_ERROR(ErrorCode::unsupported_protocol, f.updates.check(fixture_request()));
  f.respond(R"({"error":{"code":"validation_failed","message":"bad","requestId":"x"}})", 400);
  CHECK_ERROR(ErrorCode::http_error, f.updates.check(fixture_request()));
  f.respond(test::fixture("responses/server-error.json"), 503);
  try {
    f.updates.check(fixture_request());
    test::fail(__FILE__, __LINE__, "expected server_unavailable");
  } catch (const Error &error) {
    CHECK(error.code() == ErrorCode::server_unavailable);
    CHECK(error.retryable());
    CHECK_EQ(error.http_status(), 503);
  }
  f.respond("", 429);
  CHECK_ERROR(ErrorCode::server_unavailable, f.updates.check(fixture_request()));
  f.respond(R"({"error":{"code":"unauthorized","message":"no","requestId":"x"}})", 401);
  CHECK_ERROR(ErrorCode::unauthorized, f.updates.check(fixture_request()));
  f.respond("<html>proxy</html>", 200);
  CHECK_ERROR(ErrorCode::malformed, f.updates.check(fixture_request()));
  auto wrong_protocol = test::fixture_json("responses/up-to-date.json");
  wrong_protocol["protocol"] = 2;
  f.respond(wrong_protocol);
  CHECK_ERROR(ErrorCode::unsupported_protocol, f.updates.check(fixture_request()));
  auto other_product = test::fixture_json("responses/up-to-date.json");
  other_product["product"] = "studio-lite";
  f.respond(other_product);
  CHECK_ERROR(ErrorCode::malformed, f.updates.check(fixture_request()));
  f.transport.routes[check_url()].network_error = true;
  CHECK_ERROR(ErrorCode::network, f.updates.check(fixture_request()));
}

TEST_CASE(update_offer_must_match_signed_target) {
  const auto base = test::fixture_json("responses/update-available.json");
  const auto mutate = [&](const std::function<void(json &)> &change) {
    auto doc = base;
    change(doc.at("update").at("release"));
    return doc;
  };
  struct Case {
    const char *name;
    ErrorCode code;
    std::function<void(json &)> change;
  };
  const std::vector<Case> cases = {
      {"wrong sha256", ErrorCode::hash_mismatch,
       [](json &r) { r["artifact"]["sha256"] = std::string(64, 'a'); }},
      {"wrong length", ErrorCode::length_mismatch,
       [](json &r) { r["artifact"]["length"] = r["artifact"]["length"].get<long long>() + 1; }},
      {"unknown target", ErrorCode::not_found,
       [](json &r) { r["artifact"]["targetPath"] = "launcher/1.2.0/other.zip"; }},
      {"version differs from target", ErrorCode::offer_mismatch,
       [](json &r) { r["version"] = "1.2.1"; }},
      {"older target offered as newer", ErrorCode::offer_mismatch,
       [&](json &r) {
         // Points at the signed 1.1.0 target while claiming 1.2.0.
         r["artifact"]["targetPath"] = artifact("launcherOld").at("targetPath");
         r["artifact"]["filename"] = artifact("launcherOld").at("filename");
         r["artifact"]["length"] = artifact("launcherOld").at("length");
         r["artifact"]["sha256"] = artifact("launcherOld").at("sha256");
       }},
      {"release id differs", ErrorCode::offer_mismatch,
       [](json &r) { r["releaseId"] = "00000000-0000-4000-8000-000000000000"; }},
      {"platform differs", ErrorCode::offer_mismatch,
       [](json &r) { r["artifact"]["platform"]["os"] = "linux"; }},
      {"plain http url", ErrorCode::malformed,
       [](json &r) { r["artifact"]["url"] = "http://evil.example/a.zip"; }},
  };
  for (const auto &c : cases) {
    UpdateFixture f;
    f.respond(mutate(c.change));
    CHECK_ERROR_CTX(c.code, c.name, (void)f.updates.check_and_verify(fixture_request()));
  }
  // Mismatched component of the main release.
  {
    UpdateFixture f;
    auto doc = base;
    doc["update"]["release"] = doc["update"]["requires"][0];
    f.respond(doc);
    CHECK_ERROR(ErrorCode::offer_mismatch, (void)f.updates.check_and_verify(fixture_request()));
  }
  // A tampered `requires` entry is rejected too.
  {
    UpdateFixture f;
    auto doc = base;
    doc["update"]["requires"][0]["artifact"]["sha256"] = std::string(64, 'b');
    f.respond(doc);
    CHECK_ERROR(ErrorCode::hash_mismatch, (void)f.updates.check_and_verify(fixture_request()));
  }
}

TEST_CASE(update_never_downgrades) {
  const auto doc = test::fixture_json("responses/update-available.json");
  {
    UpdateFixture f;
    auto request = fixture_request();
    request.installed_version = "1.3.0";
    CHECK_ERROR(ErrorCode::downgrade, (void)f.updates.check_and_verify(request));
  }
  {
    UpdateFixture f;
    auto request = fixture_request();
    request.installed_version = "1.2.0"; // same version is not an update either
    CHECK_ERROR(ErrorCode::downgrade, (void)f.updates.check_and_verify(request));
  }
  {
    UpdateFixture f;
    auto request = fixture_request();
    request.installed_components["runtime"] = "2.0.1";
    CHECK_ERROR(ErrorCode::downgrade, (void)f.updates.check_and_verify(request));
  }
  {
    // Fresh installs accept any signed version; validate_offer requires a refresh first.
    UpdateFixture f;
    CHECK_ERROR(ErrorCode::unavailable, (void)f.updates.validate_offer(offer_for(doc), std::nullopt));
    f.client->refresh();
    const auto verified = f.updates.validate_offer(offer_for(doc), std::nullopt);
    CHECK_EQ(verified.release.version, std::string("1.2.0"));
  }
}

TEST_CASE(update_check_reports_expired_metadata) {
  UpdateFixture f;
  f.clock.value = test::fixture_now() + 30 * 86400;
  CHECK_ERROR(ErrorCode::expired, (void)f.updates.check_and_verify(fixture_request()));
}

TEST_CASE(download_verifies_and_moves_into_place) {
  UpdateFixture f;
  test::serve_artifact(f.transport, artifact("launcherNew"));
  const auto result = f.updates.check_and_verify(fixture_request());
  test::TempDir dir;
  const auto destination = dir.path / "staging" / "launcher.zip";
  std::uint64_t last_progress = 0;
  DownloadOptions options;
  options.progress = [&](std::uint64_t done, std::uint64_t total) {
    CHECK(done <= total);
    last_progress = done;
  };
  const auto download = f.updates.download(result.downloads[1], destination, options);
  CHECK_EQ(download.length, artifact("launcherNew").at("length").get<std::uint64_t>());
  CHECK_EQ(download.sha256, artifact("launcherNew").at("sha256").get<std::string>());
  CHECK_EQ(download.attempts, 1);
  CHECK(!download.resumed);
  CHECK_EQ(last_progress, download.length);
  CHECK(std::filesystem::exists(destination));
  CHECK(!std::filesystem::exists(dir.path / "staging" / "launcher.zip.part"));
  CHECK_EQ(hash_file(destination).sha256, download.sha256);
  // Same-origin downloads carry the installation token (restricted products).
  CHECK_EQ(f.transport.log.back().header("Authorization"), std::string("Bearer ") + token);
}

TEST_CASE(download_resumes_after_interrupted_attempt) {
  UpdateFixture f;
  auto &route = test::serve_artifact(f.transport, artifact("launcherNew"));
  route.resets_left = 1;
  route.fail_after = 70000; // connection drops mid-chunk on the first attempt
  const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
  test::TempDir dir;
  const auto download = f.updates.download(offers[1], dir.path / "launcher.zip");
  CHECK_EQ(download.attempts, 2);
  CHECK(download.resumed);
  CHECK_EQ(download.sha256, artifact("launcherNew").at("sha256").get<std::string>());
  const auto &second = f.transport.log.back();
  CHECK_EQ(second.header("Range"), std::string("bytes=70000-"));
}

TEST_CASE(download_resumes_across_calls) {
  UpdateFixture f;
  auto &route = test::serve_artifact(f.transport, artifact("launcherNew"));
  route.resets_left = 1;
  route.fail_after = 100000;
  const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
  test::TempDir dir;
  const auto destination = dir.path / "launcher.zip";
  DownloadOptions once;
  once.max_attempts = 1;
  try {
    f.updates.download(offers[1], destination, once);
    test::fail(__FILE__, __LINE__, "expected the interrupted download to fail");
  } catch (const Error &error) {
    CHECK(error.code() == ErrorCode::network);
    CHECK(error.retryable());
  }
  auto part = destination;
  part += ".part";
  CHECK(std::filesystem::exists(part));
  CHECK_EQ(std::filesystem::file_size(part), std::uintmax_t{100000});
  CHECK(!std::filesystem::exists(destination));
  // Next launch: the partial file is continued with a Range request.
  const auto download = f.updates.download(offers[1], destination, once);
  CHECK(download.resumed);
  CHECK_EQ(f.transport.log.back().header("Range"), std::string("bytes=100000-"));
  CHECK_EQ(download.sha256, artifact("launcherNew").at("sha256").get<std::string>());
}

TEST_CASE(download_restarts_when_server_ignores_range) {
  UpdateFixture f;
  auto &route = test::serve_artifact(f.transport, artifact("launcherNew"));
  route.ranges = false;
  route.resets_left = 1;
  route.fail_after = 50000;
  const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
  test::TempDir dir;
  const auto download = f.updates.download(offers[1], dir.path / "launcher.zip");
  CHECK_EQ(download.attempts, 2);
  CHECK_EQ(download.sha256, artifact("launcherNew").at("sha256").get<std::string>());
}

TEST_CASE(download_rejects_corrupt_or_oversized_bytes) {
  test::TempDir dir;
  {
    UpdateFixture f;
    auto &route = test::serve_artifact(f.transport, artifact("launcherNew"));
    route.body[12345] = static_cast<char>(route.body[12345] ^ 0x01);
    const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
    const auto destination = dir.path / "corrupt.zip";
    CHECK_ERROR(ErrorCode::hash_mismatch, f.updates.download(offers[1], destination));
    CHECK(!std::filesystem::exists(destination));
    auto part = destination;
    part += ".part";
    CHECK(!std::filesystem::exists(part)); // corrupt bytes are never resumed
  }
  {
    UpdateFixture f;
    auto &route = test::serve_artifact(f.transport, artifact("launcherNew"));
    route.body += "trailing bytes";
    const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
    CHECK_ERROR(ErrorCode::length_mismatch, f.updates.download(offers[1], dir.path / "long.zip"));
  }
  {
    UpdateFixture f;
    const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
    CHECK_ERROR(ErrorCode::not_found, f.updates.download(offers[1], dir.path / "missing.zip"));
  }
  {
    // A stale oversized partial file is discarded rather than trusted.
    UpdateFixture f;
    test::serve_artifact(f.transport, artifact("launcherNew"));
    const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
    const auto destination = dir.path / "stale.zip";
    auto part = destination;
    part += ".part";
    write_file_atomic(part, std::string(300 * 1024, 'x'));
    const auto download = f.updates.download(offers[1], destination);
    CHECK_EQ(download.sha256, artifact("launcherNew").at("sha256").get<std::string>());
  }
}

TEST_CASE(download_retries_temporary_server_errors) {
  UpdateFixture f;
  auto &route = test::serve_artifact(f.transport, artifact("runtime"));
  route.status_queue = {503, 502};
  const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
  test::TempDir dir;
  const auto download = f.updates.download(offers[0], dir.path / "runtime.zip");
  CHECK_EQ(download.attempts, 3);
  CHECK_EQ(download.sha256, artifact("runtime").at("sha256").get<std::string>());

  auto &again = test::serve_artifact(f.transport, artifact("runtime"));
  again.status_queue = {503, 503, 503};
  CHECK_ERROR(ErrorCode::server_unavailable, f.updates.download(offers[0], dir.path / "r2.zip"));
  again.status_queue = {401};
  CHECK_ERROR(ErrorCode::unauthorized, f.updates.download(offers[0], dir.path / "r3.zip"));
}

TEST_CASE(download_cancellation_keeps_partial_file) {
  UpdateFixture f;
  test::serve_artifact(f.transport, artifact("launcherNew"));
  const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
  test::TempDir dir;
  const auto destination = dir.path / "launcher.zip";
  DownloadOptions options;
  options.progress = [](std::uint64_t, std::uint64_t) {};
  std::uint64_t seen = 0;
  bool cancel = false;
  options.progress = [&](std::uint64_t done, std::uint64_t) {
    seen = done;
    cancel = done >= 32 * 1024;
  };
  options.cancelled = [&] { return cancel; };
  CHECK_ERROR(ErrorCode::cancelled, f.updates.download(offers[1], destination, options));
  auto part = destination;
  part += ".part";
  CHECK(std::filesystem::exists(part));
  CHECK_EQ(std::filesystem::file_size(part), std::uintmax_t{seen});
  cancel = false;
  options.cancelled = {};
  const auto download = f.updates.download(offers[1], destination, options);
  CHECK(download.resumed);
}

TEST_CASE(download_never_sends_token_to_other_hosts) {
  UpdateFixture f;
  const auto &a = artifact("launcherNew");
  const std::string cdn = "https://cdn.example/" + a.at("sha256").get<std::string>();
  auto doc = test::fixture_json("responses/update-available.json");
  doc["update"]["release"]["artifact"]["url"] = cdn;
  f.respond(doc);
  f.transport.routes[cdn] = test::make_route(200, test::fixture(a.at("file").get<std::string>()));
  const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
  CHECK_EQ(offers[1].download_url, cdn);
  test::TempDir dir;
  f.updates.download(offers[1], dir.path / "launcher.zip");
  CHECK_EQ(f.transport.log.back().url, cdn);
  CHECK(f.transport.log.back().header("Authorization").empty());
}

TEST_CASE(resolve_url_rules) {
  UpdateFixture f;
  CHECK_EQ(f.updates.resolve_url("/downloads/v1/x/y/z.zip"), test::base_url() + "/downloads/v1/x/y/z.zip");
  CHECK_EQ(f.updates.resolve_url("https://cdn.example/a"), std::string("https://cdn.example/a"));
  CHECK_ERROR(ErrorCode::malformed, (void)f.updates.resolve_url("http://cdn.example/a"));
  CHECK_ERROR(ErrorCode::malformed, (void)f.updates.resolve_url("//cdn.example/a"));
  CHECK_ERROR(ErrorCode::malformed, (void)f.updates.resolve_url("downloads/a"));
  CHECK_ERROR(ErrorCode::malformed, (void)f.updates.resolve_url("/a\r\nInjected: 1"));
  CHECK_ERROR(ErrorCode::invalid_argument,
              UpdateClient(f.transport, ServerConfig{"ftp://x", "xenon", "", ""}, *f.client));
  CHECK_ERROR(ErrorCode::invalid_argument,
              UpdateClient(f.transport, ServerConfig{"https://x", "Xenon!", "", ""}, *f.client));
}

TEST_CASE(update_plan_round_trip_and_staged_verification) {
  UpdateFixture f;
  test::serve_artifact(f.transport, artifact("launcherNew"));
  const auto offers = f.updates.check_and_verify(fixture_request()).downloads;
  test::TempDir dir;
  const auto download = f.updates.download(offers[1], dir.path / "staging" / "launcher.zip");
  const auto plan = make_update_plan(test::product(), offers[1], download, std::string("1.1.0"),
                                     true, *f.client, test::fixture_now());
  const auto plan_file = dir.path / "plan.json";
  write_update_plan(plan_file, plan);
  const auto loaded = read_update_plan(plan_file);
  CHECK_EQ(loaded.to_json(), plan.to_json());
  CHECK_EQ(loaded.to_version, std::string("1.2.0"));
  CHECK_EQ(*loaded.from_version, std::string("1.1.0"));
  CHECK(loaded.self_update);
  CHECK(loaded.package_path.is_absolute());
  CHECK_EQ(loaded.root_version, 2LL);
  CHECK_EQ(loaded.targets_version, 2LL);
  CHECK_EQ(plan.to_json().at("createdAt").get<std::string>(), test::manifest().at("now").get<std::string>());
  verify_staged_package(loaded);

  // The updater re-verifies: a package modified after hand-off is refused.
  {
    std::fstream stream(loaded.package_path, std::ios::in | std::ios::out | std::ios::binary);
    stream.seekp(100);
    stream.put('\x42');
  }
  CHECK_ERROR(ErrorCode::hash_mismatch, verify_staged_package(loaded));

  auto document = plan.to_json();
  document["package"]["path"] = "relative/launcher.zip";
  CHECK_ERROR(ErrorCode::malformed, (void)UpdatePlan::from_json(document));
  document = plan.to_json();
  document.erase("toVersion");
  CHECK_ERROR(ErrorCode::malformed, (void)UpdatePlan::from_json(document));
  document = plan.to_json();
  document["kind"] = "something-else";
  CHECK_ERROR(ErrorCode::malformed, (void)UpdatePlan::from_json(document));
  CHECK_ERROR(ErrorCode::not_found, (void)read_update_plan(dir.path / "missing.json"));

  // A plan can never describe bytes that do not match the signed target.
  auto wrong = download;
  wrong.sha256 = std::string(64, 'c');
  CHECK_ERROR(ErrorCode::hash_mismatch,
              (void)make_update_plan(test::product(), offers[1], wrong, std::nullopt, true, *f.client, 0));
}
