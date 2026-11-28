#pragma once
// Shared test utilities: fixture access, an in-memory fake HTTP transport
// that serves the fixture repository, temporary directories and clocks.
#include "harness.hpp"
#include "nexus/nexus.hpp"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <deque>
#include <fstream>
#include <map>
#include <random>
#include <string>
#include <utility>

namespace test {

inline std::string read_bytes(const std::filesystem::path &path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream)
    throw Failure("Missing fixture file: " + path.u8string());
  std::ostringstream data;
  data << stream.rdbuf();
  return data.str();
}

inline std::string fixture(const std::string &relative) {
  return read_bytes(fixtures() / std::filesystem::u8path(relative));
}

inline nlohmann::json fixture_json(const std::string &relative) {
  return nlohmann::json::parse(fixture(relative));
}

inline const nlohmann::json &manifest() {
  static const nlohmann::json value = fixture_json("manifest.json");
  return value;
}

inline nexus::UnixSeconds fixture_now() { return *nexus::parse_utc(manifest().at("now").get<std::string>()); }

inline std::string base_url() { return manifest().at("baseUrl").get<std::string>(); }
inline std::string product() { return manifest().at("product").get<std::string>(); }
inline std::string tuf_url(const std::string &name) {
  return base_url() + manifest().at("tufPath").get<std::string>() + name;
}

/// Mutable clock shared by a test.
struct TestClock {
  nexus::UnixSeconds value = fixture_now();
  nexus::Clock fn() {
    return [this] { return value; };
  }
};

struct TempDir {
  std::filesystem::path path;
  TempDir() {
    std::random_device device;
    path = std::filesystem::temp_directory_path() /
           ("nexus-client-test-" + std::to_string(device()) + std::to_string(device()));
    std::filesystem::create_directories(path);
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
  TempDir(const TempDir &) = delete;
  TempDir &operator=(const TempDir &) = delete;
};

struct Route {
  int status = 200;
  std::string body;
  nexus::HttpHeaders headers;
  bool ranges = true;            ///< Honour "Range: bytes=N-" with 206.
  std::uint64_t fail_after = 0;  ///< Bytes delivered before a simulated reset...
  int resets_left = 0;           ///< ...for this many requests.
  std::deque<int> status_queue;  ///< Statuses returned (with empty bodies) before `status`.
  bool network_error = false;    ///< Throw a connection failure.
};

/// A plain route: `status` with `body`, every other option at its default.
inline Route make_route(int status, std::string body) {
  Route route;
  route.status = status;
  route.body = std::move(body);
  return route;
}

struct LoggedRequest {
  std::string method, url, body;
  nexus::HttpHeaders headers;
  std::string header(const std::string &name) const { return nexus::find_header(headers, name); }
};

/// In-memory transport. Streams bodies in 16 KiB chunks like a real client.
class FakeTransport final : public nexus::HttpTransport {
public:
  std::map<std::string, Route> routes;
  std::vector<LoggedRequest> log;
  bool offline = false;

  nexus::HttpResponse send(const nexus::HttpRequest &request) override {
    log.push_back({request.method, request.url, request.body, request.headers});
    if (offline)
      throw nexus::Error(nexus::ErrorCode::network, "Simulated offline");
    nexus::HttpResponse response;
    const auto found = routes.find(request.url);
    if (found == routes.end()) {
      response.status = 404;
      response.body = R"({"error":{"code":"not_found","message":"Not found","requestId":"t"}})";
      return deliver(request, response);
    }
    Route &route = found->second;
    if (route.network_error)
      throw nexus::Error(nexus::ErrorCode::network, "Simulated connection failure");
    if (!route.status_queue.empty()) {
      response.status = route.status_queue.front();
      route.status_queue.pop_front();
      return deliver(request, response);
    }
    response.status = route.status;
    response.headers = route.headers;
    response.body = route.body;
    const auto range = nexus::find_header(request.headers, "Range");
    if (route.ranges && route.status == 200 && range.rfind("bytes=", 0) == 0 &&
        range.back() == '-') {
      const auto start = std::stoull(range.substr(6, range.size() - 7));
      if (start >= route.body.size()) {
        response.status = 416;
        response.body.clear();
      } else {
        response.status = 206;
        response.body = route.body.substr(start);
        response.headers.emplace_back("Content-Range", "bytes " + std::to_string(start) + "-" +
                                                           std::to_string(route.body.size() - 1) +
                                                           "/" + std::to_string(route.body.size()));
      }
    }
    std::uint64_t limit = UINT64_MAX;
    if (route.resets_left > 0) {
      --route.resets_left;
      limit = route.fail_after;
    }
    return deliver(request, response, limit);
  }

  std::size_t count(const std::string &url) const {
    return static_cast<std::size_t>(std::count_if(
        log.begin(), log.end(), [&](const LoggedRequest &r) { return r.url == url; }));
  }

private:
  static nexus::HttpResponse deliver(const nexus::HttpRequest &request,
                                     nexus::HttpResponse response,
                                     std::uint64_t reset_after = UINT64_MAX) {
    if (!request.on_body) {
      if (reset_after != UINT64_MAX)
        throw nexus::Error(nexus::ErrorCode::network, "Simulated connection reset");
      return response;
    }
    if (request.on_headers && !request.on_headers(response.status, response.headers)) {
      response.body.clear();
      return response;
    }
    std::uint64_t sent = 0;
    const std::size_t chunk = 16 * 1024;
    for (std::size_t at = 0; at < response.body.size(); at += chunk) {
      const auto size = std::min(chunk, response.body.size() - at);
      if (sent + size > reset_after) {
        // Deliver what fits, then drop the connection.
        const auto partial = static_cast<std::size_t>(reset_after - sent);
        if (partial > 0)
          request.on_body(response.body.data() + at, partial);
        throw nexus::Error(nexus::ErrorCode::network, "Simulated connection reset");
      }
      if (!request.on_body(response.body.data() + at, size))
        break;
      sent += size;
    }
    response.body.clear();
    return response;
  }
};

/// Routes every file of fixtures/interop/repo plus `overrides`
/// (name -> fixture-relative file) under the product's TUF URL.
inline void serve_repo(FakeTransport &transport,
                       const std::map<std::string, std::string> &overrides = {},
                       const std::vector<std::string> &hidden = {}) {
  for (const auto &entry : std::filesystem::directory_iterator(fixtures() / "repo")) {
    const auto name = entry.path().filename().u8string();
    transport.routes[tuf_url(name)] = make_route(200, read_bytes(entry.path()));
  }
  for (const auto &[name, file] : overrides)
    transport.routes[tuf_url(name)] = make_route(200, fixture(file));
  for (const auto &name : hidden)
    transport.routes.erase(tuf_url(name));
}

inline std::map<std::string, std::string> variant_files(const nlohmann::json &variant) {
  std::map<std::string, std::string> files;
  for (auto it = variant.at("files").begin(); it != variant.at("files").end(); ++it)
    files[it.key()] = it.value().get<std::string>();
  return files;
}

inline nexus::ServerConfig server_config(const std::string &token = "") {
  nexus::ServerConfig config;
  config.base_url = base_url();
  config.product = product();
  config.installation_token = token;
  config.user_agent = "nexus-client-tests/1";
  return config;
}

/// Bundles source + client over a fake transport and a memory store.
struct TufFixture {
  FakeTransport transport;
  nexus::MemoryTrustStore store;
  TestClock clock;
  nexus::HttpMetadataSource source{transport, server_config()};
  std::unique_ptr<nexus::TufClient> client;

  explicit TufFixture(nexus::TrustStore *custom_store = nullptr) { reset(custom_store); }
  void reset(nexus::TrustStore *custom_store = nullptr) {
    nexus::TufClientOptions options;
    options.source = &source;
    options.store = custom_store ? custom_store : &store;
    options.bootstrap_root = fixture(manifest().at("bootstrapRoot").get<std::string>());
    options.now = clock.fn();
    client = std::make_unique<nexus::TufClient>(std::move(options));
  }
};

/// Serves an artifact from the manifest at its download URL.
inline Route &serve_artifact(FakeTransport &transport, const nlohmann::json &artifact) {
  const auto url = base_url() + "/" +
                   [&] {
                     auto file = artifact.at("file").get<std::string>();
                     return "downloads/v1/" + file.substr(std::string("downloads/").size());
                   }();
  auto &route = transport.routes[url];
  route = make_route(200, fixture(artifact.at("file").get<std::string>()));
  return route;
}

} // namespace test
