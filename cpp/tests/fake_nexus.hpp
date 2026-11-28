#pragma once
// An in-memory Nexus for NexusClient tests (the C++ counterpart of
// typescript/client/test/helpers/fake-nexus.ts): it builds and signs a TUF
// repository at runtime, publishes the protection documents of licensed
// products, verifies request signatures (A6) and signs responses (A5) the
// way the server does, and issues licence leases.
#include "support.hpp"
#include <cstdlib>
#include <set>

namespace test {

/// Ed25519 signer for TUF metadata (hex signatures) and documents.
struct TestSigner {
  nexus::InstallationKey key = nexus::InstallationKey::generate();
  nlohmann::json public_key() const { return nexus::tuf_key_from_raw(key.raw_public_key()); }
  const std::string &keyid() const { return key.key_id(); }
  std::string sign_hex(std::string_view bytes) const {
    const auto b64 = key.sign_text(bytes);
    const auto raw = nexus::base64url_decode(b64);
    return nexus::to_hex(raw->data(), raw->size());
  }
  nlohmann::json envelope(const nlohmann::json &signed_part) const {
    return {{"signed", signed_part},
            {"signatures",
             nlohmann::json::array({{{"keyid", keyid()},
                                     {"sig", sign_hex(nexus::canonicalize(signed_part))}}})}};
  }
};

struct FakeInstallation {
  std::string id, token, cohort_key, public_key, key_id;
  bool key_revoked = false;
};

struct FakeActivation {
  std::string licence_id;
  std::string device_key_id; ///< empty: not bound
  long long sequence = 0;
};

struct FakeRequest {
  std::string method, path, body;
  nexus::HttpHeaders headers;
  int status = 0;
  std::string header(const std::string &name) const { return nexus::find_header(headers, name); }
};

class FakeNexus final : public nexus::HttpTransport {
public:
  std::string base = "https://licensed.test";
  std::string product = "studio";
  bool licensed = true; ///< licensingMode optional/required: sign responses, require keys.
  TestClock clock;
  TestSigner root;
  TestSigner *api_signer = nullptr; ///< Signs responses (null: unsigned).
  TestSigner licensing_signer;
  std::vector<FakeRequest> requests;
  std::map<std::string, FakeInstallation> installations; ///< by id
  std::map<std::string, FakeActivation> activations;     ///< by installation id
  std::set<std::string> licences{"STUD-AB12-CD34-EF56"};
  std::set<std::string> challenges;
  std::set<std::string> nonces;
  std::vector<nlohmann::json> lease_bodies; ///< bodies of POST /lease (sequence, integrity)
  std::string mode = "up"; ///< "up", "offline" (network error), "http503"
  bool block_metadata = false; ///< TUF metadata requests fail with a network error.
  int block_metadata_requests = 0; ///< ...for this many requests.
  /// Rewrites a response before it is returned (tamper tests).
  std::function<void(const FakeRequest &, nexus::HttpResponse &)> rewrite;

  FakeNexus() { publish(); }

  // ------------------------------------------------------------ repository
  struct Target {
    std::string bytes;
    nlohmann::json custom;
  };
  std::map<std::string, Target> targets;
  std::map<std::string, std::string> files; ///< TUF names -> bytes
  long long version = 0;

  std::string expires() const { return nexus::format_utc(clock.value + 30 * 86400); }

  void publish() {
    ++version;
    if (version == 1) {
      const nlohmann::json keys{{root.keyid(), root.public_key()}};
      const nlohmann::json role{{"keyids", {root.keyid()}}, {"threshold", 1}};
      const nlohmann::json root_signed{{"_type", "root"},
                                       {"spec_version", "1.0.31"},
                                       {"version", 1},
                                       {"expires", nexus::format_utc(clock.value + 365 * 86400)},
                                       {"consistent_snapshot", true},
                                       {"keys", keys},
                                       {"roles",
                                        {{"root", role},
                                         {"timestamp", role},
                                         {"snapshot", role},
                                         {"targets", role}}}};
      files["1.root.json"] = root.envelope(root_signed).dump();
    }
    nlohmann::json entries = nlohmann::json::object();
    for (const auto &[path, target] : targets) {
      nlohmann::json entry{{"length", target.bytes.size()},
                           {"hashes", {{"sha256", nexus::sha256_hex(target.bytes)}}}};
      if (!target.custom.is_null())
        entry["custom"] = target.custom;
      entries[path] = entry;
    }
    const auto v = std::to_string(version);
    const auto targets_bytes = root.envelope({{"_type", "targets"},
                                              {"version", version},
                                              {"expires", expires()},
                                              {"targets", entries}})
                                   .dump();
    files[v + ".targets.json"] = targets_bytes;
    const auto snapshot_bytes = root.envelope({{"_type", "snapshot"},
                                               {"version", version},
                                               {"expires", expires()},
                                               {"meta", {{"targets.json", {{"version", version}}}}}})
                                    .dump();
    files[v + ".snapshot.json"] = snapshot_bytes;
    files["timestamp.json"] =
        root.envelope({{"_type", "timestamp"},
                       {"version", version},
                       {"expires", expires()},
                       {"meta",
                        {{"snapshot.json",
                          {{"version", version},
                           {"length", snapshot_bytes.size()},
                           {"hashes", {{"sha256", nexus::sha256_hex(snapshot_bytes)}}}}}}}})
            .dump();
  }

  std::string bootstrap_root() const { return files.at("1.root.json"); }

  void put_document(const std::string &path, const nlohmann::json &document,
                    const char *kind = nullptr, long long document_version = 0) {
    Target target;
    target.bytes = nexus::canonicalize(document);
    if (kind)
      target.custom = {
          {"nexus", {{"kind", "protection"}, {"document", kind}, {"version", document_version}}}};
    targets[path] = target;
    publish();
  }

  void publish_api_keys(const std::vector<const TestSigner *> &keys, long long doc_version) {
    nlohmann::json list = nlohmann::json::array();
    for (const auto *k : keys)
      list.push_back(k->public_key());
    put_document("nexus/api-keys.json",
                 {{"_type", "nexus-api-keys"}, {"version", doc_version}, {"product", product},
                  {"keys", list}},
                 "api-keys", doc_version);
  }

  void publish_endpoints(const std::vector<std::string> &api,
                         const std::vector<std::string> &downloads, long long doc_version) {
    put_document("nexus/endpoints.json",
                 {{"_type", "nexus-endpoints"}, {"version", doc_version}, {"product", product},
                  {"api", api}, {"downloads", downloads}, {"pins", nlohmann::json::array()}},
                 "endpoints", doc_version);
  }

  void publish_revocations(const std::vector<std::string> &licence_ids, long long doc_version) {
    put_document("nexus/revocations.json",
                 {{"_type", "nexus-revocations"}, {"version", doc_version}, {"product", product},
                  {"licences", licence_ids}, {"installations", nlohmann::json::array()},
                  {"installationKeys", nlohmann::json::array()}},
                 "revocations", doc_version);
  }

  void publish_licensing_keys(const std::vector<const TestSigner *> &keys) {
    nlohmann::json list = nlohmann::json::array();
    for (const auto *k : keys)
      list.push_back(k->public_key());
    put_document("nexus/licensing-keys.json", {{"keys", list}});
  }

  struct Release {
    std::string component, version, filename, path, release_id, tree_digest;
  };
  std::vector<Release> releases;

  Release publish_release(const std::string &component, const std::string &version_text,
                          const std::string &content, const std::string &tree = "") {
    Release r;
    r.component = component;
    r.version = version_text;
    r.filename = component + "-" + version_text + ".tar.gz";
    r.path = component + "/" + version_text + "/" + r.filename;
    r.release_id = "0b7e7c43-5d3c-4a43-9f61-" + std::string(12 - std::to_string(releases.size()).size(), '0') +
                   std::to_string(releases.size());
    r.tree_digest = tree;
    Target target;
    target.bytes = content;
    target.custom = {{"nexus",
                      {{"releaseId", r.release_id},
                       {"component", component},
                       {"version", version_text},
                       {"channels", {"stable"}},
                       {"platform", {{"os", "linux"}, {"arch", "x64"}}},
                       {"kind", "package"},
                       {"security", false}}}};
    if (!tree.empty())
      target.custom["nexus"]["treeDigest"] = tree;
    targets[r.path] = target;
    releases.push_back(r);
    publish();
    return r;
  }

  /// Official build verification: GET /api/distribution/v1/verify answers only when
  /// true (the product's public verification switch); 503 when verify_unavailable.
  bool public_verification = true;
  bool verify_unavailable = false;
  struct RevokedEntry {
    Release release;
    std::string status; ///< "revoked" or "withdrawn"
  };
  std::map<std::string, RevokedEntry> revoked_hashes; ///< by artifact sha256 and tree digest

  /// Revokes (or withdraws) a release the way the server does: its target leaves the
  /// signed metadata and the verify endpoint reports its hashes as revoked.
  void revoke_release(const Release &release, bool withdrawn = false) {
    const auto found = targets.find(release.path);
    if (found == targets.end())
      throw std::runtime_error("unknown release " + release.path);
    const RevokedEntry entry{release, withdrawn ? "withdrawn" : "revoked"};
    revoked_hashes[nexus::sha256_hex(found->second.bytes)] = entry;
    if (!release.tree_digest.empty())
      revoked_hashes[release.tree_digest] = entry;
    targets.erase(found);
    publish();
  }

  nlohmann::json lease_for(const std::string &installation_id, const FakeActivation &activation,
                           const TestSigner &signer) const {
    const nlohmann::json lease{{"_type", "nexus-licence-lease"},
                               {"spec", 1},
                               {"leaseId", "6f1c8a5e-2b7d-4c3a-9e8f-" +
                                               std::string(11, '0') +
                                               std::to_string(activation.sequence % 10)},
                               {"licenceId", activation.licence_id},
                               {"product", product},
                               {"installationId", installation_id},
                               {"deviceKeyId", activation.device_key_id.empty()
                                                   ? nlohmann::json(nullptr)
                                                   : nlohmann::json(activation.device_key_id)},
                               {"licenceType", "perpetual"},
                               {"status", "active"},
                               {"features", {"export"}},
                               {"channels", nullptr},
                               {"issuedAt", nexus::format_utc(clock.value)},
                               {"refreshAfter", nexus::format_utc(clock.value + 7 * 86400)},
                               {"validUntil", nexus::format_utc(clock.value + 14 * 86400)},
                               {"licenceExpiresAt", nullptr},
                               {"updateEligibleUntil", nullptr},
                               {"supportUntil", nullptr},
                               {"sequence", activation.sequence}};
    return signer.envelope(lease);
  }

  std::size_t count(const std::string &suffix) const {
    return static_cast<std::size_t>(
        std::count_if(requests.begin(), requests.end(), [&](const FakeRequest &r) {
          return r.path.size() >= suffix.size() &&
                 r.path.compare(r.path.size() - suffix.size(), suffix.size(), suffix) == 0;
        }));
  }

  // ------------------------------------------------------------ HTTP
  nexus::HttpResponse send(const nexus::HttpRequest &request) override {
    FakeRequest logged{request.method, "", request.body, request.headers, 0};
    if (request.url.rfind(base, 0) != 0)
      throw nexus::Error(nexus::ErrorCode::network, "Unknown host: " + request.url);
    logged.path = request.url.substr(base.size());
    const bool metadata = logged.path.find("/tuf/") != std::string::npos;
    if (mode == "offline" || (metadata && (block_metadata || block_metadata_requests > 0))) {
      if (metadata && block_metadata_requests > 0)
        --block_metadata_requests;
      requests.push_back(logged);
      throw nexus::Error(nexus::ErrorCode::network, "Simulated offline");
    }
    nexus::HttpResponse response;
    bool product_known = false;
    try {
      if (mode == "http503")
        response = error(503, "unavailable");
      else
        response = route(request, logged.path, product_known);
    } catch (const nexus::HttpResponse &failure) {
      response = failure;
    }
    // A5: licensed products sign every response for a request with a nonce.
    const auto nonce = nexus::find_header(request.headers, "Nexus-Request-Nonce");
    if (licensed && product_known && api_signer && nexus::is_valid_nonce(nonce)) {
      const auto ts = clock.value;
      response.headers.emplace_back(
          "Nexus-Response-Signature",
          "keyid=" + api_signer->keyid() + ",ts=" + std::to_string(ts) + ",sig=" +
              api_signer->key.sign_text(
                  nexus::response_signing_message(response.status, nonce, ts, response.body)));
    }
    logged.status = response.status;
    requests.push_back(logged);
    if (rewrite)
      rewrite(logged, response);
    return response;
  }

  static nexus::HttpResponse error(int status, const std::string &code) {
    nexus::HttpResponse response;
    response.status = status;
    response.body = nlohmann::json{{"error", {{"code", code}, {"message", code}, {"requestId", "t"}}}}.dump();
    return response;
  }
  static nexus::HttpResponse ok(const nlohmann::json &body, int status = 200) {
    nexus::HttpResponse response;
    response.status = status;
    response.body = body.dump();
    response.headers.emplace_back("Content-Type", "application/json");
    return response;
  }

private:
  /// Authenticates the installation of a request; nullptr when anonymous.
  FakeInstallation *authenticate(const nexus::HttpRequest &request) {
    const auto header = nexus::find_header(request.headers, "Authorization");
    if (header.empty())
      return nullptr;
    const auto token = header.substr(std::string("Bearer ").size());
    FakeInstallation *found = nullptr;
    for (auto &[id, installation] : installations)
      if (installation.token == token)
        found = &installation;
    if (!found)
      throw error(401, "invalid_installation_token");
    if (!found->key_id.empty()) {
      if (found->key_revoked)
        throw error(401, "installation_key_revoked");
      const auto params =
          nexus::parse_signature_params(nexus::find_header(request.headers, "Nexus-Signature"));
      if (!params)
        throw error(401, "request_signature_required");
      const auto get = [&](const char *k) {
        const auto it = params->find(k);
        return it == params->end() ? std::string() : it->second;
      };
      if (get("keyid") != found->key_id)
        throw error(401, "unknown_installation_key");
      const auto ts = std::stoll(get("ts"));
      if (std::llabs(clock.value - ts) > 300)
        throw error(401, "request_clock_skew");
      const auto message = nexus::request_signing_message(
          request.method, nexus::request_target(request.url), ts, get("nonce"), request.body);
      const auto sig = nexus::base64url_decode(get("sig"));
      const auto pub = nexus::base64url_decode(found->public_key);
      std::array<std::uint8_t, 64> s{};
      std::array<std::uint8_t, 32> p{};
      if (!sig || sig->size() != 64 || !pub || pub->size() != 32)
        throw error(401, "invalid_request_signature");
      std::copy(sig->begin(), sig->end(), s.begin());
      std::copy(pub->begin(), pub->end(), p.begin());
      if (!nexus::ed25519_verify(p, message.data(), message.size(), s))
        throw error(401, "invalid_request_signature");
      if (!nonces.insert(found->id + get("nonce")).second)
        throw error(401, "replayed_request");
    } else if (licensed) {
      throw error(401, "installation_key_required");
    }
    return found;
  }

  FakeInstallation &require(const nexus::HttpRequest &request) {
    auto *installation = authenticate(request);
    if (!installation)
      throw error(401, "installation_required");
    return *installation;
  }

  nexus::HttpResponse route(const nexus::HttpRequest &request, const std::string &path,
                            bool &product_known) {
    const std::string verify = "/api/distribution/v1/verify/";
    if (path.rfind(verify, 0) == 0 && request.method == "GET") {
      if (verify_unavailable)
        return error(503, "unavailable");
      const auto rest = path.substr(verify.size());
      const auto q = rest.find('?');
      const auto hash = rest.substr(0, q);
      const auto query = q == std::string::npos ? std::string() : rest.substr(q + 1);
      const bool scoped = query.empty() || query == "product=" + product;
      product_known = scoped;
      auto matches = nlohmann::json::array();
      std::string status = "unknown";
      const auto describe = [&](const Release &r, const std::string &release_status) {
        return nlohmann::json{{"product", product},     {"productName", product},
                              {"component", r.component}, {"version", r.version},
                              {"channels", {"stable"}},   {"platform", {{"os", "linux"}, {"arch", "x64"}}},
                              {"filename", r.filename},   {"targetPath", r.path},
                              {"kind", "package"},        {"matchedBy", "sha256"},
                              {"releaseStatus", release_status}};
      };
      if (public_verification && scoped) {
        for (const auto &r : releases) {
          const auto t = targets.find(r.path);
          if (t != targets.end() &&
              (nexus::sha256_hex(t->second.bytes) == hash || r.tree_digest == hash))
            matches.push_back(describe(r, "published"));
        }
        if (!matches.empty())
          status = "official";
        else if (const auto gone = revoked_hashes.find(hash); gone != revoked_hashes.end()) {
          status = "revoked";
          matches.push_back(describe(gone->second.release, gone->second.status));
        }
      }
      return ok({{"sha256", hash},
                 {"status", status},
                 {"checkedAt", nexus::format_utc(clock.value)},
                 {"matches", matches},
                 {"metadata", nlohmann::json::array()}});
    }
    const std::string tuf = "/api/distribution/v1/products/" + product + "/tuf/";
    if (path.rfind(tuf, 0) == 0) {
      if (authenticate(request))
        product_known = true;
      const auto found = files.find(path.substr(tuf.size()));
      if (found == files.end())
        return error(404, "not_found");
      nexus::HttpResponse response;
      response.status = 200;
      response.body = found->second;
      return response;
    }
    const std::string downloads = "/downloads/v1/" + product + "/";
    if (path.rfind(downloads, 0) == 0) {
      const auto rest = path.substr(downloads.size());
      const auto sha = rest.substr(0, rest.find('/'));
      for (const auto &[target_path, target] : targets)
        if (nexus::sha256_hex(target.bytes) == sha) {
          nexus::HttpResponse response;
          response.status = 200;
          response.body = target.bytes;
          if (request.on_headers && !request.on_headers(200, response.headers))
            return response;
          if (request.on_body) {
            request.on_body(response.body.data(), response.body.size());
            response.body.clear();
          }
          return response;
        }
      return error(404, "not_found");
    }
    const auto body = request.body.empty() ? nlohmann::json() : nlohmann::json::parse(request.body);
    if (path == "/api/installations/v1/challenge") {
      const auto challenge = nexus::new_nonce() + nexus::new_nonce().substr(0, 21);
      challenges.insert(challenge);
      return ok({{"challenge", challenge}, {"expiresAt", nexus::format_utc(clock.value + 300)}});
    }
    if (path == "/api/installations/v1/register") {
      product_known = true;
      FakeInstallation installation;
      installation.id = "1a2b3c4d-0000-4000-8000-" + std::string(11, '0') +
                        std::to_string(installations.size() % 10);
      installation.token = "nxi_" + installation.id + "." + nexus::new_nonce();
      installation.cohort_key = "6f1c8a5e-2b7d-4c3a-9e8f-0a1b2c3d4e5f";
      if (licensed) {
        if (!body.contains("publicKey") || !body.contains("challenge") || !body.contains("proof"))
          throw error(400, "installation_key_required");
        const auto challenge = body.at("challenge").get<std::string>();
        if (!challenges.erase(challenge))
          throw error(401, "invalid_challenge");
        installation.public_key = body.at("publicKey").get<std::string>();
        const auto message =
            nexus::registration_proof_message(product, challenge, installation.public_key);
        const auto sig = nexus::base64url_decode(body.at("proof").get<std::string>());
        const auto pub = nexus::base64url_decode(installation.public_key);
        std::array<std::uint8_t, 64> s{};
        std::array<std::uint8_t, 32> p{};
        if (!sig || sig->size() != 64 || !pub || pub->size() != 32)
          throw error(401, "invalid_key_proof");
        std::copy(sig->begin(), sig->end(), s.begin());
        std::copy(pub->begin(), pub->end(), p.begin());
        if (!nexus::ed25519_verify(p, message.data(), message.size(), s))
          throw error(401, "invalid_key_proof");
        installation.key_id = nexus::key_id(nexus::tuf_key_from_raw(p));
      }
      installations[installation.id] = installation;
      return ok({{"installationId", installation.id},
                 {"token", installation.token},
                 {"cohortKey", installation.cohort_key},
                 {"keyId", installation.key_id.empty() ? nlohmann::json(nullptr)
                                                       : nlohmann::json(installation.key_id)}},
                201);
    }
    if (path == "/api/distribution/v1/products/" + product + "/updates/check") {
      product_known = true;
      (void)authenticate(request);
      const auto component = body.at("component").get<std::string>();
      const auto installed = body.at("installedVersion");
      const Release *best = nullptr;
      for (const auto &r : releases)
        if (r.component == component &&
            (installed.is_null() ||
             nexus::compare_versions(r.version, installed.get<std::string>()) > 0) &&
            (!best || nexus::compare_versions(r.version, best->version) > 0))
          best = &r;
      nlohmann::json response{{"protocol", 1},
                              {"product", product},
                              {"component", component},
                              {"channel", "stable"},
                              {"checkedAt", nexus::format_utc(clock.value)},
                              {"status", best ? "update_available" : "up_to_date"},
                              {"installedRevoked", false},
                              {"eligibilityExpired", false},
                              {"update", nullptr},
                              {"blocked", nullptr},
                              {"policy", {{"mode", "automatic"}}},
                              {"metadata", {{"baseUrl", base + tuf}, {"rootVersion", 1}}}};
      if (best) {
        const auto &target = targets.at(best->path);
        response["update"] = {
            {"release",
             {{"releaseId", best->release_id},
              {"component", best->component},
              {"version", best->version},
              {"publishedAt", nexus::format_utc(clock.value)},
              {"security", false},
              {"mandatory", false},
              {"title", "t"},
              {"notes", ""},
              {"knownIssues", ""},
              {"installNotes", ""},
              {"rollbackNotes", ""},
              {"artifact",
               {{"targetPath", best->path},
                {"filename", best->filename},
                {"length", target.bytes.size()},
                {"sha256", nexus::sha256_hex(target.bytes)},
                {"url", "/downloads/v1/" + product + "/" + nexus::sha256_hex(target.bytes) + "/" +
                            best->filename},
                {"platform", {{"os", "linux"}, {"arch", "x64"}}},
                {"mediaType", "application/gzip"}}}}},
            {"stepping", false},
            {"mandatory", false},
            {"requires", nlohmann::json::array()}};
      }
      return ok(response);
    }
    if (path == "/api/installations/v1/status") {
      product_known = true;
      (void)require(request);
      nlohmann::json reply{{"ok", true}};
      if (body.contains("integrity")) {
        nlohmann::json components = nlohmann::json::array();
        bool intact = true;
        for (const auto &c : body.at("integrity").at("components")) {
          const auto found = targets.find(c.at("targetPath").get<std::string>());
          const bool same = found != targets.end() &&
                            found->second.custom.at("nexus").value("treeDigest", "") ==
                                c.at("treeDigest").get<std::string>();
          intact = intact && same;
          components.push_back({{"component", c.at("component")},
                                {"version", c.at("version")},
                                {"status", same ? "intact" : "tampered"}});
        }
        reply["integrity"] = {{"status", intact ? "intact" : "tampered"},
                              {"components", components},
                              {"leaseHold", !intact}};
      }
      return ok(reply);
    }
    if (path == "/api/installations/v1/reports") {
      product_known = true;
      const auto *installation = authenticate(request);
      if (licensed && !installation)
        throw error(401, "installation_required");
      return ok({{"id", "r1"}, {"releasePaused", false}}, 202);
    }
    if (path == "/api/licensing/v1/activate") {
      product_known = true;
      auto &installation = require(request);
      const auto key = body.at("licenceKey").get<std::string>();
      std::string upper = key;
      for (auto &c : upper)
        if (c >= 'a' && c <= 'z')
          c = static_cast<char>(c - 'a' + 'A');
      if (!licences.count(upper))
        throw error(404, "invalid_licence");
      FakeActivation activation;
      activation.licence_id = "9d0c7a2e-1111-4222-8333-0000000000" + std::to_string(10 + licences.size());
      activation.sequence = 1;
      if (body.at("devicePublicKey").is_string()) {
        const auto pub = nexus::base64url_decode(body.at("devicePublicKey").get<std::string>());
        const auto sig = nexus::base64url_decode(body.at("deviceProof").get<std::string>());
        std::array<std::uint8_t, 64> s{};
        std::array<std::uint8_t, 32> p{};
        std::copy(sig->begin(), sig->end(), s.begin());
        std::copy(pub->begin(), pub->end(), p.begin());
        const auto message = nexus::activation_challenge(installation.id, key);
        if (!nexus::ed25519_verify(p, message.data(), message.size(), s))
          throw error(400, "invalid_device_proof");
        activation.device_key_id = nexus::device_key_ids(p).front();
      }
      activations[installation.id] = activation;
      return ok({{"lease", lease_for(installation.id, activation, licensing_signer)},
                 {"licence", {{"id", activation.licence_id}, {"status", "active"}}}});
    }
    if (path == "/api/licensing/v1/lease") {
      product_known = true;
      auto &installation = require(request);
      lease_bodies.push_back(body);
      auto &activation = activations.at(installation.id);
      ++activation.sequence;
      return ok({{"lease", lease_for(installation.id, activation, licensing_signer)},
                 {"licence", {{"id", activation.licence_id}}}});
    }
    if (path == "/api/licensing/v1/deactivate") {
      product_known = true;
      auto &installation = require(request);
      const auto erased = activations.erase(installation.id);
      return ok({{"deactivated", erased}});
    }
    return error(404, "not_found");
  }
};

/// Records which entries were saved as secrets.
class RecordingStore final : public nexus::TrustStore {
public:
  nexus::MemoryTrustStore inner;
  std::set<std::string> secrets;
  std::optional<std::string> load(const std::string &name) override { return inner.load(name); }
  void save(const std::string &name, std::string_view bytes) override {
    secrets.erase(name);
    inner.save(name, bytes);
  }
  void remove(const std::string &name) override { inner.remove(name); }
  void save_secret(const std::string &name, std::string_view bytes) override {
    secrets.insert(name);
    inner.save(name, bytes);
  }
  std::set<std::string> names() const {
    std::set<std::string> out;
    for (const auto &[name, bytes] : inner.files)
      out.insert(name);
    return out;
  }
};

} // namespace test
