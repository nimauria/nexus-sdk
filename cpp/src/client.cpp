// NexusClient: a port of typescript/client/src/client.ts (NexusClient) for the
// parts that concern installations, licensing and the lockdown of licensed
// products. Comments name the TypeScript counterpart where the logic mirrors it.
#include "nexus/client.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include "nexus/version.hpp"
#include "http_util.hpp"
#include <algorithm>
#include <cstring>
#include <regex>

namespace nexus {

using nlohmann::json;

namespace {

// State names in the TrustStore (STATE in client.ts).
constexpr const char *state_installation = "installation";
constexpr const char *state_installation_key = "installation-key";
constexpr const char *state_lease = "lease";
constexpr const char *state_device_key = "device-key";
constexpr const char *state_licensing_keys = "licensing-keys";
constexpr const char *state_api_keys = "api-keys";
constexpr const char *state_endpoints = "endpoints";
constexpr const char *state_revocations = "revocations";
constexpr const char *state_time = "time";
constexpr const char *state_key_sync = "key-sync";
constexpr const char *state_dropped_keys = "licensing-keys-dropped";

/// How many dropped licensing key ids are remembered (only used for the reason code).
constexpr std::size_t dropped_keys_limit = 64;
constexpr std::uint64_t document_limit = 256 * 1024;
constexpr std::uint64_t api_limit = 2 * 1024 * 1024;
constexpr std::int64_t max_metadata_max_age = 7 * 86400;

bool is_uuid(const std::string &text) {
  static const std::regex pattern(
      "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
  return std::regex_match(text, pattern);
}

bool is_success(int status) noexcept { return status >= 200 && status < 300; }

/// Errors that mean "do not trust this" (NexusVerificationError in TS), as
/// opposed to "could not reach / ask Nexus".
bool is_verification(ErrorCode code) noexcept {
  switch (code) {
  case ErrorCode::malformed:
  case ErrorCode::bad_signature:
  case ErrorCode::version_mismatch:
  case ErrorCode::rollback:
  case ErrorCode::expired:
  case ErrorCode::hash_mismatch:
  case ErrorCode::length_mismatch:
  case ErrorCode::too_large:
  case ErrorCode::offer_mismatch:
  case ErrorCode::downgrade:
  case ErrorCode::response_signature_invalid:
  case ErrorCode::endpoint_not_allowed:
  case ErrorCode::api_keys_unavailable:
  case ErrorCode::licensing_keys_unavailable:
  case ErrorCode::lease_invalid:
    return true;
  default:
    return false;
  }
}

std::optional<TargetFile> find_target(const std::vector<TargetFile> &targets,
                                      const std::string &path) {
  for (const auto &target : targets)
    if (target.path == path)
      return target;
  return std::nullopt;
}

bool matches_target(const TargetFile &target, const std::string &bytes) {
  try {
    verify_target(target, FileDigest{bytes.size(), sha256_hex(bytes)});
    return true;
  } catch (const Error &) {
    return false;
  }
}

/// `nexus/licensing-keys.json` with keys normalised like parseLicensingKeys (TS).
std::vector<PublicKey> parse_licensing_key_list(std::string_view bytes) {
  json document;
  try {
    document = json::parse(bytes.begin(), bytes.end());
  } catch (const std::exception &) {
    throw Error(ErrorCode::malformed, "Licensing keys document is not valid JSON.");
  }
  if (!document.is_object() || !document.contains("keys") || !document.at("keys").is_array())
    throw Error(ErrorCode::malformed, "Licensing keys document is malformed.");
  std::vector<PublicKey> keys;
  for (const auto &key : document.at("keys")) {
    if (!key.is_object() || key.value("keytype", json()) != "ed25519" ||
        key.value("scheme", json()) != "ed25519" || !key.contains("keyval") ||
        !key.at("keyval").is_object() || !key.at("keyval").contains("public") ||
        !key.at("keyval").at("public").is_string() ||
        !is_lower_hex(key.at("keyval").at("public").get_ref<const std::string &>(), 64))
      throw Error(ErrorCode::malformed, "Licensing keys document contains an unsupported key.");
    auto parsed = parse_public_key(json{{"keytype", "ed25519"},
                                        {"scheme", "ed25519"},
                                        {"keyval", {{"public", key.at("keyval").at("public")}}}});
    if (!parsed)
      throw Error(ErrorCode::malformed, "Licensing keys document contains an unsupported key.");
    keys.push_back(std::move(*parsed));
  }
  return keys;
}

std::string key_json(const InstallationKey &key) {
  const auto der = key.pkcs8();
  json document{{"type", "ed25519"},
                {"pkcs8", base64url_encode(reinterpret_cast<const std::uint8_t *>(der.data()),
                                           der.size())}};
  return document.dump();
}

std::optional<InstallationKey> key_from_json(const std::string &text) {
  try {
    const auto document = json::parse(text);
    if (!document.is_object() || document.value("type", json()) != "ed25519" ||
        !document.contains("pkcs8") || !document.at("pkcs8").is_string())
      return std::nullopt;
    const auto der = base64url_decode(document.at("pkcs8").get_ref<const std::string &>());
    if (!der)
      return std::nullopt;
    return InstallationKey::from_pkcs8(
        std::string_view(reinterpret_cast<const char *>(der->data()), der->size()));
  } catch (const std::exception &) {
    return std::nullopt;
  }
}

std::optional<UnixSeconds> saved_time(const std::optional<std::string> &bytes, const char *field) {
  if (!bytes)
    return std::nullopt;
  try {
    const auto document = json::parse(*bytes);
    if (document.is_object() && document.contains(field) && document.at(field).is_string())
      return parse_utc(document.at(field).get_ref<const std::string &>(), true);
  } catch (const std::exception &) {
    // unreadable: treated as absent
  }
  return std::nullopt;
}

json platform_json(const Platform &platform) {
  if (platform.os.empty() || platform.arch.empty())
    throw Error(ErrorCode::invalid_argument, "Platform os/arch are required");
  return {{"os", platform.os}, {"arch", platform.arch}};
}

json components_json(const std::map<std::string, std::string> &components) {
  json out = json::object();
  for (const auto &[name, version] : components) {
    if (!detail::valid_slug(name))
      throw Error(ErrorCode::invalid_argument, "Component names must be slugs");
    out[name] = version;
  }
  return out;
}

json optional_text(const std::optional<std::string> &value) {
  return value ? json(*value) : json(nullptr);
}

std::string dump(const json &value) {
  try {
    return value.dump();
  } catch (const json::exception &) {
    throw Error(ErrorCode::invalid_argument, "Request contains text that is not valid UTF-8");
  }
}

} // namespace

// ---------------------------------------------------------------------------
// Value types
// ---------------------------------------------------------------------------

json InstallationCredentials::to_json() const {
  return {{"installationId", installation_id},
          {"token", token},
          {"cohortKey", cohort_key.empty() ? json(nullptr) : json(cohort_key)},
          {"keyId", key_id.empty() ? json(nullptr) : json(key_id)}};
}

InstallationCredentials InstallationCredentials::parse(const json &document) {
  const auto fail = [](const char *what) {
    return Error(ErrorCode::malformed, std::string("Malformed registration: ") + what);
  };
  if (!document.is_object())
    throw fail("not an object");
  InstallationCredentials credentials;
  const auto text = [&](const char *key) -> std::optional<std::string> {
    if (!document.contains(key) || document.at(key).is_null())
      return std::nullopt;
    if (!document.at(key).is_string())
      throw fail(key);
    return document.at(key).get<std::string>();
  };
  const auto id = text("installationId");
  if (!id || !is_uuid(*id))
    throw fail("installationId");
  static const std::regex token_pattern("^nxi_[A-Za-z0-9._~-]{8,512}$");
  const auto token = text("token");
  if (!token || !std::regex_match(*token, token_pattern))
    throw fail("token");
  const auto cohort = text("cohortKey");
  if (cohort && !is_uuid(*cohort))
    throw fail("cohortKey");
  const auto key = text("keyId");
  if (key && !is_lower_hex(*key, 64))
    throw fail("keyId");
  credentials.installation_id = *id;
  credentials.token = *token;
  credentials.cohort_key = cohort.value_or("");
  credentials.key_id = key.value_or("");
  return credentials;
}

json IntegrityReport::to_json() const {
  json list = json::array();
  for (const auto &c : components)
    list.push_back({{"component", c.component},
                    {"version", c.version},
                    {"targetPath", c.target_path},
                    {"treeDigest", c.tree_digest}});
  return {{"components", std::move(list)}};
}

// ---------------------------------------------------------------------------
// Metadata source: signs TUF requests of keyed installations (A6)
// ---------------------------------------------------------------------------

class NexusClient::SignedMetadataSource final : public MetadataSource {
public:
  explicit SignedMetadataSource(NexusClient &client) : client_(client) {}
  std::optional<std::string> fetch_root(long long version) override {
    bool missing = false;
    auto bytes = client_.fetch_metadata(std::to_string(version) + ".root.json", Role::root, true,
                                        missing);
    if (missing)
      return std::nullopt;
    return bytes;
  }
  std::string fetch_timestamp() override { return fetch("timestamp.json", Role::timestamp); }
  std::string fetch_snapshot(long long version) override {
    return fetch(std::to_string(version) + ".snapshot.json", Role::snapshot);
  }
  std::string fetch_targets(long long version) override {
    return fetch(std::to_string(version) + ".targets.json", Role::targets);
  }

private:
  std::string fetch(const std::string &name, Role role) {
    bool missing = false;
    return client_.fetch_metadata(name, role, false, missing);
  }
  NexusClient &client_;
};

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

namespace {
HttpTransport &require_transport(HttpTransport *transport) {
  if (!transport)
    throw Error(ErrorCode::invalid_argument, "NexusClient requires a transport");
  return *transport;
}
TrustStore &require_store(TrustStore *store) {
  if (!store)
    throw Error(ErrorCode::invalid_argument, "NexusClient requires a trust store");
  return *store;
}
std::string checked_base(const std::string &url, const char *what) {
  auto base = detail::normalized_base(url);
  const auto authority = base.substr(base.find("://") + 3);
  if (authority.substr(0, authority.find('/')).find('@') != std::string::npos)
    throw Error(ErrorCode::invalid_argument, std::string(what) + " must not contain credentials");
  return base;
}
} // namespace

NexusClient::NexusClient(NexusClientOptions options)
    : transport_(require_transport(options.transport)), store_(require_store(options.store)),
      product_(std::move(options.product)), user_agent_(std::move(options.user_agent)),
      now_(std::move(options.now)), licensed_option_(options.licensed),
      metadata_max_age_(options.metadata_max_age_seconds) {
  if (!detail::valid_slug(product_))
    throw Error(ErrorCode::invalid_argument, "product must be a Nexus slug");
  if (metadata_max_age_ < 0 || metadata_max_age_ > max_metadata_max_age)
    throw Error(ErrorCode::invalid_argument,
                "metadata_max_age_seconds must be between 0 and 7 days");
  if (user_agent_.find_first_of("\r\n") != std::string::npos)
    throw Error(ErrorCode::invalid_argument, "user_agent contains line breaks");
  base_ = checked_base(options.base_url, "base_url");
  downloads_base_ = options.downloads_base_url.empty()
                        ? base_
                        : checked_base(options.downloads_base_url, "downloads_base_url");
  if (options.installation) {
    credentials_ = std::move(options.installation);
    credentials_loaded_ = true;
  }
  source_ = std::make_unique<SignedMetadataSource>(*this);
  TufClientOptions tuf;
  tuf.source = source_.get();
  tuf.store = &store_;
  tuf.bootstrap_root = std::move(options.bootstrap_root);
  tuf.now = [this] { return trusted_now(); };
  tuf_ = std::make_unique<TufClient>(std::move(tuf));
  // Downloads never carry the installation token (artifact URLs carry their own).
  downloads_ = std::make_unique<UpdateClient>(
      transport_, ServerConfig{downloads_base_, product_, "", user_agent_}, *tuf_);
}

NexusClient::~NexusClient() = default;

UnixSeconds NexusClient::local_now() const { return now_ ? now_() : system_now(); }

std::string NexusClient::url(const std::string &path) const { return base_ + "/" + path; }

// ---------------------------------------------------------------------------
// Request authentication (#authHeaders)
// ---------------------------------------------------------------------------

HttpHeaders NexusClient::auth_headers(const std::string &method, const std::string &target_url,
                                      const std::string &body, const std::string &nonce) {
  if (!credentials_)
    return {};
  if (credentials_->token.find_first_of("\r\n") != std::string::npos)
    throw Error(ErrorCode::invalid_argument, "Installation token contains line breaks");
  HttpHeaders headers{{"Authorization", "Bearer " + credentials_->token}};
  if (!credentials_->key_id.empty()) {
    if (!installation_key_ || installation_key_->key_id() != credentials_->key_id)
      throw Error(ErrorCode::installation_key_missing,
                  "The installation key is missing or does not match the registration; register "
                  "this installation again.");
    headers.emplace_back(request_signature_header,
                         installation_key_->signature_header(
                             method, request_target(target_url), local_now(), nonce, body));
  }
  return headers;
}

std::string NexusClient::fetch_metadata(const std::string &name, Role role, bool allow_missing,
                                        bool &missing) {
  HttpRequest request;
  request.method = "GET";
  request.url = url("api/distribution/v1/products/" + product_ + "/tuf/" + name);
  request.headers = {{"Nexus-Protocol", "1"}, {"Accept", "application/json"}};
  if (!user_agent_.empty())
    request.headers.emplace_back("User-Agent", user_agent_);
  // Restricted products need the installation token; keyed installations sign every request.
  for (auto &header : auth_headers("GET", request.url, "", new_nonce()))
    request.headers.push_back(std::move(header));
  request.max_body_bytes = metadata_limit(role);
  const auto response = detail::send(transport_, request);
  missing = false;
  if (response.status == 404 && allow_missing) {
    missing = true;
    return {};
  }
  if (response.status != 200)
    detail::throw_for_status(response, "Fetching TUF " + name);
  return response.body;
}

void NexusClient::ensure_loaded() {
  // Restricted products require the installation token on metadata requests.
  (void)load_installation();
  load_high_water();
  if (!tuf_loaded_) {
    tuf_->load();
    tuf_loaded_ = true;
  }
}

// ---------------------------------------------------------------------------
// Time (A8)
// ---------------------------------------------------------------------------

UnixSeconds NexusClient::trusted_now() {
  load_high_water();
  return std::max(local_now(), high_water_);
}

bool NexusClient::clock_behind() {
  load_high_water();
  return local_now() < high_water_ - clock_rollback_tolerance;
}

void NexusClient::load_high_water() {
  if (high_water_loaded_)
    return;
  high_water_loaded_ = true;
  if (const auto value = saved_time(store_.load(state_time), "highWater")) {
    high_water_ = std::max(high_water_, *value);
    high_water_saved_ = *value;
  }
}

void NexusClient::observe_time(UnixSeconds seconds) {
  load_high_water();
  const auto candidate = std::max(seconds, local_now());
  if (candidate <= high_water_)
    return;
  high_water_ = candidate;
  // Persist when it moved meaningfully, so the mark survives restarts.
  if (candidate - high_water_saved_ >= 60) {
    high_water_saved_ = candidate;
    store_.save(state_time, json{{"highWater", format_utc(candidate)}}.dump());
  }
}

// ---------------------------------------------------------------------------
// Key-set freshness
// ---------------------------------------------------------------------------

void NexusClient::load_key_sync() {
  if (key_sync_loaded_)
    return;
  key_sync_loaded_ = true;
  if (const auto value = saved_time(store_.load(state_key_sync), "syncedAt"))
    key_sync_ = key_sync_ ? std::max(*key_sync_, *value) : *value;
}

bool NexusClient::keys_stale() {
  load_high_water();
  load_key_sync();
  if (!key_sync_)
    return true;
  const auto age = trusted_now() - *key_sync_;
  return age < 0 || age >= metadata_max_age_;
}

void NexusClient::record_key_sync() {
  const auto now = trusted_now();
  key_sync_ = now;
  key_sync_loaded_ = true;
  store_.save(state_key_sync, json{{"syncedAt", format_utc(now)}}.dump());
}

// ---------------------------------------------------------------------------
// Lockdown
// ---------------------------------------------------------------------------

std::optional<bool> NexusClient::lockdown_known() {
  if (licensed_option_)
    return true;
  const auto credentials = load_installation();
  if (credentials && !credentials->key_id.empty())
    return true;
  try {
    ensure_loaded();
  } catch (const std::exception &) {
    return std::nullopt;
  }
  const auto offline = tuf_->offline_targets();
  if (!offline)
    return std::nullopt;
  return offline->find(api_keys_target).has_value();
}

bool NexusClient::lockdown() {
  if (const auto known = lockdown_known())
    return *known;
  try {
    return find_target(refresh_metadata(), api_keys_target).has_value();
  } catch (const std::exception &) {
    return false;
  }
}

json NexusClient::parse_api(const HttpResponse &response, const std::string &what) {
  if (!is_success(response.status))
    detail::throw_for_status(response, what);
  if (response.status == 204 || response.body.empty())
    return nullptr;
  try {
    return json::parse(response.body);
  } catch (const std::exception &) {
    throw Error(ErrorCode::malformed, "Nexus returned a response that is not JSON.",
                response.status);
  }
}

json NexusClient::api(const std::string &method, const std::string &path,
                      const std::optional<json> &body, Auth auth) {
  return parse_api(api_raw(method, path, body, auth, false).response, method + " /" + path);
}

NexusClient::ApiResult NexusClient::api_raw(const std::string &method, const std::string &path,
                                            const std::optional<json> &body, Auth auth,
                                            bool deferred) {
  if (auth != Auth::none)
    (void)load_installation();
  if (auth == Auth::required && !credentials_)
    throw Error(ErrorCode::not_registered, "This installation is not registered with Nexus.");
  auto lockdown = lockdown_known();
  if (lockdown.value_or(false))
    assert_endpoint_allowed();
  HttpRequest request;
  request.method = method;
  request.url = url(path);
  request.body = body ? dump(*body) : std::string();
  request.max_body_bytes = api_limit;
  request.headers = {{"Nexus-Protocol", std::to_string(protocol_version)},
                     {"Accept", "application/json"}};
  if (body)
    request.headers.emplace_back("Content-Type", "application/json");
  if (!user_agent_.empty())
    request.headers.emplace_back("User-Agent", user_agent_);
  const auto nonce = new_nonce();
  // Until the product's status is known the nonce is sent anyway (harmless for free products).
  const bool send_nonce = !lockdown.has_value() || *lockdown;
  if (send_nonce)
    request.headers.emplace_back(request_nonce_header, nonce);
  if (auth != Auth::none)
    for (auto &header : auth_headers(method, request.url, request.body, nonce))
      request.headers.push_back(std::move(header));
  auto response = detail::send(transport_, request);
  if (!lockdown.has_value() && !deferred && is_success(response.status)) {
    // First contact: learn from verified metadata whether responses must be signed.
    try {
      lockdown = find_target(refresh_metadata(), api_keys_target).has_value();
    } catch (const Error &error) {
      if (is_verification(error.code()))
        throw;
      // Metadata unreachable: a signed response still has to verify; nothing is
      // installed without verified metadata anyway.
      lockdown = !find_header(response.headers, response_signature_header).empty();
    }
  }
  if (lockdown.value_or(false) && !deferred)
    verify_response(response, nonce);
  return {std::move(response), send_nonce ? nonce : std::string()};
}

void NexusClient::verify_response(const HttpResponse &response, const std::string &nonce) {
  const auto header = find_header(response.headers, response_signature_header);
  const bool success = is_success(response.status);
  if (header.empty() && !success)
    return; // unsigned errors are reported as errors and never authorise anything
  const bool stale = success && keys_stale();
  auto keys = api_keys(stale);
  auto check = check_response_signature(header, response.status, nonce, response.body, keys);
  if (!check.ok && !stale && check.reason == "unknown_key") {
    keys = api_keys(true);
    check = check_response_signature(header, response.status, nonce, response.body, keys);
  }
  if (!check.ok)
    throw Error(ErrorCode::response_signature_invalid,
                "The Nexus response is not signed for this request (" + check.reason +
                    "); it was ignored.",
                response.status);
  observe_time(check.ts);
}

std::vector<PublicKey> NexusClient::api_keys(bool refresh) {
  if (!refresh) {
    if (const auto cached = cached_document(api_keys_target, state_api_keys)) {
      try {
        return parse_api_keys(*cached, product_).keys;
      } catch (const Error &) {
        // fall through to a refresh
      }
    }
  }
  (void)refresh_metadata();
  const auto bytes = cached_document(api_keys_target, state_api_keys);
  if (!bytes)
    throw Error(ErrorCode::api_keys_unavailable,
                "The signed targets do not include API response keys.");
  try {
    return parse_api_keys(*bytes, product_).keys;
  } catch (const Error &) {
    throw Error(ErrorCode::api_keys_unavailable, "The signed API keys document is malformed.");
  }
}

std::optional<std::string> NexusClient::cached_document(const std::string &target_path,
                                                        const std::string &state) {
  try {
    ensure_loaded();
  } catch (const std::exception &) {
    return std::nullopt;
  }
  const auto offline = tuf_->offline_targets();
  if (!offline)
    return std::nullopt;
  const auto target = offline->find(target_path);
  if (!target)
    return std::nullopt;
  auto bytes = store_.load(state);
  if (!bytes || !matches_target(*target, *bytes))
    return std::nullopt;
  return bytes;
}

void NexusClient::sync_document(const std::vector<TargetFile> &targets,
                                const std::string &target_path, const std::string &state,
                                const std::function<long long(std::string_view)> &version) {
  const auto target = find_target(targets, target_path);
  if (!target)
    return;
  const auto cached = store_.load(state);
  if (cached && matches_target(*target, *cached))
    return;
  if (target->length > document_limit)
    throw Error(ErrorCode::too_large, target_path + " is too large.");
  HttpRequest request;
  request.method = "GET";
  request.url = downloads_base_ + "/downloads/v1/" + product_ + "/" + target->sha256 + "/" +
                target_path.substr(target_path.rfind('/') + 1);
  request.headers = {{"Accept", "application/json"}};
  if (!user_agent_.empty())
    request.headers.emplace_back("User-Agent", user_agent_);
  request.max_body_bytes = target->length;
  const auto response = detail::send(transport_, request);
  if (response.status != 200)
    detail::throw_for_status(response, "Fetching " + target_path);
  verify_target(*target, FileDigest{response.body.size(), sha256_hex(response.body)});
  long long next = 0;
  try {
    next = version(response.body);
  } catch (const Error &) {
    throw Error(ErrorCode::malformed, target_path + " is malformed.");
  }
  if (cached) {
    std::optional<long long> previous;
    try {
      previous = version(*cached);
    } catch (const Error &) {
      // unreadable cache: replace it
    }
    if (previous && next < *previous)
      throw Error(ErrorCode::rollback, target_path + " is older than the cached version.");
  }
  store_.save(state, response.body);
}

void NexusClient::assert_endpoint_allowed() {
  const auto document = endpoints();
  if (!document)
    return;
  const auto base = endpoint_key(base_);
  for (const auto &allowed : document->api) {
    try {
      if (endpoint_key(allowed) == base)
        return;
    } catch (const Error &) {
      // not comparable
    }
  }
  throw Error(ErrorCode::endpoint_not_allowed,
              url_origin(base_) + " is not an allowed Nexus API endpoint for " + product_ + ".");
}

std::optional<EndpointsDocument> NexusClient::endpoints() {
  const auto bytes = cached_document(endpoints_target, state_endpoints);
  if (!bytes)
    return std::nullopt;
  try {
    return parse_endpoints(*bytes, product_);
  } catch (const Error &) {
    return std::nullopt;
  }
}

std::optional<RevocationsDocument> NexusClient::revocations() {
  const auto bytes = cached_document(revocations_target, state_revocations);
  if (!bytes)
    return std::nullopt;
  try {
    return parse_revocations(*bytes, product_);
  } catch (const Error &) {
    return std::nullopt;
  }
}

// ---------------------------------------------------------------------------
// Official build verification (#verifyInstallation)
// ---------------------------------------------------------------------------

InstallationVerification NexusClient::verify_installation(const VerifyInstallationOptions &options) {
  if (!options.directory && options.files.empty())
    throw Error(ErrorCode::invalid_argument, "Pass files and/or a directory to verify.");
  if (!options.offline)
    (void)refresh_metadata();
  else
    ensure_loaded();
  const auto stored = tuf_->offline_targets();
  if (!stored)
    throw Error(ErrorCode::unavailable,
                "No verified metadata is stored yet: verify online once first.");

  EvaluationInput input;
  for (const auto &path : options.files) {
    const auto digest = hash_file(path);
    const auto text = path.u8string();
    input.files.push_back({std::string(text.begin(), text.end()), digest.length, digest.sha256});
  }
  if (options.directory) {
    const auto text = options.directory->u8string();
    input.directory = std::string(text.begin(), text.end());
    input.tree = installed_tree(*options.directory, options.path_prefix);
  }
  const auto now = trusted_now();
  const bool refreshed = !options.offline;
  auto result = evaluate_installation(stored->targets, stored->version, stored->expires, input,
                                      options, now, refreshed);
  auto lookups = revocation_lookups(result);
  if (options.offline || !options.check_revocation || lookups.empty())
    return result;

  // Nexus is asked only about hashes that are not in the signed targets; its
  // answer can turn them into `revoked`, never into `official`.
  if (lookups.size() > 20)
    lookups.resize(20);
  std::map<std::string, RevokedHash> revoked;
  std::string revocation = "checked";
  for (const auto &hash : lookups) {
    json answer;
    try {
      answer = api("GET", "api/distribution/v1/verify/" + hash + "?product=" + product_,
                   std::nullopt, Auth::none);
    } catch (const Error &error) {
      if (error.code() == ErrorCode::response_signature_invalid ||
          error.code() == ErrorCode::endpoint_not_allowed)
        throw;
      revocation = "unavailable";
      continue;
    }
    if (!answer.is_object() || answer.value("status", std::string()) != "revoked" ||
        !answer.contains("matches") || !answer.at("matches").is_array())
      continue;
    for (const auto &match : answer.at("matches")) {
      if (!match.is_object() || match.value("product", std::string()) != product_)
        continue;
      RevokedHash entry;
      entry.component = match.value("component", std::string());
      entry.version = match.value("version", std::string());
      entry.target_path = match.value("targetPath", std::string());
      entry.withdrawn = match.value("releaseStatus", std::string()) == "withdrawn";
      revoked.emplace(hash, std::move(entry));
      break;
    }
  }
  return evaluate_installation(stored->targets, stored->version, stored->expires, input, options,
                               now, refreshed, revoked, revocation);
}

// ---------------------------------------------------------------------------
// Metadata refresh (#refreshMetadata)
// ---------------------------------------------------------------------------

std::vector<TargetFile> NexusClient::refresh_metadata() { return refresh_metadata(false); }

std::vector<TargetFile> NexusClient::refresh_metadata(bool licensing_keys) {
  ensure_loaded();
  const auto previous = tuf_->offline_targets();
  tuf_->refresh();
  tuf_loaded_ = true;
  auto targets = tuf_->targets();
  const bool locked = find_target(targets, api_keys_target).has_value() || licensed_option_;
  const bool licensing = licensing_keys || locked ||
                         store_.load(state_licensing_keys).has_value() ||
                         store_.load(state_lease).has_value();
  // Licensed products: keep the signed protection documents in step with the targets.
  if (locked) {
    const auto product = product_;
    sync_document(targets, api_keys_target, state_api_keys,
                  [&](std::string_view b) { return parse_api_keys(b, product).version; });
    sync_document(targets, endpoints_target, state_endpoints,
                  [&](std::string_view b) { return parse_endpoints(b, product).version; });
    sync_document(targets, revocations_target, state_revocations,
                  [&](std::string_view b) { return parse_revocations(b, product).version; });
    assert_endpoint_allowed();
  }
  if (licensing)
    sync_licensing_keys(previous, targets);
  // Free products that do not use licensing hold no key sets (and no state) to keep fresh.
  if (locked || licensing) {
    observe_time(local_now());
    record_key_sync();
  }
  return targets;
}

void NexusClient::sync_licensing_keys(const std::optional<OfflineTargets> &previous,
                                      const std::vector<TargetFile> &targets) {
  // Only a cached set that matched the previously verified targets counts.
  auto before = store_.load(state_licensing_keys);
  const auto was = previous ? previous->find(licensing_keys_target) : std::nullopt;
  if (!before || !was || !matches_target(*was, *before))
    before.reset();
  sync_document(targets, licensing_keys_target, state_licensing_keys, [](std::string_view b) {
    (void)parse_licensing_key_list(b);
    return 0LL; // no document version: the targets version protects against rollback
  });
  const auto after = store_.load(state_licensing_keys);
  if (!before || !after || *before == *after)
    return;
  const auto ids = [](const std::string &bytes) {
    std::vector<std::string> out;
    try {
      for (const auto &key : parse_licensing_key_list(bytes))
        out.push_back(key.keyid);
    } catch (const Error &) {
      out.clear();
    }
    return out;
  };
  const auto current_list = ids(*after);
  const std::set<std::string> current(current_list.begin(), current_list.end());
  std::vector<std::string> merged;
  const auto add = [&](const std::string &id) {
    if (!current.count(id) && std::find(merged.begin(), merged.end(), id) == merged.end())
      merged.push_back(id); // a key listed again is trusted again
  };
  for (const auto &id : dropped_licensing_keys())
    add(id);
  for (const auto &id : ids(*before))
    add(id);
  if (merged.size() > dropped_keys_limit)
    merged.erase(merged.begin(),
                 merged.begin() + static_cast<std::ptrdiff_t>(merged.size() - dropped_keys_limit));
  store_.save(state_dropped_keys, json{{"keyids", merged}}.dump());
}

std::vector<std::string> NexusClient::dropped_licensing_keys() {
  std::vector<std::string> out;
  const auto bytes = store_.load(state_dropped_keys);
  if (!bytes)
    return out;
  try {
    const auto document = json::parse(*bytes);
    if (document.is_object() && document.contains("keyids") && document.at("keyids").is_array())
      for (const auto &id : document.at("keyids"))
        if (id.is_string() && is_lower_hex(id.get_ref<const std::string &>(), 64))
          out.push_back(id.get<std::string>());
  } catch (const std::exception &) {
    out.clear();
  }
  return out;
}

// ---------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------

UpdateCheckResult NexusClient::check_for_update(const UpdateCheckRequest &request) {
  const auto body = request.to_json(); // validates slugs, platform and versions
  if (request.installed_version && !is_valid_version(*request.installed_version))
    throw Error(ErrorCode::invalid_argument, "installed_version is not a valid version");
  const auto raw = api("POST", "api/distribution/v1/products/" + product_ + "/updates/check",
                       body, Auth::optional);
  UpdateCheckResult result;
  result.response = UpdateCheckResponse::parse(raw);
  if (result.response.product != product_ || result.response.component != request.component)
    throw Error(ErrorCode::malformed, "Nexus answered for a different product or component.");
  if (result.response.status != UpdateStatus::update_available || !result.response.update)
    return result;
  const auto &update = *result.response.update;
  if (update.release.component != request.component)
    throw Error(ErrorCode::offer_mismatch, "The offered release is for a different component.");
  (void)refresh_metadata();
  const auto installed_of = [&](const std::string &component) -> std::optional<std::string> {
    if (component == request.component)
      return request.installed_version;
    const auto found = request.installed_components.find(component);
    if (found == request.installed_components.end())
      return std::nullopt;
    return found->second;
  };
  auto offer = downloads_->validate_offer(update.release, request.installed_version);
  for (const auto &required : update.requires_releases) {
    auto step = downloads_->validate_offer(required, installed_of(required.component));
    if (step.release.component == offer.release.component &&
        compare_versions(step.release.version, offer.release.version) >= 0)
      throw Error(ErrorCode::offer_mismatch,
                  "A required intermediate release is not older than the offer.");
    result.downloads.push_back(std::move(step));
  }
  result.downloads.push_back(std::move(offer));
  return result;
}

DownloadResult NexusClient::download(const VerifiedOffer &offer,
                                     const std::filesystem::path &destination,
                                     const DownloadOptions &options) {
  // A2: licensed products download only from origins in the signed endpoint list.
  if (const auto document = endpoints()) {
    const auto origin = url_origin(offer.download_url);
    const bool allowed = std::any_of(document->downloads.begin(), document->downloads.end(),
                                     [&](const std::string &allowed_url) {
                                       try {
                                         return url_origin(allowed_url) == origin;
                                       } catch (const Error &) {
                                         return false;
                                       }
                                     });
    if (!allowed)
      throw Error(ErrorCode::endpoint_not_allowed,
                  "The artifact URL is not on an allowed Nexus download endpoint.");
  }
  return downloads_->download(offer, destination, options);
}

// ---------------------------------------------------------------------------
// Installations
// ---------------------------------------------------------------------------

std::optional<InstallationCredentials> NexusClient::load_installation() {
  if (!credentials_loaded_) {
    if (const auto bytes = store_.load(state_installation)) {
      try {
        credentials_ = InstallationCredentials::parse(json::parse(*bytes));
      } catch (const std::exception &) {
        credentials_.reset();
      }
    }
    credentials_loaded_ = true;
  }
  load_installation_key();
  return credentials_;
}

void NexusClient::load_installation_key() {
  if (!credentials_ || credentials_->key_id.empty() ||
      (installation_key_ && installation_key_->key_id() == credentials_->key_id))
    return;
  if (const auto bytes = store_.load(state_installation_key))
    installation_key_ = key_from_json(*bytes);
}

InstallationCredentials NexusClient::register_installation(
    const InstallationRegisterRequest &request, bool persist) {
  (void)load_installation();
  bool with_key = lockdown();
  for (int attempt = 0;; ++attempt) {
    try {
      return register_once(request, persist, with_key);
    } catch (const Error &error) {
      // The product turned out to be licensed (e.g. restricted metadata was not readable yet).
      if (!with_key && attempt == 0 && error.server_code() == "installation_key_required") {
        with_key = true;
        continue;
      }
      throw;
    }
  }
}

InstallationCredentials NexusClient::register_once(const InstallationRegisterRequest &request,
                                                   bool persist, bool with_key) {
  if (!detail::valid_slug(request.channel))
    throw Error(ErrorCode::invalid_argument, "channel must be a Nexus slug");
  json body{{"protocol", protocol_version},
            {"product", product_},
            {"channel", request.channel},
            {"platform", platform_json(request.platform)},
            {"version", optional_text(request.version)}};
  if (!request.components.empty())
    body["components"] = components_json(request.components);
  if (request.updater_version)
    body["updaterVersion"] = *request.updater_version;
  std::optional<InstallationKey> key;
  if (with_key) {
    const auto reply = api_raw("GET", "api/installations/v1/challenge", std::nullopt, Auth::none,
                               true);
    const auto document = parse_api(reply.response, "Registration challenge");
    const auto challenge = document.is_object() && document.contains("challenge") &&
                                   document.at("challenge").is_string()
                               ? document.at("challenge").get<std::string>()
                               : std::string();
    static const std::regex pattern("^[A-Za-z0-9_-]{43}$");
    if (!std::regex_match(challenge, pattern))
      throw Error(ErrorCode::malformed, "Nexus returned an invalid registration challenge.");
    key = InstallationKey::generate();
    body["publicKey"] = key->public_key();
    body["challenge"] = challenge;
    body["proof"] = key->proof(product_, challenge);
  }
  const auto reply = api_raw("POST", "api/installations/v1/register", body, Auth::none, true);
  auto credentials = InstallationCredentials::parse(parse_api(reply.response, "Registration"));
  if (key && credentials.key_id != key->key_id())
    throw Error(ErrorCode::malformed, "Nexus registered a different installation key.");
  if (!key && !credentials.key_id.empty())
    throw Error(ErrorCode::malformed,
                "Nexus expects an installation key this client did not send.");
  auto previous_credentials = credentials_;
  auto previous_key = installation_key_;
  credentials_ = credentials;
  credentials_loaded_ = true;
  installation_key_ = key;
  if (!reply.nonce.empty() &&
      (key || !find_header(reply.response.headers, response_signature_header).empty())) {
    // The API keys may only be readable once registered (restricted products): verify now.
    try {
      verify_response(reply.response, reply.nonce);
    } catch (...) {
      credentials_ = std::move(previous_credentials);
      installation_key_ = std::move(previous_key);
      throw;
    }
  }
  if (persist) {
    if (key)
      store_.save_secret(state_installation_key, key_json(*key));
    store_.save_secret(state_installation, credentials.to_json().dump());
  }
  return credentials;
}

json NexusClient::report_status(const InstallationStatusRequest &request) {
  if (!detail::valid_slug(request.channel))
    throw Error(ErrorCode::invalid_argument, "channel must be a Nexus slug");
  json body{{"version", optional_text(request.version)},
            {"channel", request.channel},
            {"platform", platform_json(request.platform)}};
  if (!request.components.empty())
    body["components"] = components_json(request.components);
  if (request.updater_version)
    body["updaterVersion"] = *request.updater_version;
  if (!request.health.empty())
    body["health"] = request.health;
  if (request.integrity)
    body["integrity"] = request.integrity->to_json();
  const auto raw = api("POST", "api/installations/v1/status", body, Auth::required);
  return raw.is_object() ? raw : json::object();
}

void NexusClient::report_update(const UpdateReport &report) {
  const auto credentials = load_installation();
  json duration = nullptr;
  if (report.duration_ms)
    duration = std::max(0LL, std::min(86400000LL, *report.duration_ms));
  std::optional<std::string> cohort = report.cohort_key;
  if (!cohort && credentials && !credentials->cohort_key.empty())
    cohort = credentials->cohort_key;
  json body{{"product", product_},
            {"releaseId", report.release_id},
            {"fromVersion", optional_text(report.from_version)},
            {"toVersion", report.to_version},
            {"status", report.status},
            {"errorCode", report.error_code ? json(sanitize_error_code(*report.error_code))
                                            : json(nullptr)},
            {"errorMessage", report.error_message
                                 ? json(sanitize_error_message(*report.error_message))
                                 : json(nullptr)},
            {"durationMs", duration},
            {"cohortKey", optional_text(cohort)}};
  (void)api("POST", "api/installations/v1/reports", body, Auth::optional);
}

// ---------------------------------------------------------------------------
// Licensing
// ---------------------------------------------------------------------------

std::optional<InstallationKey> NexusClient::device_key(bool create) {
  if (const auto bytes = store_.load(state_device_key))
    if (auto key = key_from_json(*bytes))
      return key;
  if (!create)
    return std::nullopt;
  auto key = InstallationKey::generate();
  store_.save_secret(state_device_key, key_json(key));
  return key;
}

std::optional<std::vector<PublicKey>> NexusClient::cached_licensing_keys() {
  const auto bytes = store_.load(state_licensing_keys);
  if (!bytes)
    return std::nullopt;
  try {
    ensure_loaded();
  } catch (const std::exception &) {
    return std::nullopt;
  }
  const auto offline = tuf_->offline_targets();
  const auto target = offline ? offline->find(licensing_keys_target) : std::nullopt;
  if (!target || !matches_target(*target, *bytes))
    return std::nullopt;
  try {
    return parse_licensing_key_list(*bytes);
  } catch (const Error &) {
    return std::nullopt;
  }
}

std::vector<PublicKey> NexusClient::refresh_licensing_keys() {
  const auto targets = refresh_metadata(true);
  const auto target = find_target(targets, licensing_keys_target);
  if (!target)
    throw Error(ErrorCode::licensing_keys_unavailable,
                "The signed targets do not include licensing keys.");
  const auto bytes = store_.load(state_licensing_keys);
  try {
    if (!bytes || !matches_target(*target, *bytes))
      throw Error(ErrorCode::malformed, "not stored");
    return parse_licensing_key_list(*bytes);
  } catch (const Error &) {
    throw Error(ErrorCode::licensing_keys_unavailable,
                "The licensing keys do not match their signed target.");
  }
}

std::optional<json> NexusClient::cached_lease() {
  const auto bytes = store_.load(state_lease);
  if (!bytes)
    return std::nullopt;
  try {
    return json::parse(*bytes);
  } catch (const std::exception &) {
    return std::nullopt;
  }
}

LeaseVerification NexusClient::verify_lease(const std::optional<std::string> &lease,
                                            std::optional<UnixSeconds> at, bool allow_network) {
  auto result = verify_lease_once(lease, at, allow_network);
  if (!lease && result.reason == "signing_key_revoked" && allow_network && renew_revoked_lease())
    result = verify_lease_once(std::nullopt, at, false);
  if (result.lease.is_null() || result.state == LeaseState::invalid)
    return result;
  // C: the signed revocation list reaches the app with its next metadata refresh.
  if (const auto list = revocations()) {
    const auto licence = result.lease.value("licenceId", json());
    if (licence.is_string() &&
        std::find(list->licences.begin(), list->licences.end(), licence.get<std::string>()) !=
            list->licences.end()) {
      result.state = LeaseState::invalid;
      result.reason = "licence_revoked";
      return result;
    }
  }
  // A8: a clock set back more than 24 h makes cached trust stale: re-check online.
  if (result.state == LeaseState::valid && clock_behind()) {
    result.state = LeaseState::refresh_due;
    result.reason = "clock_behind";
  }
  return result;
}

LeaseVerification NexusClient::verify_lease_once(const std::optional<std::string> &lease,
                                                 std::optional<UnixSeconds> at,
                                                 bool allow_network) {
  const auto invalid = [](const char *reason) {
    LeaseVerification result;
    result.state = LeaseState::invalid;
    result.reason = reason;
    return result;
  };
  load_high_water();
  const auto trusted = trusted_now();
  const auto now = at && *at > trusted ? *at : trusted;
  json envelope;
  if (lease) {
    try {
      envelope = json::parse(*lease);
    } catch (const std::exception &) {
      return invalid("malformed");
    }
  } else if (auto cached = cached_lease()) {
    envelope = std::move(*cached);
  } else {
    return invalid("no_lease");
  }
  const auto credentials = load_installation();
  if (!credentials)
    return invalid("not_registered");
  LeaseExpectation expectation;
  expectation.product = product_;
  expectation.installation_id = credentials->installation_id;
  if (const auto device = device_key(false))
    expectation.device_key_ids = device_key_ids(device->raw_public_key());
  expectation.now = now;
  bool fresh = false;
  if (allow_network && keys_stale()) {
    try {
      (void)refresh_metadata(true);
      fresh = true;
    } catch (const std::exception &) {
      // offline or failing: the last verified key set applies
    }
  }
  auto keys = cached_licensing_keys();
  std::optional<LeaseVerification> result;
  if (keys) {
    expectation.keys = *keys;
    result = evaluate_lease(envelope, expectation);
  }
  const bool needs_keys = !result || result->reason == "bad_signature";
  if (needs_keys && allow_network && !(fresh && result)) {
    try {
      keys = refresh_licensing_keys();
      expectation.keys = *keys;
      result = evaluate_lease(envelope, expectation);
    } catch (const Error &error) {
      if (!result) {
        if (is_verification(error.code()) && error.code() != ErrorCode::licensing_keys_unavailable)
          throw;
        return invalid("licensing_keys_unavailable");
      }
    }
  }
  if (!result)
    return invalid("licensing_keys_unavailable");
  if (result->reason == "bad_signature" && keys)
    return revoked_signer(envelope, *keys, std::move(*result));
  return std::move(*result);
}

LeaseVerification NexusClient::revoked_signer(const json &envelope,
                                              const std::vector<PublicKey> &keys,
                                              LeaseVerification result) {
  if (!envelope.is_object() || !envelope.contains("signatures") ||
      !envelope.at("signatures").is_array() || envelope.at("signatures").empty())
    return result;
  std::vector<std::string> ids;
  for (const auto &signature : envelope.at("signatures"))
    ids.push_back(signature.is_object() && signature.contains("keyid") &&
                          signature.at("keyid").is_string()
                      ? signature.at("keyid").get<std::string>()
                      : std::string());
  const auto dropped_list = dropped_licensing_keys();
  const std::set<std::string> dropped(dropped_list.begin(), dropped_list.end());
  const bool current_signer = std::any_of(ids.begin(), ids.end(), [&](const std::string &id) {
    return std::any_of(keys.begin(), keys.end(), [&](const PublicKey &k) { return k.keyid == id; });
  });
  const bool dropped_signer =
      std::any_of(ids.begin(), ids.end(), [&](const std::string &id) { return dropped.count(id) > 0; });
  if (current_signer || !dropped_signer)
    return result;
  LeaseVerification revoked;
  revoked.state = LeaseState::invalid;
  revoked.reason = "signing_key_revoked";
  return revoked;
}

bool NexusClient::renew_revoked_lease() {
  const auto bytes = store_.load(state_lease);
  if (!bytes)
    return false;
  const auto id = sha256_hex(*bytes);
  if (renewal_attempts_.count(id))
    return false;
  renewal_attempts_.insert(id);
  try {
    (void)refresh_lease();
    return true;
  } catch (const std::exception &) {
    return false; // unavailable, refused or not verifiable: the lease stays invalid
  }
}

LeaseVerification NexusClient::accept_lease(const json &raw) {
  if (!raw.is_object())
    throw Error(ErrorCode::malformed, "Nexus returned no lease.");
  const auto text = raw.dump();
  auto verification = verify_lease(text, std::nullopt, true);
  if (!verification.lease.is_null() && verification.issued_at > 0)
    observe_time(verification.issued_at);
  if (verification.state == LeaseState::invalid)
    throw Error(ErrorCode::lease_invalid,
                "Nexus returned a lease that failed verification (" + verification.reason + ").");
  store_.save_secret(state_lease, text);
  return verification;
}

ActivationResult NexusClient::activate(const std::string &licence_key, bool bind_device) {
  std::string key = licence_key;
  const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; };
  while (!key.empty() && space(key.back()))
    key.pop_back();
  key.erase(key.begin(), std::find_if(key.begin(), key.end(), [&](char c) { return !space(c); }));
  if (key.size() < 10 || key.size() > 64)
    throw Error(ErrorCode::invalid_argument, "The licence key has an invalid length.");
  const auto credentials = load_installation();
  if (!credentials)
    throw Error(ErrorCode::not_registered,
                "Register this installation before activating a licence.");
  json device_public_key = nullptr, device_proof = nullptr;
  if (bind_device) {
    const auto device = device_key(true);
    device_public_key = device->public_key();
    device_proof = device->sign_text(activation_challenge(credentials->installation_id, key));
  }
  const auto raw = api("POST", "api/licensing/v1/activate",
                       json{{"licenceKey", key},
                            {"devicePublicKey", device_public_key},
                            {"deviceProof", device_proof}},
                       Auth::required);
  if (!raw.is_object() || !raw.contains("lease") || !raw.contains("licence") ||
      !raw.at("licence").is_object())
    throw Error(ErrorCode::malformed, "Malformed activation response.");
  ActivationResult result;
  result.verification = accept_lease(raw.at("lease"));
  result.lease = raw.at("lease");
  result.licence = raw.at("licence");
  return result;
}

LeaseVerification NexusClient::refresh_lease(const std::optional<IntegrityReport> &integrity) {
  const auto current = cached_lease();
  json body{{"licenceId", nullptr}};
  if (current && current->is_object() && current->contains("signed") &&
      current->at("signed").is_object()) {
    const auto &lease = current->at("signed");
    const auto licence = lease.value("licenceId", json());
    if (licence.is_string() && is_uuid(licence.get<std::string>()))
      body["licenceId"] = licence;
    // Clone detection: Nexus compares the sequence of the lease this copy holds with its own.
    if (lease.contains("sequence") && is_safe_integer(lease.at("sequence")))
      body["leaseSequence"] = lease.at("sequence");
  }
  if (integrity)
    body["integrity"] = integrity->to_json();
  const auto raw = api("POST", "api/licensing/v1/lease", body, Auth::required);
  if (!raw.is_object() || !raw.contains("lease"))
    throw Error(ErrorCode::malformed, "Malformed lease response.");
  return accept_lease(raw.at("lease"));
}

void NexusClient::deactivate() {
  const auto current = cached_lease();
  json licence = nullptr;
  if (current && current->is_object() && current->contains("signed") &&
      current->at("signed").is_object()) {
    const auto id = current->at("signed").value("licenceId", json());
    if (id.is_string() && is_uuid(id.get<std::string>()))
      licence = id;
  }
  try {
    (void)api("POST", "api/licensing/v1/deactivate", json{{"licenceId", licence}}, Auth::required);
  } catch (const Error &error) {
    // Already released server-side: still forget it locally.
    if (error.http_status() != 404)
      throw;
  }
  store_.remove(state_lease);
}

// ---------------------------------------------------------------------------
// Report sanitising (sanitize.ts)
// ---------------------------------------------------------------------------

namespace {

// Linear scanners with the semantics of the regular expressions in sanitize.ts
// (std::regex backtracks and MSVC's gives up on long messages).
bool is_alpha(char c) noexcept { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }
bool is_word(char c) noexcept { return is_alpha(c) || is_digit(c) || c == '_'; }
bool is_ws(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}
bool in(char c, const char *set) noexcept { return c != '\0' && std::strchr(set, c) != nullptr; }
/// End of a run of characters that are not whitespace and not in `stop`.
std::size_t run_end(const std::string &s, std::size_t at, const char *stop) {
  while (at < s.size() && !is_ws(s[at]) && !in(s[at], stop))
    ++at;
  return at;
}

/// One pass: `match(s, i)` returns {start of the replaced text, end} of a
/// match that begins at i (start may be > i to keep a delimiter), or nullopt.
template <typename Match>
std::string replace_all(const std::string &s, const char *with, Match match) {
  std::string out;
  std::size_t copied = 0;
  for (std::size_t i = 0; i < s.size();) {
    const auto found = match(s, i, copied);
    if (!found) {
      ++i;
      continue;
    }
    out.append(s, copied, found->first - copied);
    out += with;
    copied = i = std::max(found->second, found->first + 1);
  }
  out.append(s, copied, std::string::npos);
  return out;
}

using Span = std::optional<std::pair<std::size_t, std::size_t>>;

/// `(^|[\s'"(=:,[])` + `lead` at i: the delimiter is kept.
template <typename Lead>
Span delimited(const std::string &s, std::size_t i, std::size_t copied, Lead lead) {
  if (i == 0)
    if (const auto end = lead(s, 0))
      return std::make_pair(std::size_t{0}, *end);
  if (i >= copied && (is_ws(s[i]) || in(s[i], "'\"(=:,[")))
    if (const auto end = lead(s, i + 1))
      return std::make_pair(i + 1, *end);
  return std::nullopt;
}

} // namespace

std::string sanitize_error_message(const std::string &message, std::size_t max) {
  // URLs of any scheme: \b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'"<>()]*
  std::string text = replace_all(message, "[url]", [](const std::string &s, std::size_t i, std::size_t) -> Span {
    if (!is_alpha(s[i]) || (i > 0 && is_word(s[i - 1])))
      return std::nullopt;
    std::size_t j = i + 1;
    while (j < s.size() && (is_alpha(s[j]) || is_digit(s[j]) || in(s[j], "+.-")))
      ++j;
    if (s.compare(j, 3, "://") != 0)
      return std::nullopt;
    return std::make_pair(i, run_end(s, j + 3, "'\"<>()"));
  });
  // UNC paths: \\\\[^\s'"<>|]+
  text = replace_all(text, "[path]", [](const std::string &s, std::size_t i, std::size_t) -> Span {
    if (s.compare(i, 2, "\\\\") != 0)
      return std::nullopt;
    const auto end = run_end(s, i + 2, "'\"<>|");
    return end > i + 2 ? Span(std::make_pair(i, end)) : std::nullopt;
  });
  // Drive paths: \b[A-Za-z]:[\\/][^\s'"<>|]*
  text = replace_all(text, "[path]", [](const std::string &s, std::size_t i, std::size_t) -> Span {
    if (!is_alpha(s[i]) || (i > 0 && is_word(s[i - 1])) || i + 2 >= s.size() ||
        s[i + 1] != ':' || (s[i + 2] != '\\' && s[i + 2] != '/'))
      return std::nullopt;
    return std::make_pair(i, run_end(s, i + 3, "'\"<>|"));
  });
  // Home-relative and absolute POSIX paths: (^|delimiter)~?/[^\s'"<>()]*
  text = replace_all(text, "[path]", [](const std::string &s, std::size_t i, std::size_t copied) {
    return delimited(s, i, copied, [](const std::string &t, std::size_t at) -> std::optional<std::size_t> {
      if (at < t.size() && t[at] == '~')
        ++at;
      if (at >= t.size() || t[at] != '/')
        return std::nullopt;
      return run_end(t, at + 1, "'\"<>()");
    });
  });
  // Relative paths with traversal: (^|delimiter)\.{1,2}[\\/][^\s'"<>()]*
  text = replace_all(text, "[path]", [](const std::string &s, std::size_t i, std::size_t copied) {
    return delimited(s, i, copied, [](const std::string &t, std::size_t at) -> std::optional<std::size_t> {
      for (std::size_t dots = 2; dots >= 1; --dots) {
        if (at + dots < t.size() && t.compare(at, dots, std::string(dots, '.')) == 0 &&
            (t[at + dots] == '/' || t[at + dots] == '\\'))
          return run_end(t, at + dots + 1, "'\"<>()");
      }
      return std::nullopt;
    });
  });
  // E-mail addresses: [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}
  text = replace_all(text, "[email]", [](const std::string &s, std::size_t i, std::size_t) -> Span {
    const auto local = [](char c) { return is_alpha(c) || is_digit(c) || in(c, "._%+-"); };
    std::size_t at = i;
    while (at < s.size() && local(s[at]))
      ++at;
    if (at == i || at >= s.size() || s[at] != '@')
      return std::nullopt;
    std::size_t domain_end = at + 1;
    while (domain_end < s.size() && (is_alpha(s[domain_end]) || is_digit(s[domain_end]) ||
                                     in(s[domain_end], ".-")))
      ++domain_end;
    // Greedy with backtracking: the last '.' (after at least one domain
    // character) followed by two or more letters ends the match.
    for (std::size_t dot = domain_end; dot-- > at + 2;) {
      if (s[dot] != '.')
        continue;
      std::size_t letters = dot + 1;
      while (letters < s.size() && is_alpha(s[letters]))
        ++letters;
      if (letters - dot - 1 >= 2)
        return std::make_pair(i, letters);
    }
    return std::nullopt;
  });
  // Control characters and whitespace runs become single spaces; trimmed.
  std::string collapsed;
  bool pending_space = false;
  for (const char c : text) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x20 || byte == 0x7f || c == ' ') {
      pending_space = true;
      continue;
    }
    if (pending_space && !collapsed.empty())
      collapsed.push_back(' ');
    pending_space = false;
    collapsed.push_back(c);
  }
  // At most `max` code points (UTF-8), the last one an ellipsis when cut.
  std::size_t points = 0;
  for (const char c : collapsed)
    if ((static_cast<unsigned char>(c) & 0xc0) != 0x80)
      ++points;
  if (max == 0 || points <= max)
    return collapsed;
  std::size_t keep = 0, count = 0;
  for (; keep < collapsed.size(); ++keep) {
    if ((static_cast<unsigned char>(collapsed[keep]) & 0xc0) != 0x80) {
      if (count == max - 1)
        break;
      ++count;
    }
  }
  return collapsed.substr(0, keep) + "\xe2\x80\xa6";
}

std::string sanitize_error_code(const std::string &code) {
  std::string text = code;
  for (auto &c : text)
    if (c >= 'A' && c <= 'Z')
      c = static_cast<char>(c - 'A' + 'a');
  static const std::regex pattern("^[a-z0-9_.\\-]{1,64}$");
  return std::regex_match(text, pattern) ? text : "unknown";
}

} // namespace nexus
