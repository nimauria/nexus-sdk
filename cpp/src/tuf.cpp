#include "nexus/tuf.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/error.hpp"
#include "nexus/io.hpp"
#include "http_util.hpp"
#include <algorithm>

namespace nexus {

using nlohmann::json;

const char *role_name(Role role) noexcept {
  switch (role) {
  case Role::root: return "root";
  case Role::timestamp: return "timestamp";
  case Role::snapshot: return "snapshot";
  case Role::targets: return "targets";
  }
  return "unknown";
}

std::uint64_t metadata_limit(Role role) noexcept {
  switch (role) {
  case Role::root: return 512u * 1024u;
  case Role::timestamp: return 16u * 1024u;
  case Role::snapshot: return 4u * 1024u * 1024u;
  case Role::targets: return 64u * 1024u * 1024u;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Trust stores
// ---------------------------------------------------------------------------

std::optional<std::string> MemoryTrustStore::load(const std::string &name) {
  const auto found = files.find(name);
  if (found == files.end())
    return std::nullopt;
  return found->second;
}
void MemoryTrustStore::save(const std::string &name, std::string_view bytes) {
  files[name] = std::string(bytes);
}
void MemoryTrustStore::remove(const std::string &name) { files.erase(name); }

FileTrustStore::FileTrustStore(std::filesystem::path directory)
    : directory_(std::move(directory)) {}

std::filesystem::path FileTrustStore::file(const std::string &name) const {
  if (name.empty() || name.size() > 64 ||
      name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_") != std::string::npos)
    throw Error(ErrorCode::invalid_argument, "Invalid trust store entry name");
  return directory_ / (name + ".json");
}

std::optional<std::string> FileTrustStore::load(const std::string &name) {
  // The largest role (targets) bounds every entry.
  return read_file(file(name), metadata_limit(Role::targets));
}

void FileTrustStore::save(const std::string &name, std::string_view bytes) {
  write_file_atomic(file(name), bytes);
}

void FileTrustStore::save_secret(const std::string &name, std::string_view bytes) {
  write_private_file_atomic(file(name), bytes);
}

void FileTrustStore::remove(const std::string &name) {
  std::error_code ec;
  std::filesystem::remove(file(name), ec);
  if (ec)
    throw Error(ErrorCode::io_error, "Cannot remove trust store entry " + name);
}

// ---------------------------------------------------------------------------
// HTTP metadata source
// ---------------------------------------------------------------------------

HttpMetadataSource::HttpMetadataSource(HttpTransport &transport, ServerConfig config)
    : transport_(transport), config_(std::move(config)) {
  config_.base_url = detail::normalized_base(config_.base_url);
  if (!detail::valid_slug(config_.product))
    throw Error(ErrorCode::invalid_argument, "Invalid product slug");
}

std::optional<std::string> HttpMetadataSource::fetch(const std::string &name, Role role,
                                                     bool allow_missing) {
  HttpRequest request;
  request.method = "GET";
  request.url =
      config_.base_url + "/api/distribution/v1/products/" + config_.product + "/tuf/" + name;
  request.headers = detail::standard_headers(config_);
  request.max_body_bytes = metadata_limit(role);
  const auto response = detail::send(transport_, request);
  if (response.status == 404 && allow_missing)
    return std::nullopt;
  if (response.status != 200)
    detail::throw_for_status(response, "Fetching TUF " + name);
  return response.body;
}

std::optional<std::string> HttpMetadataSource::fetch_root(long long version) {
  return fetch(std::to_string(version) + ".root.json", Role::root, true);
}
std::string HttpMetadataSource::fetch_timestamp() {
  return *fetch("timestamp.json", Role::timestamp, false);
}
std::string HttpMetadataSource::fetch_snapshot(long long version) {
  return *fetch(std::to_string(version) + ".snapshot.json", Role::snapshot, false);
}
std::string HttpMetadataSource::fetch_targets(long long version) {
  return *fetch(std::to_string(version) + ".targets.json", Role::targets, false);
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

namespace {

[[noreturn]] void fail(ErrorCode code, const std::string &message) { throw Error(code, message); }

std::string string_field(const json &object, const char *key) {
  if (object.is_object() && object.contains(key) && object.at(key).is_string())
    return object.at(key).get<std::string>();
  return {};
}

} // namespace

TargetFile parse_target(const std::string &path, const json &entry) {
  if (!entry.is_object() || !entry.contains("length") || !is_safe_integer(entry.at("length")) ||
      entry.at("length").get<long long>() < 0 || !entry.contains("hashes") ||
      !entry.at("hashes").is_object())
    fail(ErrorCode::malformed, "Target \"" + path + "\" is malformed.");
  const auto sha = string_field(entry.at("hashes"), "sha256");
  if (!is_lower_hex(sha, 64))
    fail(ErrorCode::malformed, "Target \"" + path + "\" has no valid sha256 hash.");
  TargetFile target;
  target.path = path;
  target.length = entry.at("length").get<std::uint64_t>();
  target.sha256 = sha;
  if (entry.contains("custom")) {
    if (!entry.at("custom").is_object())
      fail(ErrorCode::malformed, "Target \"" + path + "\" has malformed custom data.");
    target.custom = entry.at("custom");
  }
  return target;
}

std::optional<NexusTargetInfo> TargetFile::nexus() const {
  if (!custom.is_object() || !custom.contains("nexus") || !custom.at("nexus").is_object())
    return std::nullopt;
  const auto &n = custom.at("nexus");
  NexusTargetInfo info;
  info.release_id = string_field(n, "releaseId");
  info.component = string_field(n, "component");
  info.version = string_field(n, "version");
  info.kind = string_field(n, "kind");
  if (n.contains("platform") && n.at("platform").is_object()) {
    info.os = string_field(n.at("platform"), "os");
    info.arch = string_field(n.at("platform"), "arch");
  }
  if (n.contains("channels") && n.at("channels").is_array())
    for (const auto &c : n.at("channels"))
      if (c.is_string())
        info.channels.push_back(c.get<std::string>());
  info.security = n.contains("security") && n.at("security").is_boolean() &&
                  n.at("security").get<bool>();
  return info;
}

void verify_target(const TargetFile &target, const FileDigest &actual) {
  if (actual.length != target.length)
    fail(ErrorCode::length_mismatch, "Expected " + std::to_string(target.length) +
                                         " bytes, received " + std::to_string(actual.length) + ".");
  std::string digest = actual.sha256;
  std::transform(digest.begin(), digest.end(), digest.begin(), [](char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
  });
  if (!constant_time_equal(digest, target.sha256))
    fail(ErrorCode::hash_mismatch, "The downloaded file does not match its signed hash.");
}

void verify_target_file(const TargetFile &target, const std::filesystem::path &file) {
  verify_target(target, hash_file(file));
}

std::optional<TargetFile> OfflineTargets::find(std::string_view path) const {
  for (const auto &target : targets)
    if (target.path == path)
      return target;
  return std::nullopt;
}

// ---------------------------------------------------------------------------
// Metadata parsing helpers
// ---------------------------------------------------------------------------

namespace {

struct Parsed {
  json envelope;
  long long version = 0;
  UnixSeconds expires = 0;
};

const json &signed_of(const json &envelope) { return envelope.at("signed"); }

void validate_root_shape(const json &s) {
  if (!s.contains("keys") || !s.at("keys").is_object() || !s.contains("roles") ||
      !s.at("roles").is_object())
    fail(ErrorCode::malformed, "root metadata is malformed.");
  for (const char *role : {"root", "timestamp", "snapshot", "targets"}) {
    const auto &roles = s.at("roles");
    if (!roles.contains(role) || !roles.at(role).is_object())
      fail(ErrorCode::malformed, std::string("root metadata does not define the ") + role +
                                     " role.");
    const auto &r = roles.at(role);
    if (!r.contains("keyids") || !r.at("keyids").is_array() || !r.contains("threshold") ||
        !is_safe_integer(r.at("threshold")))
      fail(ErrorCode::malformed, std::string("root metadata role ") + role + " is malformed.");
    for (const auto &id : r.at("keyids"))
      if (!id.is_string())
        fail(ErrorCode::malformed, std::string("root metadata role ") + role + " is malformed.");
  }
}

void validate_meta_file(const json &meta, const std::string &what) {
  if (!meta.is_object() || !meta.contains("version") || !is_safe_integer(meta.at("version")))
    fail(ErrorCode::malformed, what + " is malformed.");
  if (meta.contains("length") &&
      (!is_safe_integer(meta.at("length")) || meta.at("length").get<long long>() < 0))
    fail(ErrorCode::malformed, what + " has a malformed length.");
  if (meta.contains("hashes")) {
    const auto &hashes = meta.at("hashes");
    if (!hashes.is_object())
      fail(ErrorCode::malformed, what + " has malformed hashes.");
    if (hashes.contains("sha256") && !hashes.at("sha256").is_string())
      fail(ErrorCode::malformed, what + " has a malformed sha256 hash.");
  }
}

void validate_shape(Role role, const json &s) {
  switch (role) {
  case Role::root:
    validate_root_shape(s);
    return;
  case Role::timestamp:
    if (!s.contains("meta") || !s.at("meta").is_object() ||
        !s.at("meta").contains("snapshot.json"))
      fail(ErrorCode::malformed, "Timestamp metadata does not reference a snapshot.");
    validate_meta_file(s.at("meta").at("snapshot.json"), "Timestamp snapshot reference");
    return;
  case Role::snapshot:
    if (!s.contains("meta") || !s.at("meta").is_object())
      fail(ErrorCode::malformed, "Snapshot metadata is malformed.");
    for (auto it = s.at("meta").begin(); it != s.at("meta").end(); ++it)
      validate_meta_file(it.value(), "Snapshot entry " + it.key());
    return;
  case Role::targets:
    if (!s.contains("targets") || !s.at("targets").is_object())
      fail(ErrorCode::malformed, "Targets metadata is malformed.");
    for (auto it = s.at("targets").begin(); it != s.at("targets").end(); ++it)
      (void)parse_target(it.key(), it.value());
    return;
  }
}

Parsed parse_metadata(const std::string &bytes, Role role) {
  const std::string name = role_name(role);
  if (bytes.size() > metadata_limit(role))
    fail(ErrorCode::too_large, name + " metadata is too large.");
  json document;
  try {
    document = json::parse(bytes);
  } catch (const std::exception &) {
    fail(ErrorCode::malformed, name + " metadata is not valid JSON.");
  }
  if (!document.is_object() || !document.contains("signed") ||
      !document.at("signed").is_object() || !document.contains("signatures") ||
      !document.at("signatures").is_array())
    fail(ErrorCode::malformed, name + " metadata is malformed.");
  const auto &s = document.at("signed");
  if (string_field(s, "_type") != name || !s.contains("version") ||
      !is_safe_integer(s.at("version")) || s.at("version").get<long long>() < 1 ||
      !s.contains("expires") || !s.at("expires").is_string())
    fail(ErrorCode::malformed, name + " metadata is malformed.");
  for (const auto &signature : document.at("signatures"))
    if (!signature.is_object() || !signature.contains("keyid") ||
        !signature.at("keyid").is_string() || !signature.contains("sig") ||
        !signature.at("sig").is_string())
      fail(ErrorCode::malformed, name + " signatures are malformed.");
  const auto expires = parse_utc(s.at("expires").get<std::string>());
  if (!expires)
    fail(ErrorCode::malformed, name + " metadata has a malformed expiry.");
  if (role == Role::root)
    validate_root_shape(s);
  Parsed parsed;
  parsed.version = s.at("version").get<long long>();
  parsed.expires = *expires;
  parsed.envelope = std::move(document);
  return parsed;
}

std::map<std::string, json> keys_of_root(const json &root_signed) {
  std::map<std::string, json> keys;
  for (auto it = root_signed.at("keys").begin(); it != root_signed.at("keys").end(); ++it)
    keys.emplace(it.key(), it.value());
  return keys;
}

RoleKeys role_of_root(const json &root_signed, Role role) {
  const auto &r = root_signed.at("roles").at(role_name(role));
  RoleKeys keys;
  for (const auto &id : r.at("keyids"))
    keys.keyids.push_back(id.get<std::string>());
  keys.threshold = r.at("threshold").get<long long>();
  return keys;
}

bool same_keys(const json &a, const json &b, Role role) {
  const auto x = role_of_root(a, role);
  const auto y = role_of_root(b, role);
  return x.threshold == y.threshold && x.keyids == y.keyids;
}

void check_referenced(Role role, const std::string &bytes, const json &meta) {
  const std::string name = role_name(role);
  if (meta.contains("length") && bytes.size() != meta.at("length").get<std::uint64_t>())
    fail(ErrorCode::length_mismatch, name + " metadata length does not match.");
  if (meta.contains("hashes") && meta.at("hashes").contains("sha256") &&
      !constant_time_equal(sha256_hex(bytes), meta.at("hashes").at("sha256").get<std::string>()))
    fail(ErrorCode::hash_mismatch, name + " metadata hash does not match.");
}

} // namespace

// ---------------------------------------------------------------------------
// TufClient
// ---------------------------------------------------------------------------

TufClient::TufClient(TufClientOptions options) : options_(std::move(options)) {
  if (!options_.source || !options_.store)
    throw Error(ErrorCode::invalid_argument, "TufClient requires a metadata source and a store");
  if (options_.max_root_rotations < 1)
    options_.max_root_rotations = 1;
}

UnixSeconds TufClient::now() const { return options_.now ? options_.now() : system_now(); }

TufClient::Trusted TufClient::self_signed_root(const std::string &bytes) const {
  auto parsed = parse_metadata(bytes, Role::root);
  const auto &s = signed_of(parsed.envelope);
  if (!verify_threshold(parsed.envelope, keys_of_root(s), role_of_root(s, Role::root)))
    fail(ErrorCode::bad_signature, "Root metadata is not signed by its own root keys.");
  return {std::move(parsed.envelope), parsed.version, parsed.expires};
}

std::optional<TufClient::Trusted> TufClient::load_trusted(Role role) {
  const std::string name = role_name(role);
  const auto bytes = options_.store->load(name);
  if (!bytes)
    return std::nullopt;
  try {
    auto parsed = parse_metadata(*bytes, role);
    if (verify_threshold(parsed.envelope, root_keys(), role_keys(role))) {
      validate_shape(role, signed_of(parsed.envelope));
      return Trusted{std::move(parsed.envelope), parsed.version, parsed.expires};
    }
  } catch (const std::exception &) {
    // fall through: discard unusable local state
  }
  options_.store->remove(name);
  return std::nullopt;
}

void TufClient::load() {
  auto root = self_signed_root(options_.bootstrap_root);
  if (const auto stored = options_.store->load("root")) {
    try {
      auto candidate = self_signed_root(*stored);
      // Never let local state move trust backwards past the shipped anchor.
      if (candidate.version >= root.version)
        root = std::move(candidate);
    } catch (const std::exception &) {
      options_.store->remove("root");
    }
  }
  root_ = std::move(root);
  loaded_ = true;
  refreshed_ = false;
  timestamp_ = load_trusted(Role::timestamp);
  snapshot_ = load_trusted(Role::snapshot);
  targets_ = load_trusted(Role::targets);
}

const json &TufClient::root() const {
  if (!root_)
    fail(ErrorCode::unavailable, "Metadata has not been loaded.");
  return signed_of(root_->envelope);
}

long long TufClient::root_version() const {
  if (!root_)
    fail(ErrorCode::unavailable, "Metadata has not been loaded.");
  return root_->version;
}

long long TufClient::targets_version() const {
  if (!targets_)
    fail(ErrorCode::unavailable, "Targets metadata has not been loaded.");
  return targets_->version;
}

RoleKeys TufClient::role_keys(Role role) const { return role_of_root(root(), role); }
std::map<std::string, json> TufClient::root_keys() const { return keys_of_root(root()); }

void TufClient::check_expiry(Role role, UnixSeconds expires) const {
  if (now() >= expires)
    fail(ErrorCode::expired, std::string("The ") + role_name(role) +
                                 " metadata has expired. The repository may be stale or frozen.");
}

void TufClient::refresh() {
  refreshed_ = false;
  if (!loaded_)
    load();
  update_root();
  update_timestamp();
  update_snapshot();
  update_targets();
  refreshed_ = true;
}

void TufClient::update_root() {
  Trusted trusted = *root_;
  const json original = signed_of(root_->envelope);
  for (int i = 0; i < options_.max_root_rotations; ++i) {
    const long long next = trusted.version + 1;
    const auto bytes = options_.source->fetch_root(next);
    if (!bytes)
      break;
    auto candidate = parse_metadata(*bytes, Role::root);
    const auto &trusted_signed = signed_of(trusted.envelope);
    if (!verify_threshold(candidate.envelope, keys_of_root(trusted_signed),
                          role_of_root(trusted_signed, Role::root)))
      fail(ErrorCode::bad_signature, "Root v" + std::to_string(next) +
                                         " is not signed by the previously trusted root keys.");
    const auto &candidate_signed = signed_of(candidate.envelope);
    if (!verify_threshold(candidate.envelope, keys_of_root(candidate_signed),
                          role_of_root(candidate_signed, Role::root)))
      fail(ErrorCode::bad_signature,
           "Root v" + std::to_string(next) + " is not signed by its own root keys.");
    if (candidate.version != next)
      fail(ErrorCode::version_mismatch, "Expected root v" + std::to_string(next) +
                                            ", received v" + std::to_string(candidate.version) +
                                            ".");
    trusted = Trusted{std::move(candidate.envelope), candidate.version, candidate.expires};
    options_.store->save("root", *bytes);
    root_ = trusted; // keep in-memory trust in step with the store
  }
  root_ = trusted;
  check_expiry(Role::root, trusted.expires);
  const auto &current = signed_of(trusted.envelope);
  if (!same_keys(original, current, Role::timestamp) ||
      !same_keys(original, current, Role::snapshot)) {
    // Key rotation recovers from a fast-forward attack: forget the old versions.
    timestamp_.reset();
    snapshot_.reset();
    options_.store->remove("timestamp");
    options_.store->remove("snapshot");
  }
}

void TufClient::update_timestamp() {
  const auto bytes = options_.source->fetch_timestamp();
  auto candidate = parse_metadata(bytes, Role::timestamp);
  if (!verify_threshold(candidate.envelope, root_keys(), role_keys(Role::timestamp)))
    fail(ErrorCode::bad_signature, "Timestamp metadata signature verification failed.");
  const auto &s = signed_of(candidate.envelope);
  validate_shape(Role::timestamp, s);
  const auto &snapshot_meta = s.at("meta").at("snapshot.json");
  if (timestamp_) {
    const auto &previous = signed_of(timestamp_->envelope);
    if (candidate.version < timestamp_->version)
      fail(ErrorCode::rollback, "Timestamp version decreased: possible rollback attack.");
    if (snapshot_meta.at("version").get<long long>() <
        previous.at("meta").at("snapshot.json").at("version").get<long long>())
      fail(ErrorCode::rollback, "Snapshot version decreased: possible rollback attack.");
  }
  check_expiry(Role::timestamp, candidate.expires);
  if (!timestamp_ || candidate.version > timestamp_->version) {
    timestamp_ = Trusted{std::move(candidate.envelope), candidate.version, candidate.expires};
    options_.store->save("timestamp", bytes);
  }
}

void TufClient::update_snapshot() {
  const auto meta = signed_of(timestamp_->envelope).at("meta").at("snapshot.json");
  const long long version = meta.at("version").get<long long>();
  const auto bytes = options_.source->fetch_snapshot(version);
  check_referenced(Role::snapshot, bytes, meta);
  auto candidate = parse_metadata(bytes, Role::snapshot);
  if (!verify_threshold(candidate.envelope, root_keys(), role_keys(Role::snapshot)))
    fail(ErrorCode::bad_signature, "Snapshot metadata signature verification failed.");
  if (candidate.version != version)
    fail(ErrorCode::version_mismatch, "Snapshot version does not match the timestamp.");
  const auto &s = signed_of(candidate.envelope);
  validate_shape(Role::snapshot, s);
  if (snapshot_) {
    const auto &previous = signed_of(snapshot_->envelope).at("meta");
    for (auto it = previous.begin(); it != previous.end(); ++it) {
      if (!s.at("meta").contains(it.key()))
        fail(ErrorCode::rollback, "Snapshot no longer lists " + it.key() + ".");
      if (s.at("meta").at(it.key()).at("version").get<long long>() <
          it.value().at("version").get<long long>())
        fail(ErrorCode::rollback, it.key() + " version decreased: possible rollback attack.");
    }
  }
  check_expiry(Role::snapshot, candidate.expires);
  snapshot_ = Trusted{std::move(candidate.envelope), candidate.version, candidate.expires};
  options_.store->save("snapshot", bytes);
}

void TufClient::update_targets() {
  const auto &snapshot_meta = signed_of(snapshot_->envelope).at("meta");
  if (!snapshot_meta.contains("targets.json"))
    fail(ErrorCode::malformed, "Snapshot does not reference targets metadata.");
  const auto meta = snapshot_meta.at("targets.json");
  const long long version = meta.at("version").get<long long>();
  if (targets_ && targets_->version == version) {
    check_expiry(Role::targets, targets_->expires);
    return;
  }
  const auto bytes = options_.source->fetch_targets(version);
  check_referenced(Role::targets, bytes, meta);
  auto candidate = parse_metadata(bytes, Role::targets);
  if (!verify_threshold(candidate.envelope, root_keys(), role_keys(Role::targets)))
    fail(ErrorCode::bad_signature, "Targets metadata signature verification failed.");
  if (candidate.version != version)
    fail(ErrorCode::version_mismatch, "Targets version does not match the snapshot.");
  check_expiry(Role::targets, candidate.expires);
  validate_shape(Role::targets, signed_of(candidate.envelope));
  targets_ = Trusted{std::move(candidate.envelope), candidate.version, candidate.expires};
  options_.store->save("targets", bytes);
}

std::optional<TargetFile> TufClient::get_target(std::string_view path) const {
  if (!refreshed_ || !targets_)
    fail(ErrorCode::unavailable, "Targets metadata has not been refreshed.");
  const auto &targets = signed_of(targets_->envelope).at("targets");
  const auto found = targets.find(std::string(path));
  if (found == targets.end())
    return std::nullopt;
  return parse_target(std::string(path), *found);
}

std::vector<TargetFile> TufClient::targets() const {
  if (!refreshed_ || !targets_)
    fail(ErrorCode::unavailable, "Targets metadata has not been refreshed.");
  std::vector<TargetFile> result;
  const auto &targets = signed_of(targets_->envelope).at("targets");
  for (auto it = targets.begin(); it != targets.end(); ++it)
    result.push_back(parse_target(it.key(), it.value()));
  return result;
}

std::optional<OfflineTargets> TufClient::offline_targets() {
  if (!loaded_)
    load();
  if (!targets_)
    return std::nullopt;
  const auto &s = signed_of(targets_->envelope);
  if (!s.contains("targets") || !s.at("targets").is_object())
    return std::nullopt;
  OfflineTargets result;
  result.version = targets_->version;
  result.expires = targets_->expires;
  result.expired = now() >= targets_->expires;
  for (auto it = s.at("targets").begin(); it != s.at("targets").end(); ++it) {
    try {
      result.targets.push_back(parse_target(it.key(), it.value()));
    } catch (const Error &) {
      // A malformed entry is unusable but does not hide the others.
    }
  }
  return result;
}

} // namespace nexus
