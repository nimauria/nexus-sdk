#pragma once
// TUF 1.0 client workflow for the top-level roles. Mirrors TufClient in
// typescript/tuf/src/client.ts: sequential root rotation with dual-threshold
// verification, fast-forward recovery when timestamp/snapshot keys rotate,
// timestamp and snapshot rollback checks, version pinning between roles,
// expiry, length/hash checks on referenced metadata and size limits.
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <nlohmann/json.hpp>
#include "nexus/crypto.hpp"
#include "nexus/keys.hpp"
#include "nexus/time.hpp"
#include "nexus/transport.hpp"

namespace nexus {

enum class Role { root, timestamp, snapshot, targets };
const char *role_name(Role role) noexcept;

/// Maximum metadata sizes (same values as `metadataLimits` in the TS client).
std::uint64_t metadata_limit(Role role) noexcept;

// ---------------------------------------------------------------------------
// Trust store
// ---------------------------------------------------------------------------

/// Local persistence for trusted metadata. Rollback protection survives
/// restarts only if this storage does. Names are the role names ("root",
/// "timestamp", "snapshot", "targets"); the licensing helper additionally
/// caches "licensing-keys"; NexusClient keeps its state here too (see
/// client.hpp). Names are short ASCII identifiers ([a-z0-9_-], at most 64).
class TrustStore {
public:
  virtual ~TrustStore() = default;
  virtual std::optional<std::string> load(const std::string &name) = 0;
  virtual void save(const std::string &name, std::string_view bytes) = 0;
  virtual void remove(const std::string &name) = 0;
  /// Saves a secret (installation token, installation/device key, lease).
  /// Stores that persist to disk should restrict access to the current
  /// user; the default stores it like any other entry.
  virtual void save_secret(const std::string &name, std::string_view bytes) { save(name, bytes); }
};

class MemoryTrustStore final : public TrustStore {
public:
  std::optional<std::string> load(const std::string &name) override;
  void save(const std::string &name, std::string_view bytes) override;
  void remove(const std::string &name) override;
  std::map<std::string, std::string> files;
};

/// Stores `<directory>/<name>.json`, written atomically (temp file + fsync +
/// rename). Secrets (save_secret) are written owner-only
/// (write_private_file_atomic: mode 0600 / a user-only DACL); they are not
/// encrypted at rest.
class FileTrustStore final : public TrustStore {
public:
  explicit FileTrustStore(std::filesystem::path directory);
  std::optional<std::string> load(const std::string &name) override;
  void save(const std::string &name, std::string_view bytes) override;
  void remove(const std::string &name) override;
  void save_secret(const std::string &name, std::string_view bytes) override;
  const std::filesystem::path &directory() const noexcept { return directory_; }

private:
  std::filesystem::path file(const std::string &name) const;
  std::filesystem::path directory_;
};

// ---------------------------------------------------------------------------
// Metadata source
// ---------------------------------------------------------------------------

/// Fetches raw metadata bytes. fetch_root returns nullopt when that version
/// does not exist (HTTP 404).
class MetadataSource {
public:
  virtual ~MetadataSource() = default;
  virtual std::optional<std::string> fetch_root(long long version) = 0;
  virtual std::string fetch_timestamp() = 0;
  virtual std::string fetch_snapshot(long long version) = 0;
  virtual std::string fetch_targets(long long version) = 0;
};

/// Connection settings shared by every Nexus HTTP call.
struct ServerConfig {
  std::string base_url;           ///< e.g. "https://nexus.example.org" (no trailing slash needed).
  std::string product;            ///< Product slug, e.g. "xenon".
  std::string installation_token; ///< Optional "nxi_<id>.<secret>"; sent as Bearer.
  std::string user_agent;         ///< Optional User-Agent header.
};

/// Fetches `GET {base}/api/distribution/v1/products/{product}/tuf/{name}`
/// with consistent-snapshot names ({n}.root.json, timestamp.json,
/// {n}.snapshot.json, {n}.targets.json).
class HttpMetadataSource final : public MetadataSource {
public:
  HttpMetadataSource(HttpTransport &transport, ServerConfig config);
  std::optional<std::string> fetch_root(long long version) override;
  std::string fetch_timestamp() override;
  std::string fetch_snapshot(long long version) override;
  std::string fetch_targets(long long version) override;

private:
  std::optional<std::string> fetch(const std::string &name, Role role, bool allow_missing);
  HttpTransport &transport_;
  ServerConfig config_;
};

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

/// `custom.nexus` of a target (see docs/PROTOCOL.md). Fields are empty when absent.
struct NexusTargetInfo {
  std::string release_id;
  std::string component;
  std::string version;
  std::vector<std::string> channels;
  std::string os;
  std::string arch;
  std::string kind;
  bool security = false;
};

struct TargetFile {
  std::string path;
  std::uint64_t length = 0;
  std::string sha256; ///< Lowercase hex.
  nlohmann::json custom = nlohmann::json::object();
  /// Parsed `custom.nexus`, nullopt when the target has none.
  std::optional<NexusTargetInfo> nexus() const;
};

/// Throws Error(length_mismatch / hash_mismatch) when `actual` does not match.
void verify_target(const TargetFile &target, const FileDigest &actual);
/// Convenience: hashes the file (streaming) and verifies it.
void verify_target_file(const TargetFile &target, const std::filesystem::path &file);

struct OfflineTargets {
  std::vector<TargetFile> targets;
  long long version = 0;
  UnixSeconds expires = 0;
  bool expired = false; ///< True when the cached targets metadata is past its expiry.
  std::optional<TargetFile> find(std::string_view path) const;
};

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

struct TufClientOptions {
  MetadataSource *source = nullptr;
  TrustStore *store = nullptr;
  /// Root metadata bytes shipped with the product: the initial trust anchor.
  std::string bootstrap_root;
  Clock now;                     ///< Defaults to the system clock.
  int max_root_rotations = 64;
};

class TufClient {
public:
  explicit TufClient(TufClientOptions options);

  /// Loads the trusted root (stored or bootstrap, whichever is newer) and any
  /// previously trusted metadata that still verifies. Invalid local state is
  /// discarded. Called automatically by refresh().
  void load();

  /// Runs the complete TUF refresh workflow. Throws nexus::Error with the
  /// TUF error code on any verification failure.
  void refresh();

  /// True after a successful refresh() in this process.
  bool refreshed() const noexcept { return refreshed_; }

  /// Looks up a target in freshly verified metadata. Throws Error(unavailable)
  /// unless refresh() succeeded; nullopt when the path is not a target.
  std::optional<TargetFile> get_target(std::string_view path) const;

  /// All targets of freshly verified metadata (requires refresh()).
  std::vector<TargetFile> targets() const;

  /// Offline access to the last verified targets (signatures were verified
  /// when stored). Use it to repair or verify installed files, never to
  /// accept new releases. nullopt when nothing is cached.
  std::optional<OfflineTargets> offline_targets();

  long long root_version() const;
  long long targets_version() const;
  /// The trusted root's `signed` object (after load()).
  const nlohmann::json &root() const;

private:
  struct Trusted {
    nlohmann::json envelope;
    long long version = 0;
    UnixSeconds expires = 0;
  };
  Trusted self_signed_root(const std::string &bytes) const;
  std::optional<Trusted> load_trusted(Role role);
  RoleKeys role_keys(Role role) const;
  std::map<std::string, nlohmann::json> root_keys() const;
  void check_expiry(Role role, UnixSeconds expires) const;
  void update_root();
  void update_timestamp();
  void update_snapshot();
  void update_targets();
  UnixSeconds now() const;

  TufClientOptions options_;
  bool loaded_ = false;
  bool refreshed_ = false;
  std::optional<Trusted> root_, timestamp_, snapshot_, targets_;
};

/// Parses a target entry of targets metadata. Throws Error(malformed).
TargetFile parse_target(const std::string &path, const nlohmann::json &entry);

} // namespace nexus
