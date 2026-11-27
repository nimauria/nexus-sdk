#pragma once
// Update discovery and verified downloads (protocol v1, docs/PROTOCOL.md).
//
// Security model: the update-check response is untrusted advice. An offer is
// accepted only after a fresh TUF refresh shows that its targetPath is a
// signed target whose length, sha256, custom.nexus.component and
// custom.nexus.version match the offer, and only if it is newer than the
// installed version. Downloaded bytes are verified against the signed
// length and sha256 before download() returns.
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
#include "nexus/transport.hpp"
#include "nexus/tuf.hpp"

namespace nexus {

inline constexpr int protocol_version = 1;

struct Platform {
  std::string os;   ///< "windows", "linux", "macos", "android", ...
  std::string arch; ///< "x64", "arm64", ...
};

struct UpdateCheckRequest {
  std::string component;                         ///< e.g. "launcher"
  std::optional<std::string> installed_version;  ///< nullopt for a fresh install
  std::string channel = "stable";
  Platform platform;
  std::optional<std::string> updater_version;
  std::map<std::string, std::string> installed_components; ///< component -> version
  std::optional<std::string> cohort_key;         ///< random per-installation UUID, never a hardware ID
  nlohmann::json to_json() const;                ///< `updateCheckRequest` body (protocol 1)
};

struct ArtifactOffer {
  std::string target_path;
  std::string filename;
  std::uint64_t length = 0;
  std::string sha256;
  std::string url;
  Platform platform;
  std::string media_type;
};

struct ReleaseOffer {
  std::string release_id;
  std::string component;
  std::string version;
  std::string published_at;
  bool security = false;
  bool mandatory = false;
  std::string title, notes, known_issues, install_notes, rollback_notes;
  ArtifactOffer artifact;
};

enum class UpdateStatus { up_to_date, update_available, blocked };

struct UpdateCheckResponse {
  std::string product, component, channel, checked_at;
  UpdateStatus status = UpdateStatus::up_to_date;
  bool installed_revoked = false;
  bool eligibility_expired = false;
  struct Update {
    ReleaseOffer release;
    bool stepping = false;
    bool mandatory = false;
    std::vector<ReleaseOffer> requires_releases; ///< `requires`: install these first.
  };
  std::optional<Update> update;
  struct Blocked {
    std::string reason, detail;
    std::optional<std::string> minimum_updater_version;
  };
  std::optional<Blocked> blocked;
  nlohmann::json policy;          ///< `updatePolicy` object as received.
  std::string metadata_base_url;
  long long metadata_root_version = 0;
  nlohmann::json raw;             ///< Entire response document.

  /// Validates and parses an `updateCheckResponse`. Throws Error(malformed).
  static UpdateCheckResponse parse(const nlohmann::json &document);
};

/// An offer that matched freshly verified TUF metadata.
struct VerifiedOffer {
  ReleaseOffer release;
  TargetFile target;        ///< The signed target; downloads are checked against this.
  std::string download_url; ///< Absolute URL (relative offer URLs are resolved against base_url).
};

struct UpdateCheckResult {
  UpdateCheckResponse response;
  /// Verified offers in install order: `requires` first, then the release.
  /// Empty unless status == update_available.
  std::vector<VerifiedOffer> downloads;
};

struct DownloadOptions {
  /// Called with (bytes present in the staging file, total length).
  std::function<void(std::uint64_t, std::uint64_t)> progress;
  std::function<bool()> cancelled;
  /// Attempts within one download() call; each attempt resumes from the
  /// partial file with an HTTP Range request.
  int max_attempts = 3;
};

struct DownloadResult {
  std::filesystem::path path;   ///< Verified file (destination).
  std::uint64_t length = 0;
  std::string sha256;
  bool resumed = false;         ///< True when an existing partial file was continued.
  int attempts = 0;
};

class UpdateClient {
public:
  UpdateClient(HttpTransport &transport, ServerConfig config, TufClient &tuf);

  /// POSTs the update check and parses the response. Does not touch TUF.
  /// Errors: unsupported_protocol, unauthorized, server_unavailable (5xx/429),
  /// network, not_found, http_error, malformed.
  UpdateCheckResponse check(const UpdateCheckRequest &request);

  /// check() + TUF refresh + validate_offer() for the release and every
  /// `requires` entry. On any error the caller should keep running the
  /// installed components (Error::retryable() tells whether to retry later).
  UpdateCheckResult check_and_verify(const UpdateCheckRequest &request);

  /// Validates one offer against freshly verified targets (refresh() must
  /// have succeeded). `installed_version` is the installed version of
  /// `offer.component` (nullopt when not installed).
  VerifiedOffer validate_offer(const ReleaseOffer &offer,
                               const std::optional<std::string> &installed_version) const;

  /// Downloads to `<destination>.part`, resuming with Range when a partial
  /// file exists, then verifies signed length + sha256 and atomically renames
  /// to `destination`. A corrupt result is deleted and reported as
  /// hash_mismatch/length_mismatch; interrupted transfers keep the partial file.
  DownloadResult download(const VerifiedOffer &offer, const std::filesystem::path &destination,
                          const DownloadOptions &options = {});

  /// Resolves an offer URL: absolute https URLs are kept, relative paths are
  /// joined to base_url. Plain http is only allowed when base_url itself is http.
  std::string resolve_url(const std::string &url) const;

  const ServerConfig &config() const noexcept { return config_; }

private:
  HttpTransport &transport_;
  ServerConfig config_;
  TufClient &tuf_;
};

} // namespace nexus
