#pragma once
// NexusClient: the complete client workflow of typescript/client/src/client.ts
// (NexusClient) for C++: installation registration, update checks verified
// against TUF, verified downloads, status and update reports, licence
// activation and leases, and, for licensed products, the lockdown
// (docs/PROTOCOL.md §Lockdown):
//
//  - A6: an Ed25519 installation key generated in software, the
//    challenge/proof registration, and a `Nexus-Signature` on every request
//    of a keyed installation (API calls and TUF metadata);
//  - A5: `Nexus-Request-Nonce` on every API request and a verified
//    `Nexus-Response-Signature` (keys from the signed target
//    nexus/api-keys.json) before any 2xx response is trusted;
//  - A2: the configured base URL and artifact URLs must be allowed by the
//    signed nexus/endpoints.json;
//  - A7: integrity attestation (tree_digest in lockdown.hpp) in status
//    reports and lease refreshes;
//  - A8: a persisted time high-water mark: expiry checks never use a clock
//    earlier than the highest trusted time seen;
//  - C: the signed revocation list, `leaseSequence` on lease refreshes
//    (clone detection) and key-revocation awareness: signed key sets older
//    than metadata_max_age are re-synced, a lease signed by a revoked
//    licensing key is `invalid` / `signing_key_revoked` and renewed once online.
//
// Free products (`licensingMode: none`) are unaffected: their requests carry
// no signature headers, and the client stores no state for them beyond the
// TUF metadata. The lower-level TufClient / UpdateClient remain available and
// unchanged for free products.
//
// Not thread-safe: use one instance per thread, or serialise calls.
//
// State kept in the TrustStore (names): "root", "timestamp", "snapshot",
// "targets" (TUF); "installation"*, "installation-key"*, "device-key"*,
// "lease"* (*: saved with TrustStore::save_secret); "licensing-keys",
// "licensing-keys-dropped", "api-keys", "endpoints", "revocations", "time",
// "key-sync".
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
#include "nexus/licensing.hpp"
#include "nexus/lockdown.hpp"
#include "nexus/time.hpp"
#include "nexus/transport.hpp"
#include "nexus/tuf.hpp"
#include "nexus/update_client.hpp"
#include "nexus/verify.hpp"

namespace nexus {

/// `POST /api/installations/v1/register` result.
struct InstallationCredentials {
  std::string installation_id;
  std::string token;      ///< `nxi_<id>.<secret>` (secret).
  std::string cohort_key; ///< Empty when Nexus returned none.
  std::string key_id;     ///< Installation key id (licensed products), empty otherwise.
  nlohmann::json to_json() const;
  /// Throws Error(malformed).
  static InstallationCredentials parse(const nlohmann::json &document);
};

struct InstallationRegisterRequest {
  std::string channel = "stable";
  Platform platform;
  std::optional<std::string> version; ///< Installed version, nullopt for none.
  std::map<std::string, std::string> components;
  std::optional<std::string> updater_version;
};

/// A7: tree digest of one installed component.
struct IntegrityComponent {
  std::string component;
  std::string version;
  std::string target_path;
  std::string tree_digest; ///< tree_digest() over the installed files.
};

struct IntegrityReport {
  std::vector<IntegrityComponent> components;
  nlohmann::json to_json() const;
};

struct InstallationStatusRequest {
  std::optional<std::string> version;
  std::string channel = "stable";
  Platform platform;
  std::map<std::string, std::string> components;
  std::optional<std::string> updater_version;
  std::string health; ///< "healthy", "degraded", "failing", "unknown", "tampered"; empty = omitted.
  std::optional<IntegrityReport> integrity;
};

struct UpdateReport {
  std::string release_id;
  std::optional<std::string> from_version;
  std::string to_version;
  std::string status; ///< "started", "succeeded", "failed", "rolled_back".
  std::optional<std::string> error_code;    ///< Sanitised to [a-z0-9_.-]{1,64} ("unknown" otherwise).
  std::optional<std::string> error_message; ///< Paths, URLs and e-mail addresses removed; <= 500 characters.
  std::optional<long long> duration_ms;
  std::optional<std::string> cohort_key;    ///< Defaults to the registration's cohort key.
};

struct ActivationResult {
  LeaseVerification verification;
  nlohmann::json lease;   ///< The lease envelope.
  nlohmann::json licence; ///< `licence` object of the activation response.
};

struct NexusClientOptions {
  HttpTransport *transport = nullptr; ///< Required.
  TrustStore *store = nullptr;        ///< Required: TUF metadata, keys, credentials, lease.
  /// Distribution service root, e.g. "https://updates.example.org".
  std::string base_url;
  /// Where `/downloads/v1/...` is served when not the distribution service itself.
  std::string downloads_base_url;
  std::string product;
  /// The product's shipped TUF root (`1.root.json` or later): the trust anchor.
  std::string bootstrap_root;
  std::string user_agent;
  /// Local clock; defaults to system_now(). Expiry checks use the trusted
  /// clock (never earlier than the A8 high-water mark).
  Clock now;
  /// The product is licensed (`licensingMode` optional/required): enables
  /// the lockdown before signed metadata has been fetched. Lockdown is also
  /// enabled automatically, and cannot be turned off, once verified metadata
  /// lists nexus/api-keys.json. Never set it for free products.
  bool licensed = false;
  /// Maximum age (seconds, default 1 hour, 0 to 7 days) of the signed key
  /// sets this client relies on (API response keys, licensing keys): once
  /// older, the metadata is refreshed before a response signature is
  /// trusted, and verify_lease refreshes it when the network is allowed.
  /// Measured on the A8 trusted clock. No effect on free products.
  std::int64_t metadata_max_age_seconds = 3600;
  /// Credentials to use instead of the stored ones.
  std::optional<InstallationCredentials> installation;
};

class NexusClient {
public:
  /// Throws Error(invalid_argument) for missing or invalid options.
  explicit NexusClient(NexusClientOptions options);
  ~NexusClient();
  NexusClient(const NexusClient &) = delete;
  NexusClient &operator=(const NexusClient &) = delete;

  const std::string &product() const noexcept { return product_; }

  /// Credentials in use (options, register_installation() or the store).
  std::optional<InstallationCredentials> load_installation();

  /// Registers this installation and persists the credentials (owner-only)
  /// unless `persist` is false. Licensed products (A6) generate an Ed25519
  /// installation key, prove possession over a single-use challenge and sign
  /// every later request; the registration response is verified against the
  /// signed API keys before it is accepted. Free products register without a key.
  InstallationCredentials register_installation(const InstallationRegisterRequest &request,
                                                bool persist = true);

  /// Refreshes TUF metadata and returns the verified targets. Licensed
  /// products also bring nexus/api-keys.json, endpoints.json and
  /// revocations.json in step (by hash against their signed targets); a
  /// client that uses licensing also its nexus/licensing-keys.json.
  std::vector<TargetFile> refresh_metadata();

  /// refresh_metadata() + the verified licensing keys.
  /// Throws Error(licensing_keys_unavailable) when none are published.
  std::vector<PublicKey> refresh_licensing_keys();

  /// Asks Nexus for an update, then verifies the offer (and every `requires`
  /// entry) against freshly refreshed metadata (see UpdateClient). Downloads
  /// in `downloads` are in install order.
  UpdateCheckResult check_for_update(const UpdateCheckRequest &request);

  /// Verified, resumable download (UpdateClient::download). A2: licensed
  /// products download only from origins listed in the signed endpoints.json.
  DownloadResult download(const VerifiedOffer &offer, const std::filesystem::path &destination,
                          const DownloadOptions &options = {});

  /// `POST /api/installations/v1/status`. Returns the response (`integrity` when reported).
  nlohmann::json report_status(const InstallationStatusRequest &request);

  /// `POST /api/installations/v1/reports` (signed for licensed products).
  void report_update(const UpdateReport &report);

  /// Official build verification (see verify.hpp): hashes `options.files` and/or the
  /// installed tree of `options.directory` and checks them against the signed TUF
  /// targets this client trusts: official, modified, unknown or revoked, with
  /// per-file detail. Online (default) the metadata is refreshed first; with
  /// `offline` the last verified metadata is used (an expired copy never yields
  /// official). Non-official hashes are looked up on Nexus
  /// (GET /api/distribution/v1/verify/{sha256}?product=...), which can only turn
  /// them into `revoked`. Works for free products without registration.
  /// Not DRM: a modified binary can skip or fake this check.
  /// Throws Error(invalid_argument) without files or directory, network/TUF errors
  /// from the refresh, Error(unavailable) offline before any verified metadata.
  InstallationVerification verify_installation(const VerifyInstallationOptions &options);

  /// The verified endpoint allowlist and TLS pins (A2/A3), when published.
  std::optional<EndpointsDocument> endpoints();
  /// The verified revocation list (C), when published.
  std::optional<RevocationsDocument> revocations();

  /// The cached lease envelope, if any.
  std::optional<nlohmann::json> cached_lease();

  /// Verifies `lease` (JSON text; default: the cached lease) with
  /// evaluate_lease rules. Licensing keys are trusted only through the signed
  /// target nexus/licensing-keys.json as of the last metadata refresh. Works
  /// offline; with `allow_network` it refreshes the metadata when the key set
  /// is older than metadata_max_age (best effort) and fetches keys when none
  /// are cached or the signer is unknown. A lease signed only by a key the
  /// signed set no longer lists is `invalid` / `signing_key_revoked`; for the
  /// cached lease and `allow_network`, the client renews it once online.
  /// A listed licence in revocations.json gives `invalid` / `licence_revoked`;
  /// a clock more than 24 h behind the high-water mark turns `valid` into
  /// `refresh_due` / `clock_behind`.
  LeaseVerification verify_lease(const std::optional<std::string> &lease = std::nullopt,
                                 std::optional<UnixSeconds> at = std::nullopt,
                                 bool allow_network = true);

  /// Activates a licence. With `bind_device` the lease is bound to an Ed25519
  /// device key (generated and stored on first use) with a proof of possession.
  ActivationResult activate(const std::string &licence_key, bool bind_device = true);

  /// Refreshes the lease online (sending `leaseSequence` of the cached lease
  /// for clone detection, and the optional integrity attestation), verifies
  /// and caches it.
  LeaseVerification refresh_lease(const std::optional<IntegrityReport> &integrity = std::nullopt);

  /// Releases the seat and forgets the cached lease.
  void deactivate();

  /// The local clock, never earlier than the A8 high-water mark.
  UnixSeconds trusted_now();

  /// The underlying TUF client (offline targets, repairs).
  TufClient &tuf() noexcept { return *tuf_; }

private:
  class SignedMetadataSource;
  friend class SignedMetadataSource;
  struct ApiResult {
    HttpResponse response;
    std::string nonce; ///< Empty when no Nexus-Request-Nonce was sent.
  };
  enum class Auth { required, optional, none };

  UnixSeconds local_now() const;
  std::string url(const std::string &path) const;
  HttpHeaders auth_headers(const std::string &method, const std::string &url,
                           const std::string &body, const std::string &nonce);
  std::string fetch_metadata(const std::string &name, Role role, bool allow_missing, bool &missing);
  void ensure_loaded();
  bool clock_behind();
  void load_high_water();
  void observe_time(UnixSeconds seconds);
  void load_key_sync();
  bool keys_stale();
  void record_key_sync();
  std::optional<bool> lockdown_known();
  bool lockdown();
  ApiResult api_raw(const std::string &method, const std::string &path,
                    const std::optional<nlohmann::json> &body, Auth auth, bool deferred);
  nlohmann::json api(const std::string &method, const std::string &path,
                     const std::optional<nlohmann::json> &body, Auth auth);
  static nlohmann::json parse_api(const HttpResponse &response, const std::string &what);
  void verify_response(const HttpResponse &response, const std::string &nonce);
  std::vector<PublicKey> api_keys(bool refresh);
  std::optional<std::string> cached_document(const std::string &target_path,
                                             const std::string &state);
  void sync_document(const std::vector<TargetFile> &targets, const std::string &target_path,
                     const std::string &state,
                     const std::function<long long(std::string_view)> &version);
  void assert_endpoint_allowed();
  std::vector<TargetFile> refresh_metadata(bool licensing_keys);
  void sync_licensing_keys(const std::optional<OfflineTargets> &previous,
                           const std::vector<TargetFile> &targets);
  std::vector<std::string> dropped_licensing_keys();
  void load_installation_key();
  InstallationCredentials register_once(const InstallationRegisterRequest &request, bool persist,
                                        bool with_key);
  std::optional<InstallationKey> device_key(bool create);
  std::optional<std::vector<PublicKey>> cached_licensing_keys();
  LeaseVerification verify_lease_once(const std::optional<std::string> &lease,
                                      std::optional<UnixSeconds> at, bool allow_network);
  LeaseVerification revoked_signer(const nlohmann::json &envelope,
                                   const std::vector<PublicKey> &keys, LeaseVerification result);
  bool renew_revoked_lease();
  LeaseVerification accept_lease(const nlohmann::json &raw);

  HttpTransport &transport_;
  TrustStore &store_;
  std::string base_;
  std::string downloads_base_;
  std::string product_;
  std::string user_agent_;
  Clock now_;
  bool licensed_option_;
  std::int64_t metadata_max_age_;
  std::unique_ptr<SignedMetadataSource> source_;
  std::unique_ptr<TufClient> tuf_;
  std::unique_ptr<UpdateClient> downloads_;
  std::optional<InstallationCredentials> credentials_;
  bool credentials_loaded_ = false;
  std::optional<InstallationKey> installation_key_;
  bool tuf_loaded_ = false;
  UnixSeconds high_water_ = 0;
  UnixSeconds high_water_saved_ = 0;
  bool high_water_loaded_ = false;
  std::optional<UnixSeconds> key_sync_;
  bool key_sync_loaded_ = false;
  std::set<std::string> renewal_attempts_;
};

/// Makes an error message safe to send to Nexus (sanitizeErrorMessage in the
/// TypeScript client): URLs, paths and e-mail addresses are replaced,
/// control characters collapsed, at most `max` characters (code points).
std::string sanitize_error_message(const std::string &message, std::size_t max = 500);
/// Lower-cases `code`; "unknown" unless it matches [a-z0-9_.-]{1,64}.
std::string sanitize_error_code(const std::string &code);

} // namespace nexus
