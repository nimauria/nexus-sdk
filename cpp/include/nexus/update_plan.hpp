#pragma once
// Hand-off document between the SDK (running inside the launcher) and an
// external updater process. The running launcher never overwrites its own
// executable: it downloads + verifies the package, writes an UpdatePlan,
// then starts the updater (for Xenon: `xenon_launcher_updater <plan>`) and
// exits. See README.md, "Self-update flow".
//
// JSON shape (format 1):
// {
//   "format": 1, "kind": "nexus.update-plan",
//   "product": "xenon", "component": "launcher",
//   "fromVersion": "1.1.0" | null, "toVersion": "1.2.0",
//   "releaseId": "<uuid>", "targetPath": "launcher/1.2.0/<file>",
//   "package": { "path": "<absolute path>", "length": 123, "sha256": "<hex>" },
//   "mandatory": false, "security": false, "selfUpdate": true,
//   "metadata": { "rootVersion": 2, "targetsVersion": 7 },
//   "createdAt": "2026-11-26T12:00:00Z"
// }
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <nlohmann/json.hpp>
#include "nexus/time.hpp"
#include "nexus/update_client.hpp"

namespace nexus {

struct UpdatePlan {
  std::string product;
  std::string component;
  std::optional<std::string> from_version;
  std::string to_version;
  std::string release_id;
  std::string target_path;
  std::filesystem::path package_path;
  std::uint64_t length = 0;
  std::string sha256;
  bool mandatory = false;
  bool security = false;
  bool self_update = false; ///< True when the component is the running executable.
  long long root_version = 0;
  long long targets_version = 0;
  UnixSeconds created_at = 0;

  nlohmann::json to_json() const;
  /// Strict parse; throws Error(malformed).
  static UpdatePlan from_json(const nlohmann::json &document);
};

UpdatePlan make_update_plan(const std::string &product, const VerifiedOffer &offer,
                            const DownloadResult &download,
                            const std::optional<std::string> &installed_version,
                            bool self_update, const TufClient &tuf, UnixSeconds now);

/// Atomic write (temp + fsync + rename).
void write_update_plan(const std::filesystem::path &path, const UpdatePlan &plan);
/// Reads (max 64 KiB) and parses a plan.
UpdatePlan read_update_plan(const std::filesystem::path &path);

/// Re-hashes the staged package and checks length + sha256 against the plan.
/// The updater calls this immediately before installing (the file may have
/// been modified between the launcher's verification and the hand-off).
void verify_staged_package(const UpdatePlan &plan);

} // namespace nexus
