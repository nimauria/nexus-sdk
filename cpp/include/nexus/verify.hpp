#pragma once
// Official build verification: the C++ counterpart of typescript/client/src/
// verify.ts (evaluateInstallation, installedTree) used by
// NexusClient::verify_installation. Same rules, checked against the shared
// interop vectors (fixtures/interop/verification/cases.json).
//
// Installed files (or a given file) are hashed and compared with the signed
// TUF targets the client has verified. `official` means the bytes, or the
// installed tree of a tar.gz package, are exactly those of a target in the
// current signed metadata. No new trust path: the targets come from the same
// TUF workflow that gates updates.
//
// This is NOT DRM and not tamper-proofing. A modified binary can skip or fake
// this check. It detects accidental corruption and third-party repackaging,
// and lets a genuine, unmodified client show that it is genuine.
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include "nexus/lockdown.hpp"
#include "nexus/time.hpp"
#include "nexus/tuf.hpp"
#include "nexus/update_client.hpp"

namespace nexus {

/// Overall result (worst of all inputs: revoked > modified > unknown > official).
enum class VerificationStatus { official, modified, unknown, revoked };
/// Per file: the overall values plus `missing` / `added` (directory checks with a baseline).
enum class FileStatus { official, modified, unknown, revoked, missing, added };

const char *to_string(VerificationStatus status) noexcept;
const char *to_string(FileStatus status) noexcept;

struct FileVerification {
  enum class Source { file, tree };
  Source source = Source::file;
  /// The path given (files) or the path under the directory with path_prefix (tree), `/`-separated.
  std::string path;
  std::optional<std::uint64_t> length; ///< nullopt for `missing`.
  std::string sha256;                  ///< Empty for `missing`.
  FileStatus status = FileStatus::unknown;
  std::string target_path; ///< The signed target matched (or expected); empty when none.
  std::string reason;
};

struct TreeVerification {
  std::string directory;
  VerificationStatus status = VerificationStatus::unknown;
  std::string expected; ///< Signed tree digest of the expected or matched package; empty when none.
  std::string actual;
  std::size_t files = 0;
  /// "authenticated" (the baseline's tree digest equals the signed one), "rejected" or "none".
  std::string baseline = "none";
};

struct MatchedRelease {
  std::string component;
  std::string version;
  std::string target_path;
  Platform platform;
};

struct InstallationVerification {
  VerificationStatus status = VerificationStatus::unknown;
  std::string reason;
  UnixSeconds checked_at = 0;
  long long targets_version = 0;
  UnixSeconds expires = 0;
  bool refreshed = false; ///< Metadata refreshed from Nexus for this check (false: offline).
  bool expired = false;   ///< The metadata used is past its expiry (never `official` then).
  std::optional<MatchedRelease> release;
  std::optional<TreeVerification> tree;
  std::vector<FileVerification> files;
  /// Revocation lookup (GET /api/distribution/v1/verify/{sha256}): "checked" (Nexus
  /// answered; it reports revocations only for products with public verification
  /// on), "unavailable" (Nexus did not answer) or "skipped" (offline, disabled, or
  /// nothing to look up).
  std::string revocation = "skipped";
};

struct InstalledFile {
  std::string path; ///< Relative, `/`-separated, with the prefix.
  std::string sha256;
  std::uint64_t length = 0;
};

struct InstalledTree {
  std::vector<InstalledFile> files;
  std::string tree_digest;
};

/// Hashes every regular file under `directory` (symbolic links and special files are
/// neither followed nor included); paths relative to it with `/` separators and
/// `path_prefix` prepended: the input of tree_digest(). Throws Error(io_error).
InstalledTree installed_tree(const std::filesystem::path &directory,
                             const std::string &path_prefix = "");

struct VerifyInstallationOptions {
  /// Individual files (installers, single-file binaries), compared by length and SHA-256.
  std::vector<std::filesystem::path> files;
  /// An installed tar.gz package (the program directory), compared with the signed treeDigest.
  std::optional<std::filesystem::path> directory;
  /// Prefix for paths under `directory` so they match the archive members (e.g. "xenon-1.0.0/").
  std::string path_prefix;
  /// For `directory`: a file list (installed_tree().files recorded after a verified install).
  /// Used only when its tree digest equals the signed one; then changed files are named.
  std::optional<std::vector<TreeFile>> baseline;
  /// Expected release (empty = any). With both component and version, a mismatch is
  /// `modified` instead of `unknown`.
  std::string component;
  std::string version;
  std::optional<Platform> platform;
  /// Use the last verified metadata without contacting Nexus (no refresh, no lookup).
  bool offline = false;
  /// Ask Nexus whether non-official hashes belong to a revoked or withdrawn release.
  /// Can only turn a result into `revoked`, never into `official`.
  bool check_revocation = true;
};

/// A release Nexus reported as revoked or withdrawn, for the hash that was looked up.
struct RevokedHash {
  std::string component;
  std::string version;
  std::string target_path;
  bool withdrawn = false; ///< false: revoked.
};

struct HashedFile {
  std::string path;
  std::uint64_t length = 0;
  std::string sha256;
};

struct EvaluationInput {
  std::vector<HashedFile> files; ///< Hashed `files`, in order.
  std::optional<std::string> directory;
  std::optional<InstalledTree> tree; ///< The hashed installed tree of `directory`.
};

/// The verification rules (pure; see verify.ts evaluateInstallation).
InstallationVerification evaluate_installation(const std::vector<TargetFile> &targets,
                                               long long targets_version, UnixSeconds expires,
                                               const EvaluationInput &input,
                                               const VerifyInstallationOptions &options,
                                               UnixSeconds now, bool refreshed,
                                               const std::map<std::string, RevokedHash> &revoked = {},
                                               const std::string &revocation = "skipped");

/// Hashes worth a revocation lookup: non-official files and a non-official tree's digest.
std::vector<std::string> revocation_lookups(const InstallationVerification &result);

} // namespace nexus
