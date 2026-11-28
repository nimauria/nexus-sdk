// Official build verification (see include/nexus/verify.hpp).
#include "nexus/verify.hpp"
#include <algorithm>
#include <cctype>
#include <set>
#include <system_error>
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"

namespace nexus {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t max_tree_files = 200000;

template <class S> std::string utf8(const S &text) { return std::string(text.begin(), text.end()); }

struct ReleaseTarget {
  const TargetFile *target = nullptr;
  std::string filename;
  std::string component;
  std::string version;
  Platform platform;
  std::string tree_digest;
};

std::vector<ReleaseTarget> release_targets(const std::vector<TargetFile> &targets) {
  std::vector<ReleaseTarget> out;
  for (const auto &t : targets) {
    const auto info = t.nexus();
    if (!info || info->release_id.empty())
      continue; // reserved nexus/* documents carry no release
    ReleaseTarget r;
    r.target = &t;
    const auto slash = t.path.find_last_of('/');
    r.filename = slash == std::string::npos ? t.path : t.path.substr(slash + 1);
    r.component = info->component;
    r.version = info->version;
    r.platform = {info->os, info->arch};
    const auto &n = t.custom.at("nexus");
    if (n.contains("treeDigest") && n.at("treeDigest").is_string())
      r.tree_digest = n.at("treeDigest").get<std::string>();
    out.push_back(std::move(r));
  }
  std::sort(out.begin(), out.end(), [](const ReleaseTarget &a, const ReleaseTarget &b) {
    return a.target->path < b.target->path;
  });
  return out;
}

bool matches_expected(const ReleaseTarget &t, const VerifyInstallationOptions &o) {
  if (!o.component.empty() && t.component != o.component)
    return false;
  if (!o.version.empty() && t.version != o.version)
    return false;
  if (o.platform && !t.platform.os.empty() &&
      (t.platform.os != o.platform->os || t.platform.arch != o.platform->arch))
    return false;
  return true;
}

/// Last path segment for `/` and `\` alike (the same on every OS).
std::string file_name(const std::string &path) {
  const auto at = path.find_last_of("/\\");
  return at == std::string::npos ? path : path.substr(at + 1);
}

int rank(VerificationStatus s) noexcept {
  switch (s) {
  case VerificationStatus::official:
    return 0;
  case VerificationStatus::unknown:
    return 1;
  case VerificationStatus::modified:
    return 2;
  case VerificationStatus::revoked:
    return 3;
  }
  return 1;
}

VerificationStatus as_overall(FileStatus s) noexcept {
  switch (s) {
  case FileStatus::official:
    return VerificationStatus::official;
  case FileStatus::revoked:
    return VerificationStatus::revoked;
  case FileStatus::unknown:
    return VerificationStatus::unknown;
  case FileStatus::modified:
  case FileStatus::missing:
  case FileStatus::added:
    return VerificationStatus::modified;
  }
  return VerificationStatus::unknown;
}

FileStatus as_file(VerificationStatus s) noexcept {
  switch (s) {
  case VerificationStatus::official:
    return FileStatus::official;
  case VerificationStatus::modified:
    return FileStatus::modified;
  case VerificationStatus::revoked:
    return FileStatus::revoked;
  case VerificationStatus::unknown:
    return FileStatus::unknown;
  }
  return FileStatus::unknown;
}

std::string revoked_reason(const RevokedHash &r) {
  return "Nexus reports " + r.component + " " + r.version + " as " +
         (r.withdrawn ? "withdrawn" : "revoked") + ".";
}

std::vector<FileVerification> diff_tree(const std::vector<InstalledFile> &actual,
                                        const std::vector<TreeFile> &baseline) {
  std::map<std::string, std::string> expected;
  for (const auto &f : baseline) {
    auto hash = f.sha256;
    std::transform(hash.begin(), hash.end(), hash.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    expected[f.path] = hash;
  }
  std::set<std::string> seen;
  std::vector<FileVerification> out;
  for (const auto &f : actual) {
    seen.insert(f.path);
    FileVerification v;
    v.source = FileVerification::Source::tree;
    v.path = f.path;
    v.length = f.length;
    v.sha256 = f.sha256;
    const auto it = expected.find(f.path);
    if (it == expected.end()) {
      v.status = FileStatus::added;
      v.reason = "Not part of the signed package.";
    } else if (it->second == f.sha256) {
      v.status = FileStatus::official;
      v.reason = "Matches the signed package.";
    } else {
      v.status = FileStatus::modified;
      v.reason = "Differs from the signed package (expected sha256 " + it->second + ").";
    }
    out.push_back(std::move(v));
  }
  for (const auto &[path, hash] : expected) {
    if (seen.count(path))
      continue;
    FileVerification v;
    v.source = FileVerification::Source::tree;
    v.path = path;
    v.status = FileStatus::missing;
    v.reason = "Part of the signed package but missing.";
    out.push_back(std::move(v));
  }
  return out;
}

std::vector<TreeFile> as_tree_files(const std::vector<InstalledFile> &files) {
  std::vector<TreeFile> out;
  out.reserve(files.size());
  for (const auto &f : files)
    out.push_back({f.path, f.sha256});
  return out;
}

} // namespace

const char *to_string(VerificationStatus status) noexcept {
  switch (status) {
  case VerificationStatus::official:
    return "official";
  case VerificationStatus::modified:
    return "modified";
  case VerificationStatus::unknown:
    return "unknown";
  case VerificationStatus::revoked:
    return "revoked";
  }
  return "unknown";
}

const char *to_string(FileStatus status) noexcept {
  switch (status) {
  case FileStatus::official:
    return "official";
  case FileStatus::modified:
    return "modified";
  case FileStatus::unknown:
    return "unknown";
  case FileStatus::revoked:
    return "revoked";
  case FileStatus::missing:
    return "missing";
  case FileStatus::added:
    return "added";
  }
  return "unknown";
}

InstalledTree installed_tree(const fs::path &directory, const std::string &path_prefix) {
  std::error_code ec;
  if (!fs::is_directory(fs::symlink_status(directory, ec)))
    throw Error(ErrorCode::io_error, utf8(directory.u8string()) + " is not a directory.");
  InstalledTree tree;
  fs::recursive_directory_iterator it(directory, fs::directory_options::none, ec);
  if (ec)
    throw Error(ErrorCode::io_error, "Cannot list " + utf8(directory.u8string()) + ": " + ec.message());
  for (const fs::recursive_directory_iterator end; it != end; it.increment(ec)) {
    if (ec)
      throw Error(ErrorCode::io_error, "Cannot list " + utf8(directory.u8string()) + ": " + ec.message());
    const auto status = it->symlink_status(ec);
    if (ec || !fs::is_regular_file(status))
      continue; // directories are descended into; links and special files are skipped
    if (tree.files.size() >= max_tree_files)
      throw Error(ErrorCode::too_large, "More than " + std::to_string(max_tree_files) +
                                            " files under " + utf8(directory.u8string()) + ".");
    const auto digest = hash_file(it->path());
    tree.files.push_back(
        {path_prefix + utf8(it->path().lexically_relative(directory).generic_u8string()),
         digest.sha256, digest.length});
  }
  std::sort(tree.files.begin(), tree.files.end(),
            [](const InstalledFile &a, const InstalledFile &b) { return a.path < b.path; });
  tree.tree_digest = tree_digest(as_tree_files(tree.files));
  return tree;
}

InstallationVerification evaluate_installation(const std::vector<TargetFile> &targets,
                                               long long targets_version, UnixSeconds expires,
                                               const EvaluationInput &input,
                                               const VerifyInstallationOptions &options,
                                               UnixSeconds now, bool refreshed,
                                               const std::map<std::string, RevokedHash> &revoked,
                                               const std::string &revocation) {
  const auto signed_targets = release_targets(targets);
  std::vector<const ReleaseTarget *> candidates;
  for (const auto &t : signed_targets)
    if (matches_expected(t, options))
      candidates.push_back(&t);
  const bool expect_release = !options.component.empty() && !options.version.empty();

  InstallationVerification result;
  for (const auto &file : input.files) {
    FileVerification v;
    v.source = FileVerification::Source::file;
    v.path = file.path;
    v.length = file.length;
    v.sha256 = file.sha256;
    const auto hit = std::find_if(candidates.begin(), candidates.end(), [&](const ReleaseTarget *t) {
      return t->target->length == file.length && t->target->sha256 == file.sha256;
    });
    const auto gone = revoked.find(file.sha256);
    if (hit != candidates.end()) {
      v.status = FileStatus::official;
      v.target_path = (*hit)->target->path;
      v.reason = "Identical to the signed target " + v.target_path + ".";
    } else if (gone != revoked.end()) {
      v.status = FileStatus::revoked;
      v.target_path = gone->second.target_path;
      v.reason = revoked_reason(gone->second);
    } else {
      const auto name = file_name(file.path);
      const auto expected =
          expect_release ? std::find_if(candidates.begin(), candidates.end(),
                                        [&](const ReleaseTarget *t) { return t->filename == name; })
                         : candidates.end();
      if (expected != candidates.end()) {
        v.status = FileStatus::modified;
        v.target_path = (*expected)->target->path;
        v.reason = "Differs from the signed target " + v.target_path + " (" +
                   std::to_string((*expected)->target->length) + " bytes, sha256 " +
                   (*expected)->target->sha256 + ").";
      } else {
        v.status = FileStatus::unknown;
        v.reason = "Not a file of any release in the signed metadata.";
      }
    }
    result.files.push_back(std::move(v));
  }

  const ReleaseTarget *tree_target = nullptr;
  if (input.tree) {
    const auto &installed = *input.tree;
    std::vector<const ReleaseTarget *> packages;
    for (const auto *t : candidates)
      if (!t->tree_digest.empty())
        packages.push_back(t);
    const auto hit = std::find_if(packages.begin(), packages.end(), [&](const ReleaseTarget *t) {
      return t->tree_digest == installed.tree_digest;
    });
    const ReleaseTarget *matched = hit != packages.end() ? *hit : nullptr;
    tree_target = matched ? matched : (expect_release && !packages.empty() ? packages.front() : nullptr);
    TreeVerification tree;
    tree.directory = input.directory.value_or(std::string());
    tree.expected = tree_target ? tree_target->tree_digest : std::string();
    tree.actual = installed.tree_digest;
    tree.files = installed.files.size();
    tree.baseline = !options.baseline ? "none"
                    : tree_target && tree_digest(*options.baseline) == tree_target->tree_digest
                        ? "authenticated"
                        : "rejected";
    const auto gone = matched ? revoked.end() : revoked.find(installed.tree_digest);
    tree.status = matched                  ? VerificationStatus::official
                  : gone != revoked.end()  ? VerificationStatus::revoked
                  : tree_target            ? VerificationStatus::modified
                                           : VerificationStatus::unknown;
    if (tree.status == VerificationStatus::modified && tree.baseline == "authenticated") {
      for (auto &v : diff_tree(installed.files, *options.baseline))
        result.files.push_back(std::move(v));
    } else {
      for (const auto &f : installed.files) {
        FileVerification v;
        v.source = FileVerification::Source::tree;
        v.path = f.path;
        v.length = f.length;
        v.sha256 = f.sha256;
        v.status = tree.status == VerificationStatus::modified ? FileStatus::unknown
                                                               : as_file(tree.status);
        if (tree.status == VerificationStatus::official) {
          v.target_path = matched->target->path;
          v.reason = "Part of the signed package " + v.target_path + ".";
        } else if (tree.status == VerificationStatus::revoked) {
          v.target_path = gone->second.target_path;
          v.reason = revoked_reason(gone->second);
        } else if (tree.status == VerificationStatus::modified) {
          v.reason = "The installed tree differs from the signed tree digest; without an "
                     "authenticated baseline the changed files cannot be identified.";
        } else {
          v.reason = "No signed package has this installed tree.";
        }
        result.files.push_back(std::move(v));
      }
    }
    result.tree = std::move(tree);
  }

  auto status = VerificationStatus::official;
  const auto consider = [&](VerificationStatus s) {
    if (rank(s) > rank(status))
      status = s;
  };
  for (const auto &f : result.files)
    if (f.source == FileVerification::Source::file)
      consider(as_overall(f.status));
  if (result.tree)
    consider(result.tree->status);
  result.expired = now >= expires;
  switch (status) {
  case VerificationStatus::official:
    result.reason = "Every file matches the signed metadata.";
    break;
  case VerificationStatus::revoked:
    result.reason = "The files belong to a release Nexus has revoked or withdrawn.";
    break;
  case VerificationStatus::modified:
    result.reason = "The files differ from the signed release.";
    break;
  case VerificationStatus::unknown:
    result.reason = "The files do not match any release in the signed metadata.";
    break;
  }
  if (result.expired && status == VerificationStatus::official) {
    status = VerificationStatus::unknown;
    result.reason = "The files match the last verified metadata, but it has expired: verify "
                    "online to confirm.";
  }
  result.status = status;

  const ReleaseTarget *release = tree_target;
  if (!release)
    for (const auto &t : signed_targets)
      if (std::any_of(result.files.begin(), result.files.end(),
                      [&](const FileVerification &f) { return f.target_path == t.target->path; })) {
        release = &t;
        break;
      }
  if (release)
    result.release = MatchedRelease{release->component, release->version, release->target->path,
                                    release->platform};
  result.checked_at = now;
  result.targets_version = targets_version;
  result.expires = expires;
  result.refreshed = refreshed;
  result.revocation = revocation;
  return result;
}

std::vector<std::string> revocation_lookups(const InstallationVerification &result) {
  std::vector<std::string> hashes;
  const auto add = [&](const std::string &hash) {
    if (!hash.empty() && std::find(hashes.begin(), hashes.end(), hash) == hashes.end())
      hashes.push_back(hash);
  };
  if (result.tree && result.tree->status != VerificationStatus::official)
    add(result.tree->actual);
  for (const auto &f : result.files)
    if (f.source == FileVerification::Source::file && f.status != FileStatus::official)
      add(f.sha256);
  return hashes;
}

} // namespace nexus
