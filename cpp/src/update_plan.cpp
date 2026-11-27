#include "nexus/update_plan.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include "nexus/io.hpp"

namespace nexus {

using nlohmann::json;

namespace {
constexpr const char *plan_kind = "nexus.update-plan";

[[noreturn]] void bad(const std::string &what) {
  throw Error(ErrorCode::malformed, "Invalid update plan: " + what);
}

std::string str(const json &doc, const char *key) {
  if (!doc.contains(key) || !doc.at(key).is_string() || doc.at(key).get<std::string>().empty())
    bad(std::string("\"") + key + "\" must be a non-empty string");
  return doc.at(key).get<std::string>();
}

bool boolean(const json &doc, const char *key) {
  if (!doc.contains(key) || !doc.at(key).is_boolean())
    bad(std::string("\"") + key + "\" must be a boolean");
  return doc.at(key).get<bool>();
}

long long integer(const json &doc, const char *key) {
  if (!doc.contains(key) || !is_safe_integer(doc.at(key)) || doc.at(key).get<long long>() < 0)
    bad(std::string("\"") + key + "\" must be a non-negative integer");
  return doc.at(key).get<long long>();
}
} // namespace

json UpdatePlan::to_json() const {
  return {
      {"format", 1},
      {"kind", plan_kind},
      {"product", product},
      {"component", component},
      {"fromVersion", from_version ? json(*from_version) : json(nullptr)},
      {"toVersion", to_version},
      {"releaseId", release_id},
      {"targetPath", target_path},
      {"package",
       {{"path", package_path.u8string()}, {"length", length}, {"sha256", sha256}}},
      {"mandatory", mandatory},
      {"security", security},
      {"selfUpdate", self_update},
      {"metadata", {{"rootVersion", root_version}, {"targetsVersion", targets_version}}},
      {"createdAt", format_utc(created_at)},
  };
}

UpdatePlan UpdatePlan::from_json(const json &doc) {
  if (!doc.is_object())
    bad("not an object");
  if (integer(doc, "format") != 1 || str(doc, "kind") != plan_kind)
    bad("unsupported format");
  UpdatePlan plan;
  plan.product = str(doc, "product");
  plan.component = str(doc, "component");
  if (!doc.contains("fromVersion"))
    bad("\"fromVersion\" is required (string or null)");
  if (doc.at("fromVersion").is_string())
    plan.from_version = doc.at("fromVersion").get<std::string>();
  else if (!doc.at("fromVersion").is_null())
    bad("\"fromVersion\" must be a string or null");
  plan.to_version = str(doc, "toVersion");
  plan.release_id = str(doc, "releaseId");
  plan.target_path = str(doc, "targetPath");
  if (!doc.contains("package") || !doc.at("package").is_object())
    bad("\"package\" must be an object");
  const auto &package = doc.at("package");
  plan.package_path = std::filesystem::u8path(str(package, "path"));
  if (!plan.package_path.is_absolute())
    bad("package path must be absolute");
  plan.length = static_cast<std::uint64_t>(integer(package, "length"));
  plan.sha256 = str(package, "sha256");
  if (!is_lower_hex(plan.sha256, 64))
    bad("package sha256 must be 64 lowercase hex digits");
  plan.mandatory = boolean(doc, "mandatory");
  plan.security = boolean(doc, "security");
  plan.self_update = boolean(doc, "selfUpdate");
  if (!doc.contains("metadata") || !doc.at("metadata").is_object())
    bad("\"metadata\" must be an object");
  plan.root_version = integer(doc.at("metadata"), "rootVersion");
  plan.targets_version = integer(doc.at("metadata"), "targetsVersion");
  const auto created = parse_utc(str(doc, "createdAt"));
  if (!created)
    bad("\"createdAt\" is not a UTC timestamp");
  plan.created_at = *created;
  return plan;
}

UpdatePlan make_update_plan(const std::string &product, const VerifiedOffer &offer,
                            const DownloadResult &download,
                            const std::optional<std::string> &installed_version,
                            bool self_update, const TufClient &tuf, UnixSeconds now) {
  // Never describe a package that does not match its signed target.
  verify_target(offer.target, FileDigest{download.length, download.sha256});
  UpdatePlan plan;
  plan.product = product;
  plan.component = offer.release.component;
  plan.from_version = installed_version;
  plan.to_version = offer.release.version;
  plan.release_id = offer.release.release_id;
  plan.target_path = offer.target.path;
  plan.package_path = std::filesystem::absolute(download.path).lexically_normal();
  plan.length = download.length;
  plan.sha256 = download.sha256;
  plan.mandatory = offer.release.mandatory;
  plan.security = offer.release.security;
  plan.self_update = self_update;
  plan.root_version = tuf.root_version();
  plan.targets_version = tuf.targets_version();
  plan.created_at = now;
  return plan;
}

void write_update_plan(const std::filesystem::path &path, const UpdatePlan &plan) {
  write_file_atomic(path, plan.to_json().dump(2) + "\n");
}

UpdatePlan read_update_plan(const std::filesystem::path &path) {
  const auto bytes = read_file(path, 64 * 1024);
  if (!bytes)
    throw Error(ErrorCode::not_found, "Update plan not found: " + path.u8string());
  json doc;
  try {
    doc = json::parse(*bytes);
  } catch (const std::exception &) {
    bad("not valid JSON");
  }
  return UpdatePlan::from_json(doc);
}

void verify_staged_package(const UpdatePlan &plan) {
  TargetFile expected;
  expected.path = plan.target_path;
  expected.length = plan.length;
  expected.sha256 = plan.sha256;
  verify_target(expected, hash_file(plan.package_path));
}

} // namespace nexus
