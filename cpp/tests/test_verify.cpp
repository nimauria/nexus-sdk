// Official build verification: evaluate_installation against the shared interop
// vectors (verification/cases.json, produced and checked by the TypeScript
// reference), installed_tree, and NexusClient::verify_installation against the
// in-memory Nexus (free product, no registration).
#include "fake_nexus.hpp"
#include <fstream>

using namespace nexus;
using nlohmann::json;

namespace {

void write_text(const std::filesystem::path &path, const std::string &text) {
  std::filesystem::create_directories(path.parent_path());
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out << text;
}

VerifyInstallationOptions files_only(const std::filesystem::path &path) {
  VerifyInstallationOptions options;
  options.files = {path};
  return options;
}

json result_view(const InstallationVerification &r) {
  json files = json::array();
  for (const auto &f : r.files)
    files.push_back({{"source", f.source == FileVerification::Source::file ? "file" : "tree"},
                     {"path", f.path},
                     {"status", to_string(f.status)},
                     {"targetPath", f.target_path.empty() ? json(nullptr) : json(f.target_path)}});
  return {{"status", to_string(r.status)},
          {"release", r.release ? json(r.release->target_path) : json(nullptr)},
          {"tree", r.tree ? json{{"status", to_string(r.tree->status)}, {"baseline", r.tree->baseline}}
                          : json(nullptr)},
          {"files", files}};
}

struct Env {
  test::FakeNexus fake;
  test::RecordingStore store;
  test::TempDir dir;
  test::FakeNexus::Release setup, package;
  std::string package_tree;
  std::filesystem::path install;

  Env() {
    fake.licensed = false;
    setup = fake.publish_release("setup", "1.0.0", "xenon setup 1.0.0");
    install = dir.path / "install";
    write_text(install / "xenon", "launcher binary 1.0.0");
    write_text(install / "lib" / "core.so", "core library");
    package_tree = installed_tree(install, "launcher-1.0.0/").tree_digest;
    package = fake.publish_release("launcher", "1.0.0", "launcher archive", package_tree);
  }
  std::unique_ptr<NexusClient> make() {
    NexusClientOptions o;
    o.transport = &fake;
    o.store = &store;
    o.base_url = fake.base;
    o.product = fake.product;
    o.bootstrap_root = fake.bootstrap_root();
    o.now = fake.clock.fn();
    return std::make_unique<NexusClient>(std::move(o));
  }
  std::filesystem::path file(const std::string &name, const std::string &content) {
    const auto path = dir.path / "files" / name;
    write_text(path, content);
    return path;
  }
};

} // namespace

TEST_CASE(verification_interop_vectors) {
  const auto vectors = test::fixture_json(test::manifest().at("verification").get<std::string>());
  const auto &signed_part = vectors.at("targets");
  std::vector<TargetFile> targets;
  for (const auto &[path, entry] : signed_part.at("targets").items())
    targets.push_back(parse_target(path, entry));
  const auto expires = *parse_utc(signed_part.at("expires").get<std::string>());
  const auto prefix = vectors.at("pathPrefix").get<std::string>();
  int count = 0;
  for (const auto &c : vectors.at("cases")) {
    EvaluationInput input;
    if (c.contains("files"))
      for (const auto &f : c.at("files")) {
        const auto content = f.at("content").get<std::string>();
        input.files.push_back({f.at("path").get<std::string>(), content.size(), sha256_hex(content)});
      }
    VerifyInstallationOptions options;
    if (c.contains("tree")) {
      InstalledTree tree;
      std::vector<TreeFile> listing;
      for (const auto &entry : c.at("tree")) {
        const auto content = entry.at(1).get<std::string>();
        tree.files.push_back({prefix + entry.at(0).get<std::string>(), sha256_hex(content), content.size()});
        listing.push_back({tree.files.back().path, tree.files.back().sha256});
      }
      tree.tree_digest = tree_digest(listing);
      input.directory = "install";
      input.tree = tree;
      options.path_prefix = prefix;
    }
    const auto o = c.value("options", json::object());
    options.component = o.value("component", std::string());
    options.version = o.value("version", std::string());
    if (o.contains("platform"))
      options.platform = Platform{o.at("platform").at("os").get<std::string>(),
                                  o.at("platform").at("arch").get<std::string>()};
    if (o.contains("baseline")) {
      std::vector<TreeFile> baseline;
      for (const auto &b : o.at("baseline"))
        baseline.push_back({b.at("path").get<std::string>(), b.at("sha256").get<std::string>()});
      options.baseline = baseline;
    }
    std::map<std::string, RevokedHash> revoked;
    if (c.contains("revoked"))
      for (const auto &r : c.at("revoked"))
        revoked[r.at("sha256").get<std::string>()] = {
            r.at("component").get<std::string>(), r.at("version").get<std::string>(),
            r.at("targetPath").is_null() ? std::string() : r.at("targetPath").get<std::string>(),
            r.at("releaseStatus").get<std::string>() == "withdrawn"};
    const auto now = *parse_utc(c.value("now", vectors.at("now").get<std::string>()));
    const auto result = evaluate_installation(targets, signed_part.at("version").get<long long>(),
                                              expires, input, options, now, true, revoked);
    const auto actual = result_view(result);
    if (actual != c.at("expected"))
      throw test::Failure("verification case " + c.at("name").get<std::string>() + ": expected " +
                          c.at("expected").dump() + ", got " + actual.dump());
    ++count;
  }
  CHECK(count >= 10);
}

TEST_CASE(verification_installed_tree_skips_links_and_sorts) {
  test::TempDir dir;
  write_text(dir.path / "b.txt", "b");
  write_text(dir.path / "a" / "z.txt", "z");
  const auto tree = installed_tree(dir.path, "pkg/");
  CHECK_EQ(tree.files.size(), std::size_t{2});
  CHECK_EQ(tree.files[0].path, std::string("pkg/a/z.txt"));
  CHECK_EQ(tree.files[1].path, std::string("pkg/b.txt"));
  CHECK_EQ(tree.tree_digest,
           tree_digest({{"pkg/b.txt", sha256_hex("b")}, {"pkg/a/z.txt", sha256_hex("z")}}));
  CHECK_ERROR(ErrorCode::io_error, installed_tree(dir.path / "missing"));
}

TEST_CASE(verification_client_official_modified_unknown) {
  Env env;
  auto client = env.make();
  // A free product: no registration, no licence.
  auto genuine = client->verify_installation(files_only(env.file("setup-1.0.0.tar.gz", "xenon setup 1.0.0")));
  CHECK(genuine.status == VerificationStatus::official);
  CHECK(genuine.refreshed);
  CHECK_EQ(genuine.revocation, std::string("skipped"));
  CHECK_EQ(genuine.files.at(0).target_path, env.setup.path);
  CHECK_EQ(genuine.release->target_path, env.setup.path);

  VerifyInstallationOptions repacked;
  repacked.files = {env.file("mirror/setup-1.0.0.tar.gz", "xenon setup 1.0.0 + adware")};
  repacked.component = "setup";
  repacked.version = "1.0.0";
  auto modified = client->verify_installation(repacked);
  CHECK(modified.status == VerificationStatus::modified);
  CHECK(modified.files.at(0).status == FileStatus::modified);
  CHECK_EQ(modified.revocation, std::string("checked"));

  VerifyInstallationOptions tree;
  tree.directory = env.install;
  tree.path_prefix = "launcher-1.0.0/";
  tree.component = "launcher";
  tree.version = "1.0.0";
  auto official_tree = client->verify_installation(tree);
  CHECK(official_tree.status == VerificationStatus::official);
  CHECK_EQ(official_tree.tree->actual, env.package_tree);

  const auto baseline = installed_tree(env.install, "launcher-1.0.0/");
  write_text(env.install / "lib" / "core.so", "patched");
  tree.baseline = std::vector<TreeFile>{};
  for (const auto &f : baseline.files)
    tree.baseline->push_back({f.path, f.sha256});
  auto changed = client->verify_installation(tree);
  CHECK(changed.status == VerificationStatus::modified);
  CHECK_EQ(changed.tree->baseline, std::string("authenticated"));
  CHECK(changed.files.at(0).status == FileStatus::modified); // launcher-1.0.0/lib/core.so
  CHECK(changed.files.at(1).status == FileStatus::official); // launcher-1.0.0/xenon

  CHECK_ERROR(ErrorCode::invalid_argument, client->verify_installation({}));
}

TEST_CASE(verification_client_revoked_and_offline) {
  Env env;
  auto client = env.make();
  const auto path = env.file("setup-1.0.0.tar.gz", "xenon setup 1.0.0");
  CHECK(client->verify_installation(files_only(path)).status == VerificationStatus::official);
  env.fake.revoke_release(env.setup, true);
  auto revoked = client->verify_installation(files_only(path));
  CHECK(revoked.status == VerificationStatus::revoked);
  CHECK_EQ(revoked.revocation, std::string("checked"));
  CHECK(revoked.files.at(0).reason.find("withdrawn") != std::string::npos);
  CHECK(env.fake.count("?product=" + env.fake.product) >= 1);

  env.fake.public_verification = false;
  CHECK(client->verify_installation(files_only(path)).status == VerificationStatus::unknown);
  env.fake.public_verification = true;
  env.fake.verify_unavailable = true;
  auto unavailable = client->verify_installation(files_only(path));
  CHECK(unavailable.status == VerificationStatus::unknown);
  CHECK_EQ(unavailable.revocation, std::string("unavailable"));

  // Offline: the last verified metadata, no network; expired metadata is never official.
  const auto genuine = env.file("launcher-1.0.0.tar.gz", "launcher archive");
  VerifyInstallationOptions offline;
  offline.files = {genuine};
  offline.offline = true;
  const auto before = env.fake.requests.size();
  auto cached = client->verify_installation(offline);
  CHECK(cached.status == VerificationStatus::official);
  CHECK(!cached.refreshed);
  CHECK_EQ(env.fake.requests.size(), before);
  env.fake.clock.value += 400 * 86400;
  auto stale = client->verify_installation(offline);
  CHECK(stale.expired);
  CHECK(stale.status == VerificationStatus::unknown);
  CHECK(stale.files.at(0).status == FileStatus::official);
}
