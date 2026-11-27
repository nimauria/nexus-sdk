#include "nexus/update_client.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include "nexus/version.hpp"
#include "http_util.hpp"
#include <algorithm>
#include <fstream>

namespace nexus {

using nlohmann::json;
namespace fs = std::filesystem;

namespace {

[[noreturn]] void malformed(const std::string &what) {
  throw Error(ErrorCode::malformed, "Malformed update-check response: " + what);
}

const json &field(const json &object, const char *key) {
  if (!object.is_object() || !object.contains(key))
    malformed(std::string("missing \"") + key + "\"");
  return object.at(key);
}

std::string get_string(const json &object, const char *key) {
  const auto &value = field(object, key);
  if (!value.is_string())
    malformed(std::string("\"") + key + "\" must be a string");
  return value.get<std::string>();
}

bool get_bool(const json &object, const char *key) {
  const auto &value = field(object, key);
  if (!value.is_boolean())
    malformed(std::string("\"") + key + "\" must be a boolean");
  return value.get<bool>();
}

long long get_int(const json &object, const char *key) {
  const auto &value = field(object, key);
  if (!is_safe_integer(value))
    malformed(std::string("\"") + key + "\" must be an integer");
  return value.get<long long>();
}

Platform parse_platform(const json &value) {
  if (!value.is_object())
    malformed("platform must be an object");
  return {get_string(value, "os"), get_string(value, "arch")};
}

ReleaseOffer parse_release(const json &value) {
  if (!value.is_object())
    malformed("release must be an object");
  ReleaseOffer offer;
  offer.release_id = get_string(value, "releaseId");
  offer.component = get_string(value, "component");
  offer.version = get_string(value, "version");
  offer.published_at = get_string(value, "publishedAt");
  offer.security = get_bool(value, "security");
  offer.mandatory = get_bool(value, "mandatory");
  offer.title = get_string(value, "title");
  offer.notes = get_string(value, "notes");
  offer.known_issues = get_string(value, "knownIssues");
  offer.install_notes = get_string(value, "installNotes");
  offer.rollback_notes = get_string(value, "rollbackNotes");
  const auto &artifact = field(value, "artifact");
  if (!artifact.is_object())
    malformed("artifact must be an object");
  offer.artifact.target_path = get_string(artifact, "targetPath");
  offer.artifact.filename = get_string(artifact, "filename");
  const auto length = get_int(artifact, "length");
  if (length < 0)
    malformed("artifact length must be non-negative");
  offer.artifact.length = static_cast<std::uint64_t>(length);
  offer.artifact.sha256 = get_string(artifact, "sha256");
  if (!is_lower_hex(offer.artifact.sha256, 64))
    malformed("artifact sha256 must be 64 lowercase hex digits");
  offer.artifact.url = get_string(artifact, "url");
  offer.artifact.platform = parse_platform(field(artifact, "platform"));
  offer.artifact.media_type = get_string(artifact, "mediaType");
  return offer;
}

bool valid_filename(const std::string &name) {
  if (name.empty() || name.size() > 128)
    return false;
  const auto ok = [](char c, bool first) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           (!first && (c == '.' || c == '_' || c == '-'));
  };
  for (std::size_t i = 0; i < name.size(); ++i)
    if (!ok(name[i], i == 0))
      return false;
  return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Request / response
// ---------------------------------------------------------------------------

json UpdateCheckRequest::to_json() const {
  if (!detail::valid_slug(component) || !detail::valid_slug(channel))
    throw Error(ErrorCode::invalid_argument, "Component and channel must be slugs");
  if (platform.os.empty() || platform.arch.empty())
    throw Error(ErrorCode::invalid_argument, "Platform os/arch are required");
  json body = {
      {"protocol", protocol_version},
      {"component", component},
      {"installedVersion", installed_version ? json(*installed_version) : json(nullptr)},
      {"channel", channel},
      {"platform", {{"os", platform.os}, {"arch", platform.arch}}},
  };
  if (updater_version)
    body["updaterVersion"] = *updater_version;
  if (!installed_components.empty()) {
    json components = json::object();
    for (const auto &[name, version] : installed_components) {
      if (!detail::valid_slug(name))
        throw Error(ErrorCode::invalid_argument, "Installed component names must be slugs");
      components[name] = version;
    }
    body["installedComponents"] = std::move(components);
  }
  if (cohort_key)
    body["cohortKey"] = *cohort_key;
  return body;
}

UpdateCheckResponse UpdateCheckResponse::parse(const json &document) {
  if (!document.is_object())
    malformed("not an object");
  if (get_int(document, "protocol") != protocol_version)
    throw Error(ErrorCode::unsupported_protocol, "Server answered with an unsupported protocol");
  UpdateCheckResponse response;
  response.raw = document;
  response.product = get_string(document, "product");
  response.component = get_string(document, "component");
  response.channel = get_string(document, "channel");
  response.checked_at = get_string(document, "checkedAt");
  const auto status = get_string(document, "status");
  if (status == "up_to_date")
    response.status = UpdateStatus::up_to_date;
  else if (status == "update_available")
    response.status = UpdateStatus::update_available;
  else if (status == "blocked")
    response.status = UpdateStatus::blocked;
  else
    malformed("unknown status \"" + status + "\"");
  response.installed_revoked = get_bool(document, "installedRevoked");
  response.eligibility_expired = get_bool(document, "eligibilityExpired");
  const auto &update = field(document, "update");
  if (!update.is_null()) {
    if (!update.is_object())
      malformed("update must be an object or null");
    UpdateCheckResponse::Update parsed;
    parsed.release = parse_release(field(update, "release"));
    parsed.stepping = get_bool(update, "stepping");
    parsed.mandatory = get_bool(update, "mandatory");
    const auto &requires_list = field(update, "requires");
    if (!requires_list.is_array())
      malformed("requires must be an array");
    for (const auto &item : requires_list)
      parsed.requires_releases.push_back(parse_release(item));
    response.update = std::move(parsed);
  }
  const auto &blocked = field(document, "blocked");
  if (!blocked.is_null()) {
    if (!blocked.is_object())
      malformed("blocked must be an object or null");
    UpdateCheckResponse::Blocked parsed;
    parsed.reason = get_string(blocked, "reason");
    parsed.detail = get_string(blocked, "detail");
    if (blocked.contains("minimumUpdaterVersion"))
      parsed.minimum_updater_version = get_string(blocked, "minimumUpdaterVersion");
    response.blocked = std::move(parsed);
  }
  response.policy = field(document, "policy");
  if (!response.policy.is_object())
    malformed("policy must be an object");
  const auto &metadata = field(document, "metadata");
  response.metadata_base_url = get_string(metadata, "baseUrl");
  response.metadata_root_version = get_int(metadata, "rootVersion");
  if (response.status == UpdateStatus::update_available && !response.update)
    malformed("update_available without an update");
  return response;
}

// ---------------------------------------------------------------------------
// UpdateClient
// ---------------------------------------------------------------------------

UpdateClient::UpdateClient(HttpTransport &transport, ServerConfig config, TufClient &tuf)
    : transport_(transport), config_(std::move(config)), tuf_(tuf) {
  config_.base_url = detail::normalized_base(config_.base_url);
  if (!detail::valid_slug(config_.product))
    throw Error(ErrorCode::invalid_argument, "Invalid product slug");
}

UpdateCheckResponse UpdateClient::check(const UpdateCheckRequest &request) {
  HttpRequest http;
  http.method = "POST";
  http.url = config_.base_url + "/api/distribution/v1/products/" + config_.product +
             "/updates/check";
  http.headers = detail::standard_headers(config_);
  http.headers.emplace_back("Content-Type", "application/json");
  http.body = request.to_json().dump();
  http.max_body_bytes = 1024 * 1024;
  const auto response = detail::send(transport_, http);
  if (response.status != 200)
    detail::throw_for_status(response, "Update check");
  json document;
  try {
    document = json::parse(response.body);
  } catch (const std::exception &) {
    malformed("body is not valid JSON");
  }
  auto parsed = UpdateCheckResponse::parse(document);
  if (parsed.product != config_.product || parsed.component != request.component)
    malformed("response is for a different product or component");
  return parsed;
}

UpdateCheckResult UpdateClient::check_and_verify(const UpdateCheckRequest &request) {
  UpdateCheckResult result;
  result.response = check(request);
  if (result.response.status != UpdateStatus::update_available || !result.response.update)
    return result;
  // Offers are advice; only freshly verified TUF metadata is authoritative.
  tuf_.refresh();
  const auto installed_of = [&](const std::string &component) -> std::optional<std::string> {
    if (component == request.component)
      return request.installed_version;
    const auto found = request.installed_components.find(component);
    if (found == request.installed_components.end())
      return std::nullopt;
    return found->second;
  };
  for (const auto &required : result.response.update->requires_releases)
    result.downloads.push_back(validate_offer(required, installed_of(required.component)));
  const auto &release = result.response.update->release;
  if (release.component != request.component)
    throw Error(ErrorCode::offer_mismatch, "Offered release is for a different component");
  result.downloads.push_back(validate_offer(release, request.installed_version));
  return result;
}

VerifiedOffer UpdateClient::validate_offer(const ReleaseOffer &offer,
                                           const std::optional<std::string> &installed) const {
  const auto &artifact = offer.artifact;
  if (!detail::valid_slug(offer.component) || !is_valid_version(offer.version) ||
      !valid_filename(artifact.filename))
    throw Error(ErrorCode::malformed, "Offer has an invalid component, version or filename");
  const auto target = tuf_.get_target(artifact.target_path);
  if (!target)
    throw Error(ErrorCode::not_found,
                "Offered target \"" + artifact.target_path + "\" is not in signed metadata");
  if (artifact.target_path != offer.component + "/" + offer.version + "/" + artifact.filename)
    throw Error(ErrorCode::offer_mismatch, "Offer target path does not match its release");
  if (target->length != artifact.length)
    throw Error(ErrorCode::length_mismatch, "Offer length does not match the signed target");
  if (!constant_time_equal(target->sha256, artifact.sha256))
    throw Error(ErrorCode::hash_mismatch, "Offer sha256 does not match the signed target");
  const auto info = target->nexus();
  if (!info)
    throw Error(ErrorCode::offer_mismatch, "Signed target has no custom.nexus data");
  if (info->component != offer.component || info->version != offer.version)
    throw Error(ErrorCode::offer_mismatch,
                "Offer component/version does not match the signed target");
  if (!info->release_id.empty() && info->release_id != offer.release_id)
    throw Error(ErrorCode::offer_mismatch, "Offer release id does not match the signed target");
  if ((!info->os.empty() && info->os != artifact.platform.os) ||
      (!info->arch.empty() && info->arch != artifact.platform.arch))
    throw Error(ErrorCode::offer_mismatch, "Offer platform does not match the signed target");
  if (installed && compare_versions(offer.version, *installed) <= 0)
    throw Error(ErrorCode::downgrade, "Offered " + offer.component + " " + offer.version +
                                          " is not newer than installed " + *installed);
  return VerifiedOffer{offer, *target, resolve_url(artifact.url)};
}

std::string UpdateClient::resolve_url(const std::string &url) const {
  if (url.empty() || url.find_first_of(" \r\n\t\\") != std::string::npos)
    throw Error(ErrorCode::malformed, "Offer URL is invalid");
  if (url.rfind("https://", 0) == 0)
    return url;
  if (url.rfind("http://", 0) == 0) {
    if (config_.base_url.rfind("http://", 0) == 0)
      return url;
    throw Error(ErrorCode::malformed, "Refusing a plain-http artifact URL");
  }
  if (url.front() == '/' && (url.size() < 2 || url[1] != '/'))
    return config_.base_url + url;
  throw Error(ErrorCode::malformed, "Offer URL is neither absolute nor a server path");
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

DownloadResult UpdateClient::download(const VerifiedOffer &offer, const fs::path &destination,
                                      const DownloadOptions &options) {
  const TargetFile &target = offer.target;
  const auto is_cancelled = [&] { return options.cancelled && options.cancelled(); };
  auto part = destination;
  part += ".part";
  std::error_code ec;
  if (destination.has_parent_path())
    fs::create_directories(destination.parent_path(), ec);

  DownloadResult result;
  result.path = destination;
  std::optional<Error> last_error;
  const int max_attempts = std::max(1, options.max_attempts);
  // Never hand the installation token to a CDN or any host but Nexus itself.
  const bool same_origin = offer.download_url.rfind(config_.base_url + "/", 0) == 0;

  for (int attempt = 1; attempt <= max_attempts; ++attempt) {
    if (is_cancelled())
      throw Error(ErrorCode::cancelled, "Download cancelled");
    result.attempts = attempt;
    std::uint64_t existing = fs::exists(part, ec) ? fs::file_size(part, ec) : 0;
    if (ec)
      existing = 0;
    if (existing > target.length) {
      fs::remove(part, ec);
      existing = 0;
    }
    if (existing == target.length)
      break;
    if (existing > 0)
      result.resumed = true;

    HttpRequest request;
    request.method = "GET";
    request.url = offer.download_url;
    if (same_origin)
      request.headers = detail::standard_headers(config_);
    else if (!config_.user_agent.empty())
      request.headers.emplace_back("User-Agent", config_.user_agent);
    request.headers.erase(std::remove_if(request.headers.begin(), request.headers.end(),
                                         [](const auto &h) { return h.first == "Accept"; }),
                          request.headers.end());
    request.headers.emplace_back("Accept", "*/*");
    if (existing > 0)
      request.headers.emplace_back("Range", "bytes=" + std::to_string(existing) + "-");
    request.max_body_bytes = target.length - existing;
    request.cancelled = options.cancelled;

    std::ofstream out;
    std::uint64_t written = existing;
    bool headers_seen = false, writing = false, overflow = false, restart = false;
    bool io_failed = false, cancelled = false, misuse = false;
    std::string error_body;
    request.on_headers = [&](int status, const HttpHeaders &headers) {
      headers_seen = true;
      if (status == 206) {
        const auto range = find_header(headers, "Content-Range");
        if (existing == 0 || range.rfind("bytes " + std::to_string(existing) + "-", 0) != 0) {
          restart = true;
          return false;
        }
        out.open(part, std::ios::binary | std::ios::app);
      } else if (status == 200) {
        // Full body (server ignored or does not support Range): start over.
        out.open(part, std::ios::binary | std::ios::trunc);
        written = 0;
      } else {
        return true; // collect a short error body for diagnostics
      }
      if (!out) {
        io_failed = true;
        return false;
      }
      writing = true;
      return true;
    };
    request.on_body = [&](const char *data, std::size_t size) {
      if (!headers_seen) {
        misuse = true;
        return false;
      }
      if (!writing) {
        if (error_body.size() < 64 * 1024)
          error_body.append(data, std::min<std::size_t>(size, 64 * 1024 - error_body.size()));
        return true;
      }
      if (is_cancelled()) {
        cancelled = true;
        return false;
      }
      if (written + size > target.length) {
        overflow = true;
        return false;
      }
      out.write(data, static_cast<std::streamsize>(size));
      if (!out) {
        io_failed = true;
        return false;
      }
      written += size;
      if (options.progress)
        options.progress(written, target.length);
      return true;
    };

    HttpResponse response;
    bool transport_failed = false;
    try {
      response = detail::send(transport_, request);
    } catch (const Error &error) {
      transport_failed = true;
      last_error = error;
    }
    out.close(); // keep whatever arrived for the next (resumed) attempt
    if (cancelled || (transport_failed && last_error->code() == ErrorCode::cancelled) ||
        is_cancelled())
      throw Error(ErrorCode::cancelled, "Download cancelled; partial file kept for resume");
    if (overflow) {
      fs::remove(part, ec);
      throw Error(ErrorCode::length_mismatch, "Server sent more bytes than the signed length");
    }
    if (io_failed)
      throw Error(ErrorCode::io_error, "Cannot write " + part.u8string());
    if (misuse)
      throw Error(ErrorCode::invalid_argument,
                  "Transport delivered a streamed body without calling on_headers first");
    if (restart) {
      fs::remove(part, ec);
      last_error = Error(ErrorCode::http_error, "Server returned an unexpected Content-Range");
      continue;
    }
    if (transport_failed) {
      if (!last_error->retryable())
        throw *last_error;
      continue; // network failure: resume from the partial file
    }
    if (response.status == 416) {
      fs::remove(part, ec);
      last_error = Error(ErrorCode::http_error, "Range not satisfiable", 416);
      continue;
    }
    if (response.status != 200 && response.status != 206) {
      HttpResponse failed = response;
      failed.body = error_body;
      try {
        detail::throw_for_status(failed, "Download");
      } catch (const Error &error) {
        if (!error.retryable())
          throw;
        last_error = error;
        continue;
      }
    }
    if (written < target.length) {
      last_error = Error(ErrorCode::network, "Transfer ended before the signed length");
      continue;
    }
    break;
  }

  if (!fs::exists(part, ec) && target.length == 0)
    std::ofstream(part, std::ios::binary).close();
  const std::uint64_t size = fs::exists(part, ec) ? fs::file_size(part, ec) : 0;
  if (size != target.length) {
    if (last_error)
      throw *last_error;
    throw Error(ErrorCode::network, "Download did not complete");
  }
  const auto digest = hash_file(part, options.cancelled);
  try {
    verify_target(target, digest);
  } catch (const Error &) {
    fs::remove(part, ec); // corrupt: never resume from these bytes
    throw;
  }
  fs::rename(part, destination, ec);
  if (ec)
    throw Error(ErrorCode::io_error, "Cannot move verified download into place: " + ec.message());
  if (options.progress)
    options.progress(target.length, target.length);
  result.length = digest.length;
  result.sha256 = digest.sha256;
  return result;
}

} // namespace nexus
