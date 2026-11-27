#include "nexus/licensing.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include "http_util.hpp"

namespace nexus {

using nlohmann::json;

const char *to_string(LeaseState state) noexcept {
  switch (state) {
  case LeaseState::valid: return "valid";
  case LeaseState::refresh_due: return "refresh_due";
  case LeaseState::expired: return "expired";
  case LeaseState::invalid: return "invalid";
  }
  return "invalid";
}

LicensingKeys LicensingKeys::from_target_bytes(const TargetFile &target, const std::string &bytes) {
  verify_target(target, FileDigest{bytes.size(), sha256_hex(bytes)});
  json document;
  try {
    document = json::parse(bytes);
  } catch (const std::exception &) {
    throw Error(ErrorCode::malformed, "Licensing keys are not valid JSON");
  }
  if (!document.is_object() || !document.contains("keys") || !document.at("keys").is_array())
    throw Error(ErrorCode::malformed, "Licensing keys document is malformed");
  LicensingKeys keys;
  for (const auto &entry : document.at("keys")) {
    auto key = parse_public_key(entry);
    if (!key)
      throw Error(ErrorCode::malformed, "Licensing keys contain an unsupported key");
    keys.keys.push_back(std::move(*key));
  }
  return keys;
}

LicensingKeys fetch_licensing_keys(HttpTransport &transport, const ServerConfig &config,
                                   const TufClient &tuf, TrustStore &store) {
  const auto target = tuf.get_target(licensing_keys_target);
  if (!target)
    throw Error(ErrorCode::not_found, "The repository does not publish nexus/licensing-keys.json");
  if (target->length > 1024 * 1024)
    throw Error(ErrorCode::too_large, "Licensing keys target is too large");
  if (!detail::valid_slug(config.product))
    throw Error(ErrorCode::invalid_argument, "Invalid product slug");
  HttpRequest request;
  request.method = "GET";
  request.url = detail::normalized_base(config.base_url) + "/downloads/v1/" + config.product +
                "/" + target->sha256 + "/licensing-keys.json";
  request.headers = detail::standard_headers(config);
  request.max_body_bytes = target->length;
  const auto response = detail::send(transport, request);
  if (response.status != 200)
    detail::throw_for_status(response, "Fetching licensing keys");
  auto keys = LicensingKeys::from_target_bytes(*target, response.body);
  store.save("licensing-keys", response.body);
  return keys;
}

std::optional<LicensingKeys> cached_licensing_keys(TufClient &tuf, TrustStore &store) {
  const auto bytes = store.load("licensing-keys");
  if (!bytes)
    return std::nullopt;
  const auto offline = tuf.offline_targets();
  if (!offline)
    return std::nullopt;
  const auto target = offline->find(licensing_keys_target);
  if (!target)
    return std::nullopt;
  try {
    return LicensingKeys::from_target_bytes(*target, *bytes);
  } catch (const Error &) {
    return std::nullopt;
  }
}

namespace {
LeaseVerification invalid(std::string reason) {
  LeaseVerification result;
  result.state = LeaseState::invalid;
  result.reason = std::move(reason);
  return result;
}

std::string text(const json &object, const char *key) {
  return object.contains(key) && object.at(key).is_string() ? object.at(key).get<std::string>()
                                                            : std::string{};
}
} // namespace

LeaseVerification verify_lease(std::string_view envelope_json, const LicensingKeys &keys,
                               std::string_view installation_id, std::string_view product,
                               UnixSeconds now) {
  if (envelope_json.size() > 64 * 1024)
    return invalid("lease is too large");
  json envelope;
  try {
    envelope = json::parse(envelope_json.begin(), envelope_json.end());
  } catch (const std::exception &) {
    return invalid("lease is not valid JSON");
  }
  if (!envelope.is_object() || !envelope.contains("signed") || !envelope.at("signed").is_object())
    return invalid("lease envelope is malformed");
  const auto &lease = envelope.at("signed");
  if (text(lease, "_type") != lease_type)
    return invalid("unexpected document type");
  if (!verify_document(envelope, keys.keys, lease_type))
    return invalid("lease is not signed by a trusted licensing key");
  if (!lease.contains("spec") || !is_safe_integer(lease.at("spec")) ||
      lease.at("spec").get<long long>() != 1)
    return invalid("unsupported lease spec");
  if (installation_id.empty() || text(lease, "installationId") != installation_id)
    return invalid("lease belongs to a different installation");
  if (!product.empty() && text(lease, "product") != product)
    return invalid("lease belongs to a different product");
  const auto issued = parse_utc(text(lease, "issuedAt"), true);
  const auto refresh = parse_utc(text(lease, "refreshAfter"), true);
  const auto until = parse_utc(text(lease, "validUntil"), true);
  if (!issued || !refresh || !until || *until <= *issued)
    return invalid("lease timestamps are malformed");

  LeaseVerification result;
  result.lease = lease;
  result.issued_at = *issued;
  result.refresh_after = *refresh;
  result.valid_until = *until;
  result.licence_status = text(lease, "status");
  if (lease.contains("features") && lease.at("features").is_array())
    for (const auto &feature : lease.at("features"))
      if (feature.is_string())
        result.features.push_back(feature.get<std::string>());
  if (now >= *until)
    result.state = LeaseState::expired;
  else if (now >= *refresh)
    result.state = LeaseState::refresh_due;
  else
    result.state = LeaseState::valid;
  return result;
}

} // namespace nexus
