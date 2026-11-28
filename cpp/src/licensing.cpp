#include "nexus/licensing.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include "nexus/lockdown.hpp"
#include "http_util.hpp"
#include <algorithm>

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

// ---------------------------------------------------------------------------
// evaluate_lease (TypeScript client rules)
// ---------------------------------------------------------------------------

std::vector<std::string> device_key_ids(const std::array<std::uint8_t, 32> &raw_public_key) {
  return {key_id(tuf_key_from_raw(raw_public_key)),
          sha256_hex(std::string_view(reinterpret_cast<const char *>(raw_public_key.data()),
                                      raw_public_key.size()))};
}

std::string activation_challenge(std::string_view installation_id, std::string_view licence_key) {
  const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; };
  while (!licence_key.empty() && space(licence_key.front()))
    licence_key.remove_prefix(1);
  while (!licence_key.empty() && space(licence_key.back()))
    licence_key.remove_suffix(1);
  std::string key(licence_key);
  for (auto &c : key)
    if (c >= 'a' && c <= 'z')
      c = static_cast<char>(c - 'a' + 'A');
  return "nexus-activation:v1:" + std::string(installation_id) + ":" + key;
}

namespace {

LeaseVerification lease_result(LeaseState state, std::string reason, const json *lease = nullptr) {
  LeaseVerification result;
  result.state = state;
  result.reason = std::move(reason);
  if (lease) {
    result.lease = *lease;
    result.licence_status = text(*lease, "status");
    result.issued_at = parse_utc(text(*lease, "issuedAt"), true).value_or(0);
    result.refresh_after = parse_utc(text(*lease, "refreshAfter"), true).value_or(0);
    result.valid_until = parse_utc(text(*lease, "validUntil"), true).value_or(0);
    if (lease->contains("features") && lease->at("features").is_array())
      for (const auto &feature : lease->at("features"))
        if (feature.is_string())
          result.features.push_back(feature.get<std::string>());
  }
  return result;
}

std::optional<UnixSeconds> lease_time(const json &lease, const char *key) {
  if (!lease.contains(key) || !lease.at(key).is_string())
    return std::nullopt;
  return parse_utc(lease.at(key).get_ref<const std::string &>(), true);
}

bool is_string_field(const json &object, const char *key) {
  return object.contains(key) && object.at(key).is_string();
}

} // namespace

LeaseVerification evaluate_lease(const json &envelope, const LeaseExpectation &expected) {
  const auto invalid_with = [](const char *reason, const json *lease = nullptr) {
    return lease_result(LeaseState::invalid, reason, lease);
  };
  if (!envelope.is_object() || !envelope.contains("signed") || !envelope.at("signed").is_object() ||
      !envelope.contains("signatures") || !envelope.at("signatures").is_array())
    return invalid_with("malformed");
  const auto &signed_part = envelope.at("signed");
  if (text(signed_part, "_type") != lease_type)
    return invalid_with("wrong_type");
  if (expected.keys.empty())
    return invalid_with("no_trusted_keys");
  bool signature_ok = false;
  try {
    signature_ok = verify_document(envelope, expected.keys, lease_type);
  } catch (const std::exception &) {
    signature_ok = false;
  }
  if (!signature_ok)
    return invalid_with("bad_signature");
  if (!signed_part.contains("spec") || !is_safe_integer(signed_part.at("spec")) ||
      signed_part.at("spec").get<long long>() != 1)
    return invalid_with("unsupported_spec");
  const auto issued = lease_time(signed_part, "issuedAt");
  const auto refresh = lease_time(signed_part, "refreshAfter");
  const auto until = lease_time(signed_part, "validUntil");
  const bool device_ok = signed_part.contains("deviceKeyId") &&
                         (signed_part.at("deviceKeyId").is_null() ||
                          signed_part.at("deviceKeyId").is_string());
  if (!issued || !refresh || !until || !is_string_field(signed_part, "leaseId") ||
      !is_string_field(signed_part, "product") || !is_string_field(signed_part, "installationId") ||
      !is_string_field(signed_part, "status") || !device_ok)
    return invalid_with("malformed");
  if (text(signed_part, "product") != expected.product)
    return invalid_with("wrong_product", &signed_part);
  if (text(signed_part, "installationId") != expected.installation_id)
    return invalid_with("wrong_installation", &signed_part);
  if (signed_part.at("deviceKeyId").is_string()) {
    std::string id = signed_part.at("deviceKeyId").get<std::string>();
    for (auto &c : id)
      if (c >= 'A' && c <= 'Z')
        c = static_cast<char>(c - 'A' + 'a');
    if (!expected.device_key_ids ||
        std::find(expected.device_key_ids->begin(), expected.device_key_ids->end(), id) ==
            expected.device_key_ids->end())
      return invalid_with("wrong_device", &signed_part);
  }
  const auto status = text(signed_part, "status");
  if (status == "suspended" || status == "revoked")
    return lease_result(LeaseState::invalid, "licence_" + status, &signed_part);
  if (*issued > expected.now + expected.clock_skew)
    return invalid_with("not_yet_valid", &signed_part);
  if (status == "expired")
    return lease_result(LeaseState::expired, "licence_expired", &signed_part);
  if (status != "active")
    return invalid_with("unknown_status", &signed_part);
  if (expected.now >= *until)
    return lease_result(LeaseState::expired, "lease_expired", &signed_part);
  if (expected.now >= *refresh)
    return lease_result(LeaseState::refresh_due, "refresh_due", &signed_part);
  return lease_result(LeaseState::valid, "", &signed_part);
}

} // namespace nexus
