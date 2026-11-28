#include "nexus/lockdown.hpp"
#include "nexus/canonical_json.hpp"
#include "nexus/crypto.hpp"
#include "nexus/error.hpp"
#include <algorithm>

namespace nexus {

using nlohmann::json;

namespace {

bool is_space(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

std::string_view trim(std::string_view text) noexcept {
  while (!text.empty() && is_space(text.front()))
    text.remove_prefix(1);
  while (!text.empty() && is_space(text.back()))
    text.remove_suffix(1);
  return text;
}

char lower(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

std::string lowercase(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(), lower);
  return out;
}

bool all_of_alphabet(std::string_view text, std::size_t min, std::size_t max) noexcept {
  if (text.size() < min || text.size() > max)
    return false;
  for (const char c : text)
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
          c == '_'))
      return false;
  return true;
}

bool all_digits(std::string_view text, std::size_t min, std::size_t max) noexcept {
  if (text.size() < min || text.size() > max)
    return false;
  for (const char c : text)
    if (c < '0' || c > '9')
      return false;
  return true;
}

[[noreturn]] void malformed(const std::string &message) { throw Error(ErrorCode::malformed, message); }

constexpr std::uint8_t pkcs8_prefix[16] = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                                           0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};

} // namespace

std::string new_nonce() {
  std::array<std::uint8_t, 16> bytes{};
  secure_random(bytes.data(), bytes.size());
  return base64url_encode(bytes.data(), bytes.size());
}

bool is_valid_nonce(std::string_view nonce) noexcept { return all_of_alphabet(nonce, 16, 64); }

std::string request_signing_message(std::string_view method, std::string_view target,
                                    UnixSeconds ts, std::string_view nonce,
                                    std::string_view body) {
  std::string upper(method);
  std::transform(upper.begin(), upper.end(), upper.begin(), [](char c) {
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
  });
  std::string message = "nexus-req:v1\n";
  message += upper;
  message += '\n';
  message += target;
  message += '\n';
  message += std::to_string(ts);
  message += '\n';
  message += nonce;
  message += '\n';
  message += sha256_hex(body);
  return message;
}

std::string response_signing_message(int status, std::string_view nonce, UnixSeconds ts,
                                     std::string_view body) {
  std::string message = "nexus-resp:v1\n";
  message += std::to_string(status);
  message += '\n';
  message += nonce;
  message += '\n';
  message += std::to_string(ts);
  message += '\n';
  message += sha256_hex(body);
  return message;
}

std::string registration_proof_message(std::string_view product, std::string_view challenge,
                                       std::string_view public_key) {
  std::string message = "nexus-register:v1\n";
  message += product;
  message += '\n';
  message += challenge;
  message += '\n';
  message += public_key;
  return message;
}

std::optional<std::map<std::string, std::string>> parse_signature_params(std::string_view header) {
  if (header.empty() || header.size() > 1024)
    return std::nullopt;
  std::map<std::string, std::string> out;
  std::size_t start = 0;
  for (;;) {
    const auto comma = header.find(',', start);
    const auto part = header.substr(start, comma == std::string_view::npos ? std::string_view::npos
                                                                           : comma - start);
    const auto index = part.find('=');
    if (index == std::string_view::npos || index == 0)
      return std::nullopt;
    const auto key = trim(part.substr(0, index));
    const auto value = trim(part.substr(index + 1));
    if (key.empty() || key.size() > 16 ||
        !std::all_of(key.begin(), key.end(), [](char c) { return c >= 'a' && c <= 'z'; }) ||
        out.count(std::string(key)))
      return std::nullopt;
    out.emplace(std::string(key), std::string(value));
    if (comma == std::string_view::npos)
      break;
    start = comma + 1;
  }
  return out;
}

std::string request_target(std::string_view url) {
  const auto scheme = url.find("://");
  std::size_t at = scheme == std::string_view::npos ? 0 : scheme + 3;
  at = url.find_first_of("/?#", at);
  if (at == std::string_view::npos)
    return "/";
  auto target = url.substr(at);
  const auto hash = target.find('#');
  if (hash != std::string_view::npos)
    target = target.substr(0, hash);
  if (target.empty() || target.front() != '/')
    return "/" + std::string(target);
  return std::string(target);
}

// ---------------------------------------------------------------------------
// InstallationKey
// ---------------------------------------------------------------------------

json tuf_key_from_raw(const std::array<std::uint8_t, 32> &raw) {
  return json{{"keytype", "ed25519"},
              {"scheme", "ed25519"},
              {"keyval", {{"public", to_hex(raw.data(), raw.size())}}}};
}

void InstallationKey::init(const std::array<std::uint8_t, 32> &seed) {
  ed25519_key_pair(seed, secret_, public_);
  public_key_b64_ = base64url_encode(public_.data(), public_.size());
  key_id_ = nexus::key_id(tuf_key_from_raw(public_));
}

InstallationKey InstallationKey::generate() {
  std::array<std::uint8_t, 32> seed{};
  secure_random(seed.data(), seed.size());
  InstallationKey key;
  key.init(seed);
  secure_wipe(seed.data(), seed.size());
  return key;
}

InstallationKey InstallationKey::from_seed(const std::array<std::uint8_t, 32> &seed) {
  InstallationKey key;
  key.init(seed);
  return key;
}

std::optional<InstallationKey> InstallationKey::from_pkcs8(std::string_view der) {
  if (der.size() != sizeof pkcs8_prefix + 32 ||
      !std::equal(std::begin(pkcs8_prefix), std::end(pkcs8_prefix), der.begin(),
                  [](std::uint8_t a, char b) { return a == static_cast<std::uint8_t>(b); }))
    return std::nullopt;
  std::array<std::uint8_t, 32> seed{};
  for (std::size_t i = 0; i < seed.size(); ++i)
    seed[i] = static_cast<std::uint8_t>(der[sizeof pkcs8_prefix + i]);
  auto key = from_seed(seed);
  secure_wipe(seed.data(), seed.size());
  return key;
}

InstallationKey::InstallationKey(const InstallationKey &other)
    : secret_(other.secret_), public_(other.public_), public_key_b64_(other.public_key_b64_),
      key_id_(other.key_id_) {}

InstallationKey &InstallationKey::operator=(const InstallationKey &other) {
  if (this != &other) {
    secret_ = other.secret_;
    public_ = other.public_;
    public_key_b64_ = other.public_key_b64_;
    key_id_ = other.key_id_;
  }
  return *this;
}

InstallationKey::~InstallationKey() { secure_wipe(secret_.data(), secret_.size()); }

std::string InstallationKey::pkcs8() const {
  std::string der(reinterpret_cast<const char *>(pkcs8_prefix), sizeof pkcs8_prefix);
  // The first half of Monocypher's secret key is the RFC 8032 seed.
  der.append(reinterpret_cast<const char *>(secret_.data()), 32);
  return der;
}

std::string InstallationKey::sign_text(std::string_view message) const {
  const auto signature = ed25519_sign(secret_, message.data(), message.size());
  return base64url_encode(signature.data(), signature.size());
}

std::string InstallationKey::proof(std::string_view product, std::string_view challenge) const {
  return sign_text(registration_proof_message(product, challenge, public_key_b64_));
}

std::string InstallationKey::signature_header(std::string_view method, std::string_view target,
                                              UnixSeconds ts, std::string_view nonce,
                                              std::string_view body) const {
  const auto sig = sign_text(request_signing_message(method, target, ts, nonce, body));
  return "keyid=" + key_id_ + ",ts=" + std::to_string(ts) + ",nonce=" + std::string(nonce) +
         ",sig=" + sig;
}

// ---------------------------------------------------------------------------
// Response signatures
// ---------------------------------------------------------------------------

ResponseSignatureCheck check_response_signature(std::string_view header, int status,
                                                std::string_view nonce, std::string_view body,
                                                const std::vector<PublicKey> &keys) {
  ResponseSignatureCheck result;
  if (header.empty()) {
    result.reason = "missing";
    return result;
  }
  const auto params = parse_signature_params(header);
  const auto get = [&](const char *name) -> std::string {
    if (!params)
      return {};
    const auto found = params->find(name);
    return found == params->end() ? std::string() : found->second;
  };
  const auto keyid = get("keyid");
  const auto ts = get("ts");
  const auto sig = get("sig");
  if (!is_lower_hex(keyid, 64) || !all_digits(ts, 1, 12) || !all_of_alphabet(sig, 86, 86)) {
    result.reason = "malformed";
    return result;
  }
  const auto key = std::find_if(keys.begin(), keys.end(),
                                [&](const PublicKey &k) { return k.keyid == keyid; });
  if (key == keys.end()) {
    result.reason = "unknown_key";
    return result;
  }
  const UnixSeconds when = std::stoll(ts);
  const auto bytes = base64url_decode(sig);
  bool valid = false;
  if (bytes && bytes->size() == 64) {
    std::array<std::uint8_t, 64> signature{};
    std::copy(bytes->begin(), bytes->end(), signature.begin());
    const auto message = response_signing_message(status, nonce, when, body);
    valid = ed25519_verify(key->raw, message.data(), message.size(), signature);
  }
  if (!valid) {
    result.reason = "bad_signature";
    return result;
  }
  result.ok = true;
  result.keyid = keyid;
  result.ts = when;
  return result;
}

// ---------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------

namespace {

struct UrlParts {
  std::string scheme; ///< "http" or "https"
  std::string host;   ///< lower-cased, with brackets for IPv6
  std::string port;   ///< empty when default
  std::string path;   ///< "/..." (no query or fragment)
};

[[noreturn]] void bad_url(std::string_view url) {
  throw Error(ErrorCode::invalid_argument, "Not an absolute http(s) URL: " + std::string(url));
}

UrlParts parse_http_url(std::string_view url) {
  url = trim(url);
  const auto separator = url.find("://");
  if (separator == std::string_view::npos)
    bad_url(url);
  UrlParts parts;
  parts.scheme = lowercase(url.substr(0, separator));
  if (parts.scheme != "http" && parts.scheme != "https")
    bad_url(url);
  auto rest = url.substr(separator + 3);
  const auto authority_end = rest.find_first_of("/?#\\");
  auto authority = rest.substr(0, authority_end);
  rest = authority_end == std::string_view::npos ? std::string_view() : rest.substr(authority_end);
  const auto at = authority.rfind('@');
  if (at != std::string_view::npos)
    authority = authority.substr(at + 1);
  std::string_view host = authority, port;
  if (!authority.empty() && authority.front() == '[') {
    const auto close = authority.find(']');
    if (close == std::string_view::npos)
      bad_url(url);
    host = authority.substr(0, close + 1);
    const auto after = authority.substr(close + 1);
    if (!after.empty()) {
      if (after.front() != ':')
        bad_url(url);
      port = after.substr(1);
    }
  } else {
    const auto colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      host = authority.substr(0, colon);
      port = authority.substr(colon + 1);
    }
  }
  if (host.empty() || host.find_first_of(" \t\r\n<>\"^`{|}") != std::string_view::npos)
    bad_url(url);
  parts.host = lowercase(host);
  if (!port.empty()) {
    if (!all_digits(port, 1, 5))
      bad_url(url);
    const auto number = std::stoul(std::string(port));
    if (number > 65535)
      bad_url(url);
    const bool standard =
        (parts.scheme == "http" && number == 80) || (parts.scheme == "https" && number == 443);
    if (!standard)
      parts.port = std::to_string(number);
  }
  const auto query = rest.find_first_of("?#");
  std::string path(rest.substr(0, query));
  std::replace(path.begin(), path.end(), '\\', '/');
  parts.path = path.empty() ? "/" : path;
  return parts;
}

} // namespace

std::string endpoint_key(std::string_view url) {
  const auto parts = parse_http_url(url);
  std::string path = parts.path;
  while (!path.empty() && path.back() == '/')
    path.pop_back();
  return lowercase(parts.scheme + "://" + parts.host + (parts.port.empty() ? "" : ":" + parts.port) +
                   path);
}

std::string url_origin(std::string_view url) {
  const auto parts = parse_http_url(url);
  return parts.scheme + "://" + parts.host + (parts.port.empty() ? "" : ":" + parts.port);
}

// ---------------------------------------------------------------------------
// Signed documents
// ---------------------------------------------------------------------------

namespace {

json parse_document(std::string_view bytes, const char *type) {
  json value;
  try {
    value = json::parse(bytes.begin(), bytes.end());
  } catch (const std::exception &) {
    malformed(std::string(type) + " is not valid JSON.");
  }
  if (!value.is_object())
    malformed(std::string(type) + " is not a JSON object.");
  if (!value.contains("_type") || !value.at("_type").is_string() ||
      value.at("_type").get_ref<const std::string &>() != type)
    malformed(std::string("Expected a ") + type + " document.");
  if (!value.contains("version") || !is_safe_integer(value.at("version")) ||
      value.at("version").get<long long>() < 1)
    malformed(std::string(type) + " has an invalid version.");
  return value;
}

void expect_product(const json &document, std::string_view product, const char *what) {
  if (!document.contains("product") || !document.at("product").is_string() ||
      document.at("product").get_ref<const std::string &>() != product)
    malformed(std::string("The ") + what + " document is for another product.");
}

std::vector<std::string> string_list(const json &document, const char *field) {
  if (!document.contains(field) || !document.at(field).is_array())
    malformed(std::string(field) + " must be a list of strings.");
  std::vector<std::string> out;
  for (const auto &item : document.at(field)) {
    if (!item.is_string())
      malformed(std::string(field) + " must be a list of strings.");
    out.push_back(item.get<std::string>());
  }
  return out;
}

} // namespace

EndpointsDocument parse_endpoints(std::string_view bytes, std::string_view product) {
  const auto document = parse_document(bytes, "nexus-endpoints");
  expect_product(document, product, "endpoints");
  const auto urls = [&](const char *field) {
    auto list = string_list(document, field);
    for (const auto &url : list) {
      try {
        (void)parse_http_url(url);
      } catch (const Error &) {
        malformed(std::string(field) + " must be http(s).");
      }
    }
    return list;
  };
  if (!document.contains("pins") || !document.at("pins").is_array())
    malformed("pins must be a list.");
  EndpointsDocument result;
  result.version = document.at("version").get<long long>();
  result.product = std::string(product);
  result.api = urls("api");
  result.downloads = urls("downloads");
  for (const auto &pin : document.at("pins")) {
    if (!pin.is_object() || !pin.contains("host") || !pin.at("host").is_string())
      malformed("pin.host must be a string.");
    EndpointPin parsed;
    parsed.host = pin.at("host").get<std::string>();
    parsed.spki_sha256 = string_list(pin, "spkiSha256");
    for (const auto &digest : parsed.spki_sha256)
      if (!is_lower_hex(digest, 64))
        malformed("spkiSha256 must be a list of strings.");
    result.pins.push_back(std::move(parsed));
  }
  return result;
}

ApiKeysDocument parse_api_keys(std::string_view bytes, std::string_view product) {
  const auto document = parse_document(bytes, "nexus-api-keys");
  expect_product(document, product, "API keys");
  if (!document.contains("keys") || !document.at("keys").is_array())
    malformed("keys must be a list.");
  ApiKeysDocument result;
  result.version = document.at("version").get<long long>();
  result.product = std::string(product);
  for (const auto &key : document.at("keys")) {
    if (!key.is_object() || !key.contains("keytype") || key.at("keytype") != "ed25519" ||
        !key.contains("scheme") || key.at("scheme") != "ed25519" || !key.contains("keyval") ||
        !key.at("keyval").is_object() || !key.at("keyval").contains("public") ||
        !key.at("keyval").at("public").is_string() ||
        !is_lower_hex(key.at("keyval").at("public").get_ref<const std::string &>(), 64))
      malformed("The API keys document contains an unsupported key.");
    // Normalised like the TS parser: the key id covers exactly these fields.
    const json normalised{{"keytype", "ed25519"},
                          {"scheme", "ed25519"},
                          {"keyval", {{"public", key.at("keyval").at("public")}}}};
    auto parsed = parse_public_key(normalised);
    if (!parsed)
      malformed("The API keys document contains an unsupported key.");
    result.keys.push_back(std::move(*parsed));
  }
  return result;
}

RevocationsDocument parse_revocations(std::string_view bytes, std::string_view product) {
  const auto document = parse_document(bytes, "nexus-revocations");
  expect_product(document, product, "revocations");
  RevocationsDocument result;
  result.version = document.at("version").get<long long>();
  result.product = std::string(product);
  result.licences = string_list(document, "licences");
  result.installations = string_list(document, "installations");
  result.installation_keys = string_list(document, "installationKeys");
  return result;
}

// ---------------------------------------------------------------------------
// Integrity (A7)
// ---------------------------------------------------------------------------

std::string tree_digest(std::vector<TreeFile> files) {
  for (auto &file : files) {
    std::replace(file.path.begin(), file.path.end(), '\\', '/');
    while (file.path.rfind("./", 0) == 0)
      file.path.erase(0, 2);
    file.sha256 = lowercase(file.sha256);
  }
  std::stable_sort(files.begin(), files.end(),
            [](const TreeFile &a, const TreeFile &b) { return a.path < b.path; });
  Sha256 hash;
  for (const auto &file : files) {
    hash.update(file.path);
    hash.update(std::string_view("\0", 1));
    hash.update(file.sha256);
    hash.update(std::string_view("\n", 1));
  }
  return hash.finish_hex();
}

} // namespace nexus
