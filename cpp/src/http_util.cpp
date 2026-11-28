#include "http_util.hpp"
#include <nlohmann/json.hpp>

namespace nexus::detail {

bool valid_slug(const std::string &value) noexcept {
  if (value.size() < 2 || value.size() > 64)
    return false;
  if (!(value.front() >= 'a' && value.front() <= 'z'))
    return false;
  if (value.back() == '-')
    return false;
  for (const char c : value)
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
      return false;
  return true;
}

std::string normalized_base(const std::string &base_url) {
  std::string base = base_url;
  while (!base.empty() && base.back() == '/')
    base.pop_back();
  if (base.rfind("https://", 0) != 0 && base.rfind("http://", 0) != 0)
    throw Error(ErrorCode::invalid_argument, "Nexus base URL must start with https://");
  if (base.find_first_of(" \r\n\t?#") != std::string::npos)
    throw Error(ErrorCode::invalid_argument, "Nexus base URL contains invalid characters");
  return base;
}

HttpHeaders standard_headers(const ServerConfig &config) {
  HttpHeaders headers{{"Nexus-Protocol", "1"}, {"Accept", "application/json"}};
  if (!config.installation_token.empty()) {
    if (config.installation_token.find_first_of("\r\n") != std::string::npos)
      throw Error(ErrorCode::invalid_argument, "Installation token contains line breaks");
    headers.emplace_back("Authorization", "Bearer " + config.installation_token);
  }
  if (!config.user_agent.empty() && config.user_agent.find_first_of("\r\n") == std::string::npos)
    headers.emplace_back("User-Agent", config.user_agent);
  return headers;
}

HttpResponse send(HttpTransport &transport, const HttpRequest &request) {
  HttpResponse response;
  try {
    response = transport.send(request);
  } catch (const Error &) {
    throw;
  } catch (const std::exception &error) {
    throw Error(ErrorCode::network, std::string("Transport failure: ") + error.what());
  }
  if (response.status <= 0)
    throw Error(ErrorCode::network, "Transport returned no HTTP status");
  if (!request.on_body && response.body.size() > request.max_body_bytes)
    throw Error(ErrorCode::too_large, "Response body exceeds the allowed size", response.status);
  return response;
}

void throw_for_status(const HttpResponse &response, const std::string &what) {
  const int status = response.status;
  std::string code, message;
  try {
    const auto document = nlohmann::json::parse(response.body);
    if (document.is_object() && document.contains("error") && document.at("error").is_object()) {
      code = document.at("error").value("code", "");
      message = document.at("error").value("message", "");
    }
  } catch (const std::exception &) {
    // Error bodies are informational only.
  }
  std::string text = what + " failed with HTTP " + std::to_string(status);
  if (!code.empty())
    text += " (" + code + ")";
  if (!message.empty())
    text += ": " + message.substr(0, 300);
  if (code.size() > 64)
    code.resize(64);
  if (status == 400 && code == "unsupported_protocol")
    throw Error(ErrorCode::unsupported_protocol, text, status, code);
  if (status == 401 || status == 403)
    throw Error(ErrorCode::unauthorized, text, status, code);
  if (status == 404)
    throw Error(ErrorCode::not_found, text, status, code);
  if (status == 408 || status == 429 || (status >= 500 && status <= 599))
    throw Error(ErrorCode::server_unavailable, text, status, code);
  throw Error(ErrorCode::http_error, text, status, code);
}

} // namespace nexus::detail
