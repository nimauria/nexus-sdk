#pragma once
// Transport abstraction. The SDK core contains no networking code: the host
// application (e.g. the Xenon launcher with WinHTTP on Windows and libcurl on
// Linux/Android) implements HttpTransport and passes it in.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nexus {

using HttpHeaders = std::vector<std::pair<std::string, std::string>>;

/// Case-insensitive header lookup; returns an empty string when absent.
std::string find_header(const HttpHeaders &headers, std::string_view name);

struct HttpRequest {
  std::string method = "GET"; ///< "GET" or "POST".
  std::string url;            ///< Absolute http(s) URL.
  HttpHeaders headers;        ///< Request headers (e.g. Range, Authorization, Nexus-Protocol).
  std::string body;           ///< Request body for POST.
  /// Maximum response body size the SDK will accept. Transports should stop
  /// reading once more than this many bytes arrive (the SDK re-checks anyway).
  std::uint64_t max_body_bytes = 1024 * 1024;
  /// Optional streaming mode (artifact downloads). When `on_body` is set the
  /// transport MUST call `on_headers` (if set) once with the final status and
  /// response headers before the first body chunk, then deliver the body via
  /// `on_body` instead of collecting it in HttpResponse::body. Either
  /// callback returning false asks the transport to abort the transfer; the
  /// transport then returns (or throws) promptly.
  std::function<bool(int status, const HttpHeaders &headers)> on_headers;
  std::function<bool(const char *data, std::size_t size)> on_body;
  /// Polled by transports that support cancellation.
  std::function<bool()> cancelled;
};

struct HttpResponse {
  int status = 0;      ///< Final HTTP status after redirects.
  HttpHeaders headers; ///< Response headers of the final response.
  std::string body;    ///< Collected body (empty in streaming mode).
};

/// Implementations must:
///  - follow redirects for downloads (artifact URLs may redirect to a CDN),
///    applying the host's own URL allow-list policy;
///  - verify TLS certificates (HTTPS);
///  - report connection-level failures by throwing (preferably
///    nexus::Error(ErrorCode::network, ...)); HTTP error statuses are
///    returned normally, never thrown.
/// The SDK verifies everything it receives (signatures, lengths, hashes), so
/// transports need no knowledge of Nexus security rules.
class HttpTransport {
public:
  virtual ~HttpTransport() = default;
  virtual HttpResponse send(const HttpRequest &request) = 0;
};

} // namespace nexus
