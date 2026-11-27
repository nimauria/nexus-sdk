#pragma once
// Example HttpTransport for libcurl (Linux, Android, or Windows builds that
// ship libcurl). Header-only and OPTIONAL: the SDK core and its tests never
// include it. Requires libcurl >= 7.85 (CURLOPT_PROTOCOLS_STR). The host
// must call curl_global_init() once at startup.
//
// The Xenon launcher already owns equivalent WinHTTP (Windows) and libcurl
// (Linux) code in native/platform/http.cpp; see docs/INTEGRATION-CPP.md for how to
// map that code onto nexus::HttpTransport instead of using this class.
#include <curl/curl.h>
#include <memory>
#include <string>
#include "nexus/error.hpp"
#include "nexus/transport.hpp"

namespace nexus::adapters {

class CurlTransport final : public HttpTransport {
public:
  struct Options {
    long connect_timeout_seconds = 10;
    long low_speed_time_seconds = 30; ///< Abort when below 1 B/s for this long.
    long max_redirects = 5;           ///< Downloads may redirect to a CDN.
    bool allow_plain_http = false;    ///< Only for local test servers.
    std::string ca_bundle;            ///< Optional CA file (Android/static builds).
    std::string user_agent = "nexus-client";
  };

  CurlTransport() = default;
  explicit CurlTransport(Options options) : options_(std::move(options)) {}

  HttpResponse send(const HttpRequest &request) override {
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(),
                                                               &curl_easy_cleanup);
    if (!handle)
      throw Error(ErrorCode::network, "curl_easy_init failed");
    CURL *curl = handle.get();
    State state{curl, &request, {}, {}, false, false, false};

    struct curl_slist *raw = nullptr;
    for (const auto &[name, value] : request.headers) {
      if ((name + value).find_first_of("\r\n") != std::string::npos)
        throw Error(ErrorCode::invalid_argument, "Header contains a line break");
      raw = curl_slist_append(raw, (name + ": " + value).c_str());
    }
    std::unique_ptr<struct curl_slist, decltype(&curl_slist_free_all)> headers(raw,
                                                                            &curl_slist_free_all);
    const char *protocols = options_.allow_plain_http ? "http,https" : "https";
    curl_easy_setopt(curl, CURLOPT_URL, request.url.c_str());
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, protocols);
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, protocols);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, options_.max_redirects);
    // libcurl does not forward Authorization to a different host on redirect
    // (CURLOPT_UNRESTRICTED_AUTH stays off).
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, options_.connect_timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, options_.low_speed_time_seconds);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, options_.user_agent.c_str());
    if (!options_.ca_bundle.empty())
      curl_easy_setopt(curl, CURLOPT_CAINFO, options_.ca_bundle.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.get());
    if (request.method == "POST") {
      curl_easy_setopt(curl, CURLOPT_POST, 1L);
      curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request.body.data());
      curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
                       static_cast<curl_off_t>(request.body.size()));
    } else if (request.method != "GET") {
      throw Error(ErrorCode::invalid_argument, "Unsupported HTTP method " + request.method);
    }
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, &CurlTransport::on_header);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &state);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, &CurlTransport::on_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &state);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, &CurlTransport::on_progress);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, &state);

    const CURLcode result = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    state.response.status = static_cast<int>(status);
    state.response.headers = state.headers;
    if (state.request->on_body)
      state.response.body.clear();
    if (state.too_large)
      throw Error(ErrorCode::too_large, "Response body exceeds the allowed size",
                  state.response.status);
    if (state.aborted)
      return state.response; // the SDK asked to stop; it knows why
    if (result == CURLE_ABORTED_BY_CALLBACK)
      throw Error(ErrorCode::cancelled, "Transfer cancelled");
    if (result != CURLE_OK)
      throw Error(ErrorCode::network, std::string("libcurl: ") + curl_easy_strerror(result));
    // Bodies can be empty (e.g. 304/416): still report the headers once.
    if (!state.headers_reported)
      (void)report_headers(state);
    return state.response;
  }

private:
  struct State {
    CURL *curl;
    const HttpRequest *request;
    HttpResponse response;
    HttpHeaders headers; ///< Headers of the latest (final after redirects) response.
    bool headers_reported;
    bool aborted;
    bool too_large;
  };

  static bool report_headers(State &state) {
    state.headers_reported = true;
    if (!state.request->on_headers)
      return true;
    return state.request->on_headers(state.response.status, state.headers);
  }

  static size_t on_header(char *data, size_t size, size_t count, void *user) {
    auto &state = *static_cast<State *>(user);
    std::string line(data, size * count);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
      line.pop_back();
    if (line.rfind("HTTP/", 0) == 0) {
      state.headers.clear(); // a new response (redirect hop or 100-continue)
    } else if (const auto colon = line.find(':'); colon != std::string::npos) {
      auto value = line.substr(colon + 1);
      const auto first = value.find_first_not_of(" \t");
      value = first == std::string::npos ? std::string() : value.substr(first);
      state.headers.emplace_back(line.substr(0, colon), value);
    }
    return size * count;
  }

  static size_t on_write(char *data, size_t size, size_t count, void *user) {
    auto &state = *static_cast<State *>(user);
    const size_t bytes = size * count;
    if (!state.headers_reported) {
      // The body of the final response (after redirects) has started, so
      // its status code and headers are complete: report them once.
      long status = 0;
      curl_easy_getinfo(state.curl, CURLINFO_RESPONSE_CODE, &status);
      state.response.status = static_cast<int>(status);
      if (!report_headers(state)) {
        state.aborted = true;
        return 0;
      }
    }
    if (state.request->on_body) {
      if (!state.request->on_body(data, bytes)) {
        state.aborted = true;
        return 0;
      }
      return bytes;
    }
    if (state.response.body.size() + bytes > state.request->max_body_bytes) {
      state.too_large = true;
      return 0;
    }
    state.response.body.append(data, bytes);
    return bytes;
  }

  static int on_progress(void *user, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    auto &state = *static_cast<State *>(user);
    return state.request->cancelled && state.request->cancelled() ? 1 : 0;
  }

  Options options_;
};

} // namespace nexus::adapters
