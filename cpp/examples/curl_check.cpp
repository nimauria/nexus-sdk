// Example: verified update check + download with libcurl.
//
//   nexus_curl_check <base-url> <product> <bootstrap-root.json> <state-dir>
//                    <component> <installed-version|-> <os> <arch> [channel]
//
// Prints verified offers, downloads them into <state-dir>/staging and writes
// <state-dir>/staging/<component>.plan.json for an external updater.
#include <cstdio>
#include <iostream>
#include "nexus/adapters/curl_transport.hpp"
#include "nexus/nexus.hpp"

int main(int argc, char **argv) {
  if (argc < 9) {
    std::cerr << "usage: nexus_curl_check <base-url> <product> <root.json> <state-dir> "
                 "<component> <installed-version|-> <os> <arch> [channel]\n";
    return 2;
  }
  curl_global_init(CURL_GLOBAL_DEFAULT);
  int exit_code = 0;
  try {
    const std::filesystem::path state = std::filesystem::u8path(argv[4]);
    nexus::ServerConfig config{argv[1], argv[2], "", "nexus-curl-check/0.1"};
    nexus::adapters::CurlTransport::Options transport_options;
    // Plain http only for local test servers; never for production endpoints.
    transport_options.allow_plain_http = config.base_url.rfind("http://127.0.0.1", 0) == 0 ||
                                         config.base_url.rfind("http://localhost", 0) == 0;
    nexus::adapters::CurlTransport transport(transport_options);
    nexus::FileTrustStore store(state / "tuf");
    nexus::HttpMetadataSource source(transport, config);
    const auto bootstrap = nexus::read_file(std::filesystem::u8path(argv[3]), 512 * 1024);
    if (!bootstrap)
      throw nexus::Error(nexus::ErrorCode::not_found, "Bootstrap root not found");
    nexus::TufClientOptions options;
    options.source = &source;
    options.store = &store;
    options.bootstrap_root = *bootstrap;
    nexus::TufClient tuf(std::move(options));
    nexus::UpdateClient updates(transport, config, tuf);

    nexus::UpdateCheckRequest request;
    request.component = argv[5];
    if (std::string(argv[6]) != "-")
      request.installed_version = argv[6];
    request.platform = {argv[7], argv[8]};
    if (argc > 9)
      request.channel = argv[9];

    const auto result = updates.check_and_verify(request);
    if (result.downloads.empty())
      std::cout << "No update available.\n";
    for (const auto &offer : result.downloads) {
      std::cout << "Verified " << offer.release.component << " " << offer.release.version << " ("
                << offer.target.length << " bytes)\n";
      const auto destination = state / "staging" / std::filesystem::u8path(offer.release.artifact.filename);
      nexus::DownloadOptions download_options;
      download_options.progress = [](std::uint64_t done, std::uint64_t total) {
        std::fprintf(stderr, "\r  %llu / %llu", static_cast<unsigned long long>(done),
                     static_cast<unsigned long long>(total));
      };
      const auto download = updates.download(offer, destination, download_options);
      std::cerr << "\n";
      const auto installed = offer.release.component == request.component
                                 ? request.installed_version
                                 : std::optional<std::string>{};
      const auto plan = nexus::make_update_plan(config.product, offer, download, installed,
                                                offer.release.component == request.component, tuf,
                                                nexus::system_now());
      const auto plan_file = state / "staging" / (offer.release.component + ".plan.json");
      nexus::write_update_plan(plan_file, plan);
      std::cout << "  staged " << download.path.u8string() << "\n  plan   " << plan_file.u8string()
                << "\n";
    }
  } catch (const nexus::Error &error) {
    std::cerr << "nexus error (" << nexus::to_string(error.code()) << "): " << error.what()
              << (error.retryable() ? " [retry later]" : "") << "\n";
    exit_code = 1;
  }
  curl_global_cleanup();
  return exit_code;
}
