# nlohmann/json (vendored)

- Version: 3.12.0 (single header `json.hpp`).
- Upstream: https://github.com/nlohmann/json
- Copied from the Project Xenon launcher (`launcher-next/native/third_party/nlohmann`) so the
  SDK and the launcher share one exact copy.
- `json.hpp` SHA-256: `aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63`
- Licence: MIT, see `LICENSE.MIT`.

Consumers that already ship nlohmann/json may point the SDK at their copy with
`-DNEXUS_CLIENT_NLOHMANN_INCLUDE_DIR=<dir containing nlohmann/json.hpp>`.
