# Nexus C++ client SDK (`nexus_client`)

A small C++17 library that lets native applications (first consumer: the
Project Xenon launcher) discover, verify and download updates from Nimauria
Nexus **without Node.js, a browser runtime or JavaScript in the trust path**.
All security decisions (TUF metadata, signatures, hashes, version rules,
licence leases) happen in this library.

It implements protocol v1 from [`docs/PROTOCOL.md`](../docs/PROTOCOL.md) and
mirrors the TypeScript reference in `typescript/tuf` byte for byte (canonical
JSON, key IDs, TUF client workflow). Parity is enforced by the interop fixtures in
[`fixtures/interop`](../fixtures/interop), generated from the TypeScript code.

|              |                                                                                                                 |
| ------------ | --------------------------------------------------------------------------------------------------------------- |
| Language     | C++17 (C99 for vendored Monocypher)                                                                             |
| Dependencies | none at link time; vendored nlohmann/json, PicoSHA2, Monocypher                                                 |
| Networking   | none: the host supplies an `HttpTransport` (WinHTTP, libcurl, Android, ...)                                     |
| Platforms    | Windows/MSVC (built and tested), Linux/GCC and Clang (CMake + CI provided, not yet verified), Android (planned) |

## Contents

```
cpp/
  CMakeLists.txt              library + tests (+ optional curl example)
  include/nexus/              public headers (nexus.hpp is the umbrella)
    adapters/curl_transport.hpp   optional, header-only libcurl transport (example)
  src/                        implementation
  tests/                      test harness + tests (no external framework)
  examples/curl_check.cpp     command-line example using the curl adapter
  third_party/                vendored code, each with licence + VENDOR.md
```

### Vendored libraries

| Library                                      | Version          | Licence                 | Use                                                    | Source / record                                                                                                          |
| -------------------------------------------- | ---------------- | ----------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| Monocypher (+ optional `monocypher-ed25519`) | 4.0.3            | CC0-1.0 or BSD-2-Clause | Ed25519 verification (`crypto_ed25519_check`, SHA-512) | official tarball from monocypher.org, SHA-512 checked against the published checksum: `third_party/monocypher/VENDOR.md` |
| PicoSHA2                                     | commit `161cb3f` | MIT                     | SHA-256                                                | copied from the Xenon launcher (same pin): `third_party/picosha2/VENDOR.md`                                              |
| nlohmann/json                                | 3.12.0           | MIT                     | JSON                                                   | copied from the Xenon launcher: `third_party/nlohmann/VENDOR.md`                                                         |

No cryptographic primitive is implemented in this SDK. Ed25519 is checked
against RFC 8032 §7.1 vectors (plus tamper and S-malleability cases) and
SHA-256 against the FIPS 180-2 vectors in `tests/test_crypto.cpp`.

## Building

### As part of another CMake project (recommended for the launcher)

```cmake
# Reuse the launcher's own nlohmann/json copy (same 3.12.0 header).
set(NEXUS_CLIENT_NLOHMANN_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/native/third_party CACHE PATH "" FORCE)
add_subdirectory(path/to/nexus-sdk/cpp nexus_client)
target_link_libraries(xenon_launcher_next_service PRIVATE nexus::client)
```

Tests, `-Werror` and the curl example are only enabled when the SDK is the
top-level project. Options: `NEXUS_CLIENT_BUILD_TESTS`,
`NEXUS_CLIENT_WARNINGS_AS_ERRORS`, `NEXUS_CLIENT_BUILD_CURL_EXAMPLE`,
`NEXUS_CLIENT_NLOHMANN_INCLUDE_DIR`, `NEXUS_CLIENT_FIXTURES_DIR`.

Compiler flags for SDK sources: MSVC `/W4 /permissive- /EHsc /utf-8 /Zc:__cplusplus`
(+ `/WX`); GCC/Clang `-Wall -Wextra -Wpedantic -Wshadow -Wold-style-cast ...`
(+ `-Werror`). Third-party headers are included as system headers.

### Running the tests

The tests read the interop fixtures from `../fixtures/interop` (override with
`-DNEXUS_CLIENT_FIXTURES_DIR=<dir>`). From the repository root:

```sh
cmake -S cpp -B cpp/out/build -DCMAKE_BUILD_TYPE=Debug
cmake --build cpp/out/build --config Debug --parallel
ctest --test-dir cpp/out/build -C Debug --output-on-failure
```

On Windows, run this from an "x64 Native Tools" prompt, or use
`node scripts/test-cpp.ts [--release] [--filter <name>]` (also
`pnpm test:cpp`). The script finds MSVC through `vswhere` (or the known
Build Tools paths) and runs CMake + Ninja inside a `vcvars64` environment.
CMake and Ninja are taken from `PATH`, the Visual Studio bundled copies, or
`%LOCALAPPDATA%\Programs\Ninja`. Without CMake it falls back to a direct
`cl.exe` build. On Linux and macOS it uses `cmake` (+ `ninja` when
present) from `PATH`. Build output goes to `cpp/out/` (gitignored).

The test binary can also be run directly:
`nexus_client_tests <fixtures-dir> [name-filter]`.

Install `libcurl4-openssl-dev` (>= 7.85) on Linux to also build
`examples/curl_check.cpp`.

## API tour

```cpp
#include "nexus/nexus.hpp"

MyTransport transport;                                   // implements nexus::HttpTransport
nexus::ServerConfig config{"https://nexus.example.org", "xenon",
                           /*installation_token*/ "", "Xenon-Launcher/1.4.0"};
nexus::FileTrustStore store(storage / "nexus" / "tuf"); // atomic writes
nexus::HttpMetadataSource source(transport, config);

nexus::TufClientOptions tuf_options;
tuf_options.source = &source;
tuf_options.store = &store;
tuf_options.bootstrap_root = shipped_root_json_bytes;     // trust anchor in the package
nexus::TufClient tuf(std::move(tuf_options));
nexus::UpdateClient updates(transport, config, tuf);

nexus::UpdateCheckRequest request;
request.component = "launcher";
request.installed_version = "1.4.0";
request.channel = "stable";
request.platform = {"windows", "x64"};
request.installed_components = {{"runtime", "2.0.0"}};

try {
  auto result = updates.check_and_verify(request);       // HTTP + TUF refresh + offer validation
  for (const auto &offer : result.downloads) {           // `requires` first, then the release
    auto file = updates.download(offer, staging / offer.release.artifact.filename);
    // file.sha256 / file.length match the signed TUF target.
  }
} catch (const nexus::Error &e) {
  // e.code(): see the table below. e.retryable(): network / 5xx / 429.
  // Keep running the installed components in every case.
}
```

### Error codes (`nexus::ErrorCode`, `nexus::to_string`)

| Code                                                                                                          | Meaning                                                                                  | What the launcher should do                                           |
| ------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `malformed`, `bad_signature`, `version_mismatch`, `rollback`, `hash_mismatch`, `length_mismatch`, `too_large` | Metadata or bytes failed verification. Same codes as `TufErrorCode` in `typescript/tuf`. | Do not install. Log/report it. Never retry with the same bytes.       |
| `expired`                                                                                                     | Metadata is past its expiry (frozen or stale repository, or a wrong clock).              | Do not install. Tell the user that update information is out of date. |
| `unavailable`                                                                                                 | `get_target` was used without a fresh `refresh()`.                                       | Programming error.                                                    |
| `not_found`                                                                                                   | 404, or the offer's `targetPath` is not a signed target.                                 | Treat as "no valid update".                                           |
| `network`, `server_unavailable`                                                                               | Transport failure, HTTP 408/429/5xx. `retryable()` is true.                              | Keep running. Retry at the next interval.                             |
| `unsupported_protocol`                                                                                        | HTTP 400 `unsupported_protocol`.                                                         | The launcher needs an update through another channel.                 |
| `unauthorized`                                                                                                | 401/403 (installation token or licence).                                                 | Re-register or re-activate.                                           |
| `offer_mismatch`, `downgrade`                                                                                 | The offer disagrees with signed metadata, or it is not newer than the installed version. | Do not install.                                                       |
| `http_error`, `io_error`, `cancelled`, `invalid_argument`                                                     | Other cases.                                                                             |                                                                       |

## What is verified

- **TUF 1.0 workflow** (`TufClient`), the same as `typescript/tuf/src/client.ts`:
  sequential root rotation where each new root needs a threshold of
  signatures from the old _and_ the new root keys (duplicate signatures and
  keys whose ID does not match their content are not counted), a maximum
  number of rotations, expiry of every role, fast-forward recovery (trusted
  timestamp/snapshot are forgotten when their keys rotate), timestamp and
  snapshot rollback checks, version pinning (timestamp → snapshot → targets),
  length + SHA-256 of referenced metadata, and size limits (root 512 KiB,
  timestamp 16 KiB, snapshot 4 MiB, targets 64 MiB). Trusted metadata is
  persisted, so rollback protection survives restarts. Local state that
  fails to verify is discarded.
- **Offers** are accepted only if `targetPath` is in freshly verified targets
  metadata and length, sha256, `custom.nexus.component`/`version` (and
  `releaseId` and platform when present) match. `targetPath` must be
  `{component}/{version}/{filename}`. The offered version must be strictly
  newer than the installed one; equal and lower versions are both rejected.
- **Downloads** are written to `<dest>.part`, resumed with `Range: bytes=N-`
  (a 206 response must carry a matching `Content-Range`; a 200 response
  restarts the file). They are capped at the signed length, streamed through
  SHA-256, checked against the signed target and only then renamed to
  `<dest>`. Corrupt partial files are deleted. The installation token is sent
  only to the Nexus origin, never to a CDN host.
- **Canonical JSON**: byte-identical to `canonical.ts`. One deliberate
  difference: number literals written with a fraction or exponent (`1.0`,
  `1e3`) are rejected, while JavaScript turns them into integers. Nexus never
  publishes such literals.

Not covered: TLS (the transport's job, and the host must verify
certificates), TUF delegations (not used in protocol v1), and the clock.
Expiry depends on the system clock. A clock set far in the future makes
metadata look expired, which fails safe. A clock set in the past only
extends a freeze window up to the timestamp expiry.

## Integration

- [docs/INTEGRATION-CPP.md](../docs/INTEGRATION-CPP.md): mapping a host's HTTP
  stack onto `nexus::HttpTransport`, trust-root bundling, offline behaviour,
  self-update hand-off and licensing, using the Project Xenon launcher as the
  worked example.

## Tests and interop fixtures

The interop fixtures in `fixtures/interop/` are generated by the Nexus
maintainers from the TypeScript reference implementation (`typescript/tuf`)
and committed here:

- `repo/`: 1.root.json, 2.root.json (root keys and timestamp key rotated,
  threshold 2), timestamp, two snapshot and two targets versions.
- `variants/`: 19 tampered repositories, each with its expected error code,
  listed in `manifest.json`. They cover root thresholds, duplicate
  signatures, root version mismatch, forged/unknown/rotated-out timestamp
  keys, tampered targets, expired timestamp, wrong snapshot hash or length,
  snapshot version mismatch, too-large and non-JSON metadata, a `_type`
  mismatch, and timestamp/snapshot/targets rollbacks.
- `states/fast-forward/`: fast-forward attack and recovery by key rotation.
- `downloads/`: target files and `licensing-keys.json`. `responses/`:
  update-check request and responses. `lease/`: a valid lease and four
  invalid ones. `canonical/cases.json`: canonical JSON parity cases.

Keys are generated in memory for each run, and no private key is written.
The fixture clock is fixed at `2026-06-01T00:00:00Z`, and the C++ tests
inject that clock.

The C++ tests (`tests/*.cpp`, 47 cases) cover crypto vectors, canonical JSON
parity (including re-encoding every published metadata file byte for byte),
key IDs, a full refresh through an in-memory fake transport, persistence
across restarts, every tampered variant, fast-forward recovery, expiry,
offline targets, status mapping, offer validation and downgrade rejection,
resumable downloads (interrupted attempts, resume across calls, a server
that ignores Range, retries on 5xx, cancellation, corrupt or oversized
bodies, no token sent to a CDN), update plans, licensing keys and lease
states.

## Known limitations

- Android builds are untested.
- The libcurl adapter has been compiled (`/W4 /WX`, curl 8.23.0 headers) and
  run once end to end on Windows against a local HTTP test server with a
  redirect and a dropped connection. It has not been run against a
  production Nexus server or on Linux.
- No TUF delegations, matching protocol v1.
- The SDK does not wrap installation registration, status, update reports
  or licence activation/refresh calls yet. They are plain JSON requests
  (see [`docs/PROTOCOL.md`](../docs/PROTOCOL.md)) and can be sent through the same
  `HttpTransport` with `Nexus-Protocol: 1`.
