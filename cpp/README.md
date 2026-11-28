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
| `response_signature_invalid`, `endpoint_not_allowed`, `api_keys_unavailable`                                  | Lockdown of a licensed product (see below): the response or endpoint cannot be trusted.  | Do not use the response. Keep running.                                |
| `installation_key_missing`, `not_registered`                                                                  | The installation key is missing, or no installation is registered.                       | Register (again).                                                     |
| `licensing_keys_unavailable`, `lease_invalid`                                                                 | No verified licensing keys, or Nexus returned a lease that does not verify.              | Apply the product's licence enforcement; retry later.                 |

## Licensed products: `NexusClient` (lockdown)

Products with `licensingMode` `optional` or `required` are locked down by
the server ([`docs/PROTOCOL.md`](../docs/PROTOCOL.md), "Lockdown"): installations need an
Ed25519 installation key, every installation request must be signed and
every API response is signed. `nexus::NexusClient` (`nexus/client.hpp`)
implements the complete client side, matching the TypeScript client:

```cpp
#include "nexus/nexus.hpp"

MyTransport transport;                                        // nexus::HttpTransport
nexus::FileTrustStore store(user_storage / "nexus" / "studio"); // per user, not in the install folder
nexus::NexusClientOptions options;
options.transport = &transport;
options.store = &store;
options.base_url = "https://updates.example.org";
options.product = "studio";
options.bootstrap_root = shipped_root_json_bytes;              // trust anchor
options.user_agent = "Studio/1.4.0";
options.licensed = true;  // licensingMode optional/required. Never for free products.
nexus::NexusClient client(std::move(options));

if (!client.load_installation())
  client.register_installation({"stable", {"windows", "x64"}, "1.4.0"}); // key + challenge/proof
auto result = client.check_for_update(request);   // signed request, verified response, TUF-checked offers
for (const auto &offer : result.downloads)
  client.download(offer, staging / offer.release.artifact.filename);
client.activate(licence_key);                      // lease bound to a device key
auto lease = client.verify_lease();                // works offline; see the states below
client.refresh_lease(integrity_report);            // sends leaseSequence (+ optional A7 attestation)
```

What `NexusClient` does:

- **A6, installation key and signed requests.** `register_installation`
  generates an Ed25519 key pair in software (OS CSPRNG, never hardware
  identifiers), fetches a single-use challenge, sends `publicKey`,
  `challenge` and `proof` and checks that the returned `keyId` is its key.
  Every later request of the installation, including TUF metadata requests,
  carries `Nexus-Signature: keyid=...,ts=...,nonce=...,sig=...` over
  `nexus-req:v1\nMETHOD\npath?query\nts\nnonce\nsha256(body)`, with a fresh
  nonce each time. If the product status is not known yet, a server answer of
  `installation_key_required` makes it register again with a key.
- **A5, signed responses.** Every API request carries `Nexus-Request-Nonce`.
  A 2xx response is used only after its `Nexus-Response-Signature` verifies
  for that nonce with a key from the signed target `nexus/api-keys.json`.
  Otherwise the call fails with `response_signature_invalid`. A signature by
  an unknown key triggers one metadata refresh. A key set older than
  `metadata_max_age_seconds` (default 1 hour, at most 7 days, measured on the
  A8 clock) is re-synced before a response is trusted. If that refresh fails,
  the response is discarded.
- **A2, endpoints.** The configured `base_url` must be listed in the signed
  `nexus/endpoints.json` (scheme, host, port and path; trailing slashes and
  default ports ignored), otherwise nothing is sent (`endpoint_not_allowed`).
  Downloads are only accepted from its `downloads` origins. `endpoints()`
  returns the document, including the TLS `pins` for the transport.
- **A7, integrity.** `nexus::tree_digest(files)` computes the package tree
  digest. Pass an `IntegrityReport` to `report_status` or `refresh_lease`.
- **A8, trusted time.** The client keeps the highest of the local clock,
  verified response times and lease issue times, persisted in the store.
  TUF and lease expiry never use an earlier clock. A local clock more than
  24 h behind it turns a valid lease into `refresh_due` / `clock_behind`.
- **C, revocations.** The signed `nexus/revocations.json` is synced with
  every metadata refresh. A lease whose licence it lists is `invalid` /
  `licence_revoked`, offline too. `refresh_lease` sends the
  `leaseSequence` of the held lease, for clone detection.
  `nexus/licensing-keys.json` is re-synced with every metadata refresh of a
  client that uses licensing, and by `verify_lease` once the set is older
  than `metadata_max_age_seconds` (when the network is allowed). A lease
  signed only by a key that the signed set no longer lists is `invalid` /
  `signing_key_revoked`, even offline. For the cached lease, the client
  renews it once online and reports the renewed lease.

`verify_lease` uses the TypeScript client's rules and reason codes
(`nexus::evaluate_lease`). A suspended or revoked licence status makes the
lease invalid there, while the older `nexus::verify_lease` only reports the
status.

Every document is checked against its signed TUF target (length and
SHA-256), and an older document `version` than the cached one is refused
(`rollback`). Lockdown is switched on by `licensed`, or automatically, and
for good, once verified targets list `nexus/api-keys.json`.

**Free products are unaffected.** `UpdateClient` / `TufClient` behave
exactly as before. A `NexusClient` for a free product sends no signature
headers once the product status is known, and stores no state besides TUF
metadata and its credentials. The only exception is the first update check
without cached metadata: it carries a nonce and refreshes the metadata to
learn the status, like the TypeScript client.

**State and secrets.** `NexusClient` keeps its state in the `TrustStore`
under the names `installation`, `installation-key`, `device-key`,
`lease` (secrets, saved with `TrustStore::save_secret`), `api-keys`,
`endpoints`, `revocations`, `licensing-keys`, `licensing-keys-dropped`,
`time` and `key-sync`. `FileTrustStore` writes secrets owner-only: mode
0600 on POSIX, and on Windows a protected DACL for the current user and
SYSTEM. They are not encrypted at rest; DPAPI or an OS keyring is out of
scope. A host that needs it can implement `TrustStore::save_secret` and
`load` itself. `NexusClient` is not thread-safe: use one instance per
thread or serialise calls.

New error codes: `response_signature_invalid`, `endpoint_not_allowed`,
`api_keys_unavailable`, `installation_key_missing` (the stored credentials
belong to a keyed installation whose key is missing: register again),
`not_registered`, `licensing_keys_unavailable` and `lease_invalid`.
`Error::server_code()` carries the server's `error.code`, for example
`installation_key_required`, `invalid_challenge` or `request_clock_skew`.

The building blocks are public in `nexus/lockdown.hpp`: `InstallationKey`,
`request_signing_message`, `check_response_signature`, `parse_endpoints`,
`parse_api_keys`, `parse_revocations`, `endpoint_key` and `tree_digest`.

## Official build verification

`NexusClient::verify_installation(VerifyInstallationOptions)`
(`nexus/verify.hpp`, also included by `nexus/nexus.hpp`) hashes
`options.files` and/or the installed tree of `options.directory` and checks
them against the signed targets the client already verifies (refreshed
first; `offline` uses the last verified metadata). It returns
`InstallationVerification` with `status` `official`, `modified`, `unknown`
or `revoked` and per-file `FileVerification` entries (`official`,
`modified`, `unknown`, `revoked`, `missing`, `added`). It works for free
products without registration.

- `installed_tree(directory, path_prefix)` hashes every regular file
  (symbolic links are skipped) into the input of `tree_digest`. Record its
  files right after a verified install and pass them as `baseline`: a
  baseline is used only when its tree digest equals the signed one, and
  then a modified tree reports which files changed.
- Hashes that are not in the signed targets are looked up with
  `GET /api/distribution/v1/verify/{sha256}?product=` (unless offline or
  `check_revocation` is false); the answer can only produce `revoked`.
- `evaluate_installation` is the pure rule set, tested against
  `fixtures/interop/verification/cases.json` together with the TypeScript
  SDK.
- Not DRM: a modified binary can skip or fake the check. It detects
  corruption and repackaging, and lets an unmodified client show that it is
  genuine.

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
  update-check request and responses. `lease/`: a valid lease, four
  invalid ones, and device-bound, suspended and sequenced leases.
  `canonical/cases.json`: canonical JSON parity cases.
- `lockdown/vectors.json`: the lockdown, computed by the TypeScript
  client. It holds request signatures, which must be byte-identical because
  Ed25519 is deterministic, the registration proof, response signatures
  (valid, tampered, replayed, unknown key and malformed headers),
  `Nexus-Signature` parameter parsing, endpoint keys and origins, tree
  digests, signed documents (valid and refused), lease evaluations,
  activation challenges and device key ids, and report sanitising. The
  request signatures use two well-known test keys whose seed is
  `sha256(label)`. The labels are in the file; never use these keys
  outside tests.

Keys are generated in memory for each run, and no private key is written.
The fixture clock is fixed at `2026-06-01T00:00:00Z`, and the C++ tests
inject that clock.

The C++ tests (`tests/*.cpp`, 67 cases) cover crypto vectors, canonical JSON
parity (including re-encoding every published metadata file byte for byte),
key IDs, a full refresh through an in-memory fake transport, persistence
across restarts, every tampered variant, fast-forward recovery, expiry,
offline targets, status mapping, offer validation and downgrade rejection,
resumable downloads (interrupted attempts, resume across calls, a server
that ignores Range, retries on 5xx, cancellation, corrupt or oversized
bodies, no token sent to a CDN), update plans, licensing keys and lease
states. For the lockdown they cover the `lockdown/vectors.json` parity
vectors and `NexusClient` against an in-memory licensed server
(`tests/fake_nexus.hpp`): registration, signed requests, forged, replayed
and unsigned responses, endpoints, API and licensing key revocation, key-set
age, the time high-water mark, lease sequence, integrity, revocations,
owner-only secret files and free products left unchanged.

## Known limitations

- Android builds are untested.
- The libcurl adapter has been compiled (`/W4 /WX`, curl 8.23.0 headers) and
  run once end to end on Windows against a local HTTP test server with a
  redirect and a dropped connection. It has not been run against a
  production Nexus server or on Linux.
- No TUF delegations, matching protocol v1.
- `NexusClient` exposes the TLS public-key pins of `nexus/endpoints.json`
  (A3) through `endpoints()`, but does not enforce them: pinning belongs to
  the host's `HttpTransport`.
- Secrets in `FileTrustStore` are protected by file permissions only (no
  DPAPI or keyring encryption).
- `NexusClient` is synchronous and not thread-safe.
- `verify_installation` checks installed trees only for tar.gz packages (the
  only ones with a signed tree digest), and cannot detect a binary that skips
  or fakes the check.
