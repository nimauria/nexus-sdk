# Integrating the C++ SDK

This guide uses the Project Xenon launcher
([github.com/nimauria/Xenon-Recomp](https://github.com/nimauria/Xenon-Recomp))
as the worked example. The SDK itself is documented in
[cpp/README.md](../cpp/README.md); the wire protocol in
[PROTOCOL.md](PROTOCOL.md).

## Project Xenon launcher

The launcher (`launcher-next/native`) already has the pieces that Nexus needs.
This section maps them.

### 1. Transport adapter (`platform/http.*`)

`IHttpClient::get(url, HttpTransfer)` is GET-only, has no request or response
headers beyond `If-None-Match`/ETag, and rejects redirects. Nexus needs a
little more. Add a `NexusHttpTransport : nexus::HttpTransport` next to
`PlatformHttp` that reuses the same handles and timeouts:

| `nexus::HttpRequest`                                                   | WinHTTP (Windows)                                                                              | libcurl (Linux)                                                                                   |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `method` (`GET`/`POST`)                                                | `WinHttpOpenRequest(conn, L"POST", ...)`                                                       | `CURLOPT_POST` + `CURLOPT_POSTFIELDS`                                                             |
| `headers` (`Nexus-Protocol`, `Authorization`, `Range`, `Content-Type`) | `WinHttpAddRequestHeaders` / the headers argument of `WinHttpSendRequest`                      | `CURLOPT_HTTPHEADER`                                                                              |
| `body`                                                                 | `lpOptional` of `WinHttpSendRequest`                                                           | `CURLOPT_POSTFIELDSIZE_LARGE`                                                                     |
| `on_headers(status, headers)`, called once before the body             | after `WinHttpReceiveResponse`: `WINHTTP_QUERY_STATUS_CODE` + `WINHTTP_QUERY_RAW_HEADERS_CRLF` | first write callback: `CURLINFO_RESPONSE_CODE` plus headers collected by `CURLOPT_HEADERFUNCTION` |
| `on_body(data, n)` (return false = abort)                              | the existing `WinHttpReadData` loop, which already streams into `HttpTransfer::write`          | `CURLOPT_WRITEFUNCTION`, the same as today                                                        |
| `max_body_bytes`                                                       | the existing `HttpTransfer::limit` check                                                       | same                                                                                              |
| `cancelled()`                                                          | the existing `HttpTransfer::cancelled`                                                         | `CURLOPT_XFERINFOFUNCTION`                                                                        |
| connection failure                                                     | throw `nexus::Error(ErrorCode::network, ...)`                                                  | same                                                                                              |

`include/nexus/adapters/curl_transport.hpp` is a complete libcurl version of
this mapping that can be used directly on Linux or copied from.

Redirects: Nexus may redirect `/downloads/v1/...` to S3 or a CDN. The SDK
verifies every byte against TUF, so redirects only need the launcher's URL
policy. Extend `allowed_update_url` with the Nexus host and the configured CDN
host, and follow redirects only to those hosts over HTTPS. Do not forward
`Authorization` across hosts (libcurl already refuses to; with WinHTTP, add it
per request rather than per session).

### 2. Where the SDK plugs in (`core/releases.*`, `application/launcher_update_service.cpp`, `network_jobs.cpp`)

Today, `best_release()` picks a GitHub release and the launcher trusts the
asset's `sha256` from the release JSON (`sha256_digest`). With Nexus:

1. Replace the GitHub discovery for the launcher (and later modules/runtime)
   with `UpdateClient::check_and_verify()`. Map the result into the existing
   `launcherUpdate` state: `release.version` becomes `version`, and
   `release.artifact.sha256` (already verified against the signed target)
   becomes `asset.sha256`. Notes, mandatory and security flags come from the
   `ReleaseOffer`.
2. In the download job, call `UpdateClient::download(offer, cache_root/downloads/<id>/package.zip)`
   instead of the plain HTTP download. It resumes interrupted downloads and
   returns only after length + sha256 match the signed target. Store
   `downloadVersion = offer.release.version` and
   `downloadDigest = result.sha256`, exactly as the current code expects.
3. `prepare_update_installation()` stays as it is. `prepare_launcher_update()`
   re-hashes the package against `downloadDigest` before extracting, checks
   `launcher-package.json`, builds its own `plan.json` and the launcher then
   starts `xenon_launcher_updater <plan>`.
4. Keep `newer_version()`/`Version` in the launcher for UI decisions. The SDK
   enforces "strictly newer" independently with the same SemVer precedence.

The Nexus product for Xenon would be `xenon` (or `xenon-launcher-next`) with
components such as `launcher`, `runtime` and one per module. The platform
string maps from `host_key()` (`windows-x64` → `{"windows","x64"}`).

### 3. Trust root bundling

- Ship the product's current `N.root.json` inside the launcher package (for
  example `nexus-root.json` next to `settings-schema.json`). It is covered by
  the package's own file manifest (`files(...)` in `launcher_update.cpp`).
  Load it with `nexus::read_file` and pass it as `bootstrap_root`.
- Keep the `FileTrustStore` in user storage (for example
  `<storage>/nexus/<product>/tuf/`), **not** inside the installation folder.
  The installation folder is replaced by every update, and the store holds
  the rollback-protection state. The store never moves trust backwards past
  the shipped root.
- Root key rotation needs no launcher release: clients follow the
  `2.root.json`, `3.root.json`, ... chain. Newer launcher builds should still
  ship the latest root, so fresh installs start closer to the head.

### 4. Offline behaviour

- `network`/`server_unavailable` (retryable) and `expired`: keep running the
  installed launcher, runtime and modules. Retry at the policy
  `checkIntervalSeconds`. Never install anything when `check_and_verify`
  throws.
- `TufClient::offline_targets()` returns the last verified targets with an
  `expired` flag. Use it with `verify_target_file()` to check or repair
  already-installed modules offline. Never use it to accept new releases.
- For restricted products, leases are checked offline until `validUntil`
  (see Licensing). Xenon is free (`licensingMode: none`) and never needs a
  token or lease.

### 5. Bootstrapper / self-update flow

The running launcher must never overwrite its own executable or DLLs:

1. The launcher calls `check_and_verify` and then `download` into its cache.
2. Optionally, `make_update_plan(...)` + `write_update_plan(path, plan)`
   records the verified hand-off (`nexus.update-plan`, format 1; the JSON
   shape is documented in `include/nexus/update_plan.hpp`): product,
   component, from/to version, release ID, target path, absolute package
   path, length, sha256, `selfUpdate`, and the TUF root/targets versions used.
3. For Xenon, the existing `prepare_launcher_update()` turns the verified
   package into Xenon's own workspace and `plan.json` (owner check, payload
   file list, parent process identity). The UI process starts
   `xenon_launcher_updater <workspace>/plan.json` and exits.
4. The updater waits for the parent to exit, moves the old installation to
   `backup`, moves the payload into place, starts the new launcher and waits
   for its `ready.json` receipt. On failure it rolls back. This is the
   existing `apply_launcher_update()`.
5. An updater that consumes the Nexus `UpdatePlan` directly (for example a
   future product, or a Linux AppImage swap) should call
   `nexus::read_update_plan()` + `nexus::verify_staged_package()` right
   before installing, because the file may have changed since the launcher
   verified it.
6. After the receipt, report the result with
   `POST /api/installations/v1/reports` (`NexusClient::report_update`, or a
   plain JSON POST through the same transport).

### 6. Modules and runtime components

- Publish the runtime and each module as Nexus components. Send their
  installed versions in `installedComponents`. When a launcher release needs
  a newer runtime, the server lists it in `update.requires`, and
  `check_and_verify` returns those offers first, each validated the same way.
- Module and runtime packages need no process hand-off. Download them with
  the SDK, then install them with the existing `install_jobs` path (extract
  to a staging folder, swap). Verify installed packages later with
  `verify_target_file()` against the online or offline targets.

### 7. Android notes

- Build with NDK r23+ (full `std::filesystem`). The core has no platform
  code. Implement `HttpTransport` with libcurl (pass a CA bundle via
  `CurlTransport::Options::ca_bundle`) or forward to Java/Kotlin
  (`HttpURLConnection`/OkHttp) over JNI, streaming chunks into `on_body`.
- Put the trust store in `Context.getFilesDir()`. Write staging files to app
  storage.
- An APK cannot replace itself. Launcher updates go through the Play Store or
  `PackageInstaller`. Use the SDK for runtime and module content, and for
  checking that an APK update exists.

## Licensing (restricted products)

```cpp
tuf.refresh();
auto keys = nexus::fetch_licensing_keys(transport, config, tuf, store); // signed target nexus/licensing-keys.json
// offline: auto keys = nexus::cached_licensing_keys(tuf, store);
auto lease = nexus::verify_lease(lease_json, keys, installation_id, "<product>", nexus::system_now());
switch (lease.state) { case nexus::LeaseState::valid: ...; case nexus::LeaseState::refresh_due: /* POST /api/licensing/v1/lease */ ...; case nexus::LeaseState::expired: case nexus::LeaseState::invalid: /* apply product enforcement */ ; }
```

Licensing keys are trusted only through the signed TUF target. They are
fetched from `/downloads/v1/{product}/{sha256}/licensing-keys.json`, checked
against the target's length and sha256, and cached in the trust store. The
cache is re-verified against the last verified targets when loaded offline.
`verify_lease` checks `_type`, `spec`, the signature (canonical JSON),
`installationId`, the product (when given) and the timestamps, then returns
`valid`, `refresh_due`, `expired` or `invalid`. The licence `status` and
`features` are reported, and the product decides how to enforce them.

## Licensed products (lockdown)

A product with `licensingMode` `optional` or `required` (Xenon is free and
is not affected) must use `nexus::NexusClient` (`nexus/client.hpp`) instead
of calling the API itself. The server refuses unsigned requests from its
installations, and the client must verify every response.

1. Create one `NexusClient` with the same transport, a `FileTrustStore` in
   per-user storage, the shipped root and `options.licensed = true`. Use it
   for every Nexus call of the product, including update checks and
   downloads (`check_for_update`, `download`).
2. On first start, call `register_installation`. It generates the Ed25519
   installation key, proves possession over a server challenge, and stores
   the key and token owner-only (mode 0600, or a user-only DACL on Windows;
   no DPAPI or keyring). Never copy these files to another machine: Nexus
   treats a second copy of an installation as a clone.
3. `activate(key)` binds the licence to a device key. Afterwards, call
   `verify_lease()` at start-up. It works offline. With the network it
   renews a lease whose signing key was revoked, and it re-syncs key sets
   older than `metadata_max_age_seconds` (1 hour by default). Call
   `refresh_lease()` when the state is `refresh_due`. It sends the lease
   sequence, and optionally an `IntegrityReport` built with
   `nexus::tree_digest` over the installed files.
4. Handle `response_signature_invalid` and `endpoint_not_allowed` like a
   failed update check: keep running and retry later. On
   `installation_key_missing`, register again. Read the server's reason
   from `Error::server_code()`.
5. If the product publishes TLS pins in `nexus/endpoints.json`, enforce
   them in the transport (`client.endpoints()->pins`). The SDK does not pin
   by itself.

See [cpp/README.md](../cpp/README.md) ("Licensed products") for the
details, and [PROTOCOL.md](PROTOCOL.md) for the wire formats.

## Official build verification

`nexus::NexusClient::verify_installation` (`nexus/verify.hpp`) checks
installed files against the signed targets the client trusts. Free products
such as Xenon need no registration or licence for it.

```cpp
#include "nexus/nexus.hpp"

nexus::NexusClient client(options); // same transport, store and shipped root as for updates

// Right after a verified install of a tar.gz package (archive paths "xenon-1.2.0/..."):
const auto baseline = nexus::installed_tree(install_dir, "xenon-1.2.0/");
// ...store baseline.files (path + sha256) with the installation; optional.

nexus::VerifyInstallationOptions check;
check.directory = install_dir;
check.path_prefix = "xenon-1.2.0/";
check.component = "launcher";
check.version = "1.2.0";
check.platform = nexus::Platform{"windows", "x64"};
check.baseline = stored_baseline; // std::vector<nexus::TreeFile>; used only if it matches the signed tree digest
const auto result = client.verify_installation(check);
switch (result.status) {
case nexus::VerificationStatus::official: /* identical to the signed release */ break;
case nexus::VerificationStatus::modified: /* offer a repair (re-download) */ break;
case nexus::VerificationStatus::revoked:  /* Nexus revoked/withdrew it: ask to update */ break;
case nexus::VerificationStatus::unknown:  /* not a release in the signed metadata */ break;
}
for (const auto &file : result.files)
  log(file.path, nexus::to_string(file.status), file.reason);

// A single downloaded file:
nexus::VerifyInstallationOptions download;
download.files = {downloaded_zip};
client.verify_installation(download);
```

- `official` means the bytes, or the installed tree of a tar.gz package (via
  the signed `treeDigest`), equal a target in the current signed metadata.
  With `component` and `version`, a file with the release's file name but
  other bytes is `modified` rather than `unknown`.
- Per file, `missing` and `added` appear when an authenticated baseline is
  given; without one, a modified tree reports its files as `unknown`.
- `offline = true` uses the last verified metadata and makes no request;
  expired metadata never yields `official`.
- Online, hashes that are not in the signed targets are looked up with
  `GET /api/distribution/v1/verify/{sha256}` (`check_revocation = false` to
  skip). Only `revoked` is taken from the answer; `result.revocation` says
  whether Nexus answered. The publisher must enable public verification for
  the product; otherwise Nexus answers `unknown`.
- Only tar.gz packages carry a signed tree digest. Xenon's zip packages can
  be checked as downloaded files, not once extracted.
- Run it off the UI thread (it hashes files and may use the network), like
  every `NexusClient` call.

This is not DRM: a modified launcher can skip the check or fake the badge.
Show the result, offer a repair, and never refuse to run because of it.

## Pointing a fork at another server

Free products such as Xenon do not lock the endpoint. A fork can run its own
Nexus-compatible server: set `ServerConfig`'s base URL to that server and ship
the fork's own `1.root.json` as `bootstrap_root`. The SDK then trusts only
metadata signed by the fork's keys. See the main [README](../README.md).
