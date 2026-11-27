# Nexus client SDKs

Client-side SDKs for **Nimauria Nexus**, the update distribution and
licensing service used by Nimauria products. Applications embed these SDKs to
discover updates, verify them with [TUF](https://theupdateframework.io/)
metadata, download and install them safely, and (for licensed products)
verify signed licence leases offline.

Apps that embed them include
[Project Xenon](https://github.com/nimauria/Xenon-Recomp) (MIT).

| Folder                                    | What it is                                                                                                                         |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| [`cpp/`](cpp)                             | C++17 SDK (`nexus_client`): TUF client, verified resumable downloads, update plans, lease checks                                   |
| [`typescript/tuf/`](typescript/tuf)       | `@nimauria/nexus-tuf`: TUF 1.0 metadata, canonical JSON and Ed25519 verification (reference code)                                  |
| [`typescript/client/`](typescript/client) | `@nimauria/nexus-client`: Node.js client: update checks, downloads, installer, licensing                                           |
| [`fixtures/interop/`](fixtures)           | Signed test repository and tampered variants shared by both SDKs                                                                   |
| [`docs/`](docs)                           | [Protocol](docs/PROTOCOL.md), [C++ integration](docs/INTEGRATION-CPP.md), [TypeScript integration](docs/INTEGRATION-TYPESCRIPT.md) |

## Trust model

Security comes from **signing keys, not from secret code**. Everything in this
repository is public on purpose:

- Each product's update metadata is signed with Ed25519 keys held by the
  publisher, following TUF 1.0 (root, timestamp, snapshot and targets roles,
  threshold signatures, key rotation through the root chain).
- An application ships its product's root metadata as its trust anchor. The
  SDK accepts a release only if it appears in freshly verified, signed
  metadata, and installs bytes only after their length and SHA-256 match the
  signed target. Rollback, freeze and mix-and-match attacks are rejected.
- The server, the network, mirrors and CDNs are not trusted. A compromised
  server or a man in the middle can at most withhold updates; it cannot make
  a client install something the key holders did not sign.
- Licence leases are signed documents, verified offline against licensing keys
  that are themselves distributed as a signed TUF target.

Reading this code does not help anyone forge an update or a lease: that
requires the private signing keys, which never appear in this repository.

Apps **fail closed for updates** (nothing unverified is ever installed) and
**fail open for running** (an unreachable server or expired metadata never
stops a working installation).

## Forks of free apps

Free, open-source apps (such as Project Xenon) do not lock the update
endpoint. A fork can run its own Nexus-compatible server:

1. Create your own TUF keys and root metadata, and publish signed metadata
   for your releases.
2. Point the SDK at your server (`ServerConfig` in C++, `baseUrl` in
   TypeScript).
3. Ship **your** `1.root.json` as the bootstrap root.

The SDK then trusts only your keys. Without your keys nobody else can publish
updates to your users, and your fork cannot publish updates to the original
app's users either. See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the endpoints
and formats a server must provide.

## Building and testing

### TypeScript

Requires Node.js 24+ and pnpm (the version is pinned in `package.json`; for
example `corepack enable` or `npx pnpm@12.18.0`).

```sh
pnpm install
pnpm check   # tsc --noEmit
pnpm lint    # eslint
pnpm test    # vitest
```

### C++

Requires CMake 3.16+ and a C++17 compiler (MSVC 2022 or later, GCC or Clang).
There are no external dependencies: Monocypher, PicoSHA2 and nlohmann/json
are vendored in `cpp/third_party/`.

```sh
cmake -S cpp -B cpp/out/build -DCMAKE_BUILD_TYPE=Debug
cmake --build cpp/out/build --config Debug --parallel
ctest --test-dir cpp/out/build -C Debug --output-on-failure
```

On Windows, `pnpm test:cpp` (or `node scripts/test-cpp.ts`) finds MSVC and
runs the same build. To use the SDK from another CMake project:

```cmake
add_subdirectory(path/to/nexus-sdk/cpp nexus_client)
target_link_libraries(my_app PRIVATE nexus::client)
```

Tests are only built when `cpp/` is the top-level project. See
[cpp/README.md](cpp/README.md) for options, the API tour and what is
verified.

## Status

Protocol v1. The C++ SDK is built and tested on Windows (MSVC). Linux builds
(GCC and Clang) are set up in CI but have not been verified yet. Android is
planned. The TypeScript packages
are not yet published to npm.

## Contributing and security

Issues and pull requests are welcome. Please report vulnerabilities privately
as described in [SECURITY.md](SECURITY.md), not in public issues.

## Licence

[MIT](LICENSE). Vendored third-party code keeps its own licence; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
