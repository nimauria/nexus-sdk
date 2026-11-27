# Monocypher (vendored)

- Version: **4.0.3**
- Source: https://monocypher.org/download/monocypher-4.0.3.tar.gz
  (release tag https://github.com/LoupVaillant/Monocypher/releases/tag/4.0.3)
- Tarball SHA-512 (matches the published
  https://monocypher.org/download/monocypher-4.0.3.tar.gz.sha512):
  `40904ada5c7ee4f7741733e38b69a30a4b0561cbffba5ffe7c2dce16136d540251ec0d9056ff606510d3b5b708fb8a40db7e0870d4a0b2dc17ba2bfb880f8965`
- Tarball SHA-256: `8cc9bc341a66249016db9bd70e9142d8d0aef9945973744b1ac05dbc55d8ee66`
- Licence: dual CC0-1.0 / BSD-2-Clause, see `LICENCE.md` (copied verbatim from the tarball).
- Retrieved: 2026-11-26.

Files copied unmodified from the tarball:

| File | From | SHA-256 |
| --- | --- | --- |
| `monocypher.c` | `src/monocypher.c` | `57eb914fc88136119bd41655cccb8c250048bf54d470540625186f8ab16f64be` |
| `monocypher.h` | `src/monocypher.h` | `c494da712122da7ff679fdcf318a5317e84972b6c950fe9d896212947797facd` |
| `monocypher-ed25519.c` | `src/optional/monocypher-ed25519.c` | `60fce3578fb00b00da96490653d993c4cb427b1e1be38183285c66e04d22cc18` |
| `monocypher-ed25519.h` | `src/optional/monocypher-ed25519.h` | `abc4fad381879f5c29176ebe014b9189956b3dfe0a3e36459b6990bc57212380` |
| `LICENCE.md` | `LICENCE.md` | `5f8360e4c06ddcc584bdb4b210c6af824c4bb301e6a9a521869b6d90795ca4b3` |

The Nexus SDK uses only `crypto_ed25519_check` (RFC 8032 Ed25519 with SHA-512,
from the optional `monocypher-ed25519` module). It is checked against RFC 8032
§7.1 test vectors in `cpp/tests/test_crypto.cpp`. No other Monocypher
functionality is exposed. To upgrade, replace the four source files from a new
official release tarball, verify its published checksum and update this file.
