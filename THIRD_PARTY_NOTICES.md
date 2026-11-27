# Third-party notices

The Nexus client SDKs are licensed under the [MIT licence](LICENSE). The C++
SDK vendors the following third-party code, unmodified, in `cpp/third_party/`.
Each folder holds the full licence text and a `VENDOR.md` recording the exact
upstream source and file hashes.

| Component                                         | Version          | Licence                     | Copyright                                                                  | Files                                                                                                             |
| ------------------------------------------------- | ---------------- | --------------------------- | -------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| [Monocypher](https://monocypher.org/)             | 4.0.3            | CC0-1.0 **or** BSD-2-Clause | 2017-2023 Loup Vaillant, 2017-2019 Michael Savage, 2017-2023 Fabio Scotoni | [`cpp/third_party/monocypher/`](cpp/third_party/monocypher) ([LICENCE.md](cpp/third_party/monocypher/LICENCE.md)) |
| [nlohmann/json](https://github.com/nlohmann/json) | 3.12.0           | MIT                         | 2013-2025 Niels Lohmann                                                    | [`cpp/third_party/nlohmann/`](cpp/third_party/nlohmann) ([LICENSE.MIT](cpp/third_party/nlohmann/LICENSE.MIT))     |
| [PicoSHA2](https://github.com/okdshin/PicoSHA2)   | commit `161cb3f` | MIT                         | 2017 okdshin                                                               | [`cpp/third_party/picosha2/`](cpp/third_party/picosha2) ([LICENSE](cpp/third_party/picosha2/LICENSE))             |

Monocypher is dual-licensed; this project uses it under either licence at the
recipient's choice, as Monocypher's own `LICENCE.md` allows. The BSD-2-Clause
option requires that redistributions keep its copyright notice and
disclaimer, which `LICENCE.md` contains.

When you redistribute a binary that links `nexus_client`, include the licence
texts of nlohmann/json and PicoSHA2 (MIT) and, if you rely on the BSD option,
Monocypher's notice.

## TypeScript packages

`@nimauria/nexus-tuf` and `@nimauria/nexus-client` have no third-party runtime
dependencies; they use only Node.js built-in modules. Development tools
(TypeScript, ESLint, Vitest, Prettier, and [tuf-js](https://github.com/theupdateframework/tuf-js)
for the interoperability test) are installed through `package.json` and are
not redistributed in this repository.
