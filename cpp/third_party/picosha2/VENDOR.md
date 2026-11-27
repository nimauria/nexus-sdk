# PicoSHA2 (vendored)

- Upstream: https://github.com/okdshin/PicoSHA2, pinned commit `161cb3fc4170fa7a3eca9e582cebd27cc4d1fe29`.
- Copied from the Project Xenon launcher (`launcher-next/native/third_party/picosha2`), which
  records the same pin and file hash.
- `picosha2.h` SHA-256: `b13c180161ffac8d0adc81e033e493c409457c4d1258ab9781ac80579ba3bdd8`
- Licence: MIT, see `LICENSE`.

Used for SHA-256 (metadata hashes, key IDs, streaming artifact verification).
Checked against FIPS 180-2 / NIST vectors (`""`, `"abc"`, the 448-bit message
and one million `a`) in `cpp/tests/test_crypto.cpp`.
