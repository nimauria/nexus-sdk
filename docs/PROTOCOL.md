# Nexus client protocol v1

This document is the public contract between a Nexus server and its clients:
the TypeScript SDK (`typescript/client`, `typescript/tuf`), the C++ SDK
(`cpp/`) and any independent client. It covers only what a client sends and
receives. How a server is operated or administered is out of scope.

Changes to protocol v1 are additive: clients must ignore unknown JSON fields,
unknown `custom.nexus` fields and unknown response headers.

## Conventions

- Every client request carries `Nexus-Protocol: 1`. A server that does not
  support the requested protocol answers HTTP 400 `unsupported_protocol` with
  `details.supported: [1]`.
- Errors always use
  `{ "error": { "code", "message", "requestId", "details"? } }`. Every
  response carries an `X-Request-Id` header. 429 responses carry
  `Retry-After`.
- JSON request bodies use `Content-Type: application/json`.
- Timestamps are ISO 8601 UTC strings ending in `Z`. TUF expiry fields use
  exactly `YYYY-MM-DDTHH:MM:SSZ`.
- Slugs (product, component, channel) match `^[a-z][a-z0-9-]*[a-z0-9]$`.
- Versions are either SemVer (`MAJOR.MINOR.PATCH[-pre]`) or `dotted` (1 to 8
  numeric components such as `1.6.1.5`, optional `-pre`). Build metadata
  (`+build`) is not allowed. Precedence: numeric components left to right
  (missing trailing components count as zero), then a release ranks above its
  prereleases, then prerelease identifiers compare as in SemVer §11.
- base64url is always without padding.

## Client surfaces

| Surface            | Base path               |
| ------------------ | ----------------------- |
| Update discovery   | `/api/distribution/v1`  |
| Installations      | `/api/installations/v1` |
| Licensing          | `/api/licensing/v1`     |
| Artifact downloads | `/downloads/v1`         |

Artifact downloads may be redirected to object storage or a CDN. Clients
verify every byte against signed TUF metadata, so the download host is not
trusted. Credentials are never forwarded to another origin.

## Products and authentication

- `public` products: update checks, TUF metadata and downloads work
  anonymously. Anonymous update reports are accepted for free products only.
- `restricted` products: requests need an installation token whose
  installation holds an active licence activation for the product.
- Other products are not served to clients.
- **Free products** (`licensingMode: none`, e.g. Project Xenon) use only the
  baseline: signed TUF metadata, verified downloads and downgrade protection.
- **Licensed products** (`licensingMode` `optional` or `required`) also use
  the [lockdown extensions](#lockdown-extensions-licensed-products-only):
  installation keys, signed requests, signed responses, a signed endpoint
  list and a revocation list.

An installation token has the form `nxi_<installationId>.<secret>`. It is
returned once by registration. Clients store it owner-only and send it as
`Authorization: Bearer <token>`, only to the Nexus API origin.

## Endpoints

### Update discovery

`POST /api/distribution/v1/products/{product}/updates/check`

Request:

```json
{
  "protocol": 1,
  "component": "launcher",
  "installedVersion": "1.1.0",
  "channel": "stable",
  "platform": { "os": "windows", "arch": "x64" },
  "updaterVersion": "1.0.0",
  "installedComponents": { "runtime": "1.9.0" },
  "cohortKey": "<uuid>"
}
```

`installedVersion` is `null` for a fresh install. `updaterVersion`,
`installedComponents` and `cohortKey` are optional.

Response (`ReleaseOffer` is described below):

```text
{
  "protocol": 1,
  "product": "xenon",
  "component": "launcher",
  "channel": "stable",
  "checkedAt": "2026-06-01T00:00:00.000Z",
  "status": "update_available",
  "installedRevoked": false,
  "eligibilityExpired": false,
  "update": {
    "release": ReleaseOffer,
    "stepping": false,
    "mandatory": false,
    "requires": [ReleaseOffer, ...]
  },
  "blocked": null,
  "policy": {
    "mode": "approval",
    "checkIntervalSeconds": 21600,
    "maintenanceWindows": [],
    "maxDeferralDays": 30,
    "securityBypassesEligibility": true
  },
  "metadata": { "baseUrl": "<url of the product's TUF repository>", "rootVersion": 2 }
}
```

- `status` is `up_to_date`, `update_available` or `blocked`. `update` is set
  only for `update_available`; `blocked` (with `reason`, `detail` and an
  optional `minimumUpdaterVersion`) only for `blocked`.
- `requires` lists releases that must be installed first, in order.
- `ReleaseOffer`:

  ```json
  {
    "releaseId": "<uuid>",
    "component": "launcher",
    "version": "1.2.0",
    "publishedAt": "...Z",
    "security": false,
    "mandatory": false,
    "title": "...",
    "notes": "...",
    "knownIssues": "",
    "installNotes": "",
    "rollbackNotes": "",
    "artifact": {
      "targetPath": "launcher/1.2.0/xenon-launcher-1.2.0-windows-x64.zip",
      "filename": "xenon-launcher-1.2.0-windows-x64.zip",
      "length": 204923,
      "sha256": "<64 lowercase hex>",
      "url": "/downloads/v1/xenon/<sha256>/xenon-launcher-1.2.0-windows-x64.zip",
      "platform": { "os": "windows", "arch": "x64" },
      "mediaType": "application/zip"
    }
  }
  ```

The offer is a hint only; see
[Client verification rules](#client-verification-rules).

### TUF metadata

`GET /api/distribution/v1/products/{product}/tuf/{name}`, where `name` is
`{n}.root.json`, `timestamp.json`, `{n}.snapshot.json` or `{n}.targets.json`
(consistent snapshots). A root version that does not exist returns 404, which
ends the root-rotation walk.

### Artifact downloads

`GET /downloads/v1/{product}/{sha256}/{filename}` returns the artifact bytes.
It supports `Range` requests, `ETag` (the sha256) and immutable caching. For
restricted products the offer's `url` carries a short-lived download token as
a query parameter; clients treat the URL as opaque and resolve relative URLs
against the downloads base URL. The signed documents `licensing-keys.json`,
`endpoints.json`, `api-keys.json` and `revocations.json` are served here by
the sha256 of their signed target, without a token.

### Official build verification

`GET /api/distribution/v1/verify/{sha256}?product={slug}`: anonymous, rate
limited (429 with `Retry-After`), `Cache-Control: no-store`. `{sha256}` is 64
hex digits (any case); `product` is optional.

```json
{
  "sha256": "<hex>",
  "status": "official",
  "checkedAt": "2026-06-01T00:00:00.000Z",
  "matches": [
    {
      "product": "xenon",
      "productName": "Project Xenon",
      "component": "launcher",
      "version": "1.2.0",
      "channels": ["stable"],
      "platform": { "os": "windows", "arch": "x64" },
      "filename": "xenon-launcher-1.2.0-windows-x64.zip",
      "targetPath": "launcher/1.2.0/xenon-launcher-1.2.0-windows-x64.zip",
      "kind": "package",
      "matchedBy": "sha256",
      "releaseStatus": "published"
    }
  ],
  "metadata": [
    {
      "product": "xenon",
      "targetsVersion": 42,
      "expires": "2026-08-30T00:00:00Z"
    }
  ]
}
```

- `official`: the hash is the sha256 of a release target, or the signed
  `treeDigest` of a tar.gz package target (`matchedBy: "treeDigest"`), in
  the product's current, verified targets metadata.
- `revoked`: it belongs to a release that was published and later revoked
  or withdrawn (`releaseStatus` `revoked` or `withdrawn`).
- `unknown`: no match. Servers answer only for products whose publisher
  enabled public verification, so `unknown` also covers products that did
  not, private products and unpublished releases.

The answer is not a trust decision for clients: SDKs accept a file only
when it matches their own verified targets, and use this endpoint only to
report `revoked` for hashes that do not. Servers also serve a page at
`/verify` that hashes a file in the browser and calls this endpoint.

### Installations

- `GET /api/installations/v1/challenge` returns `{ "challenge", "expiresAt" }`:
  a short-lived, single-use registration challenge (32 random bytes,
  base64url, 43 characters).
- `POST /api/installations/v1/register` (anonymous), `201`:

  ```text
  { "protocol": 1, "product", "channel", "platform",
    "version": "<version>|null", "components"?: { "<component>": "<version>" },
    "updaterVersion"?: "<version>|null",
    "publicKey"?, "challenge"?, "proof"? }
  → { "installationId", "token", "cohortKey", "keyId" }
  ```

  `publicKey`, `challenge` and `proof` are required for licensed products
  ([installation keys](#installation-keys)) and ignored for free products,
  which get `keyId: null`.

- `POST /api/installations/v1/status` (installation token):
  `{ "version", "channel", "platform", "components"?, "updaterVersion"?, "health"?: "healthy|degraded|failing|unknown", "integrity"? }`
  returns `{ "ok": true, "integrity"? }` (see
  [integrity attestation](#integrity-attestation)).
- `POST /api/installations/v1/reports`, `202`:
  `{ "product", "releaseId", "fromVersion": "<version>|null", "toVersion", "status": "started|succeeded|failed|rolled_back", "errorCode"?, "errorMessage"?, "durationMs"?, "cohortKey"? }`
  returns `{ "id", "releasePaused" }`. `releasePaused: true` means the
  server has paused the rollout of that release. Anonymous reports are
  accepted for public free products; licensed products need a signed
  installation request. Clients strip paths, URLs and e-mail addresses from
  `errorMessage` and keep it to at most 500 characters.

### Licensing (restricted products)

All licensing calls need the installation token (and, for licensed products,
a [request signature](#signed-requests)).

- `POST /api/licensing/v1/activate`:
  `{ "licenceKey", "devicePublicKey": "<base64url raw Ed25519>|null", "deviceProof": "<base64url signature>|null" }`
  returns `{ "lease": Lease, "licence": {...} }`. `deviceProof` is the device
  key's Ed25519 signature over the UTF-8 string
  `nexus-activation:v1:<installationId>:<LICENCE-KEY-IN-UPPERCASE>` (the key
  trimmed, then upper-cased).
- `POST /api/licensing/v1/lease`:
  `{ "licenceId"?: "<uuid>|null", "leaseSequence"?: <int>|null, "integrity"? }`
  returns `{ "lease", "licence", "integrity"? }`. `leaseSequence` is the
  `sequence` of the lease the client holds.
- `POST /api/licensing/v1/deactivate`: `{ "licenceId"?: "<uuid>|null" }`
  returns `{ "deactivated": <n> }` and releases the seat.

Licensing errors a client should handle:

| Status | Code                                                                             | Meaning                                                   |
| ------ | -------------------------------------------------------------------------------- | --------------------------------------------------------- |
| 404    | `invalid_licence`                                                                | Unknown key, or a key for another product.                |
| 429    | `too_many_attempts`                                                              | Too many invalid attempts; wait for `Retry-After`.        |
| 409    | `activation_limit`                                                               | No free seat.                                             |
| 409    | `transfer_cooldown` (`details.retryAfter`), `transfer_limit`                     | The seat transfer needs to wait or needs manual approval. |
| 403    | `licence_suspended`, `licence_revoked`, `licence_expired`, `licence_not_started` | The licence cannot be used now.                           |
| 403    | `installation_under_review`                                                      | Lease renewal is held (see integrity attestation).        |

A licence can also be suspended by the publisher; the next lease then
reports `status: "suspended"`.

## TUF repository layout (one repository per product)

Standard TUF 1.0.31 top-level roles (root, timestamp, snapshot, targets).
Keys are Ed25519 (`keytype` and `scheme` `ed25519`, public key as hex).
Metadata is signed over OLPC canonical JSON with ASCII-only object keys.
`consistent_snapshot` is `true`. There are no delegations in v1.

Target paths are `{component}/{version}/{filename}`, plus the reserved
`nexus/*` targets below. Filenames match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
Each release target:

```json
{
  "length": 123,
  "hashes": { "sha256": "<hex>" },
  "custom": {
    "nexus": {
      "releaseId": "<uuid>",
      "component": "launcher",
      "version": "1.2.0",
      "channels": ["stable"],
      "platform": { "os": "linux", "arch": "x64" },
      "kind": "package",
      "security": false,
      "treeDigest": "<hex>"
    }
  }
}
```

`treeDigest` is present for `.tar.gz` packages only (see
[integrity attestation](#integrity-attestation)).

Reserved targets:

| Target                      | Products | Content                                                                     |
| --------------------------- | -------- | --------------------------------------------------------------------------- |
| `nexus/licensing-keys.json` | all      | `{ "keys": [TufKey, ...] }`: clients trust licensing keys only through this |
| `nexus/endpoints.json`      | licensed | [Signed endpoint configuration](#signed-endpoint-configuration)             |
| `nexus/api-keys.json`       | licensed | [Response-signing keys](#signed-responses)                                  |
| `nexus/revocations.json`    | licensed | [Revocation list](#revocation-list)                                         |

The last three ("protection documents") carry
`custom: { "nexus": { "kind": "protection", "document": "endpoints"|"api-keys"|"revocations", "version": n } }`.
Their files are canonical JSON. Every content change publishes a higher
`version`, and clients refuse a document whose `version` is lower than the
one they hold (`metadata_rollback`).

Metadata size limits applied by the reference clients: root 512 KiB,
timestamp 16 KiB, snapshot 4 MiB, targets 64 MiB.

### Bootstrap and key rotation

Each product client ships that product's `1.root.json` (or a later root) as
its trust anchor. Root keys rotate through the TUF root chain: every new root
must be signed by a threshold of the previous root's keys and of its own keys.
A stored root never moves behind the shipped one.

## Client verification rules

- An update offer is accepted only if its `targetPath` exists in freshly
  verified targets metadata, and the target's length, sha256 and
  `custom.nexus.component`/`version` (and `releaseId`/`platform` when
  present) match the offer.
- Downloaded bytes must match the signed length and sha256 before they are
  used. Partial downloads stay under a temporary name until they match.
- Clients never automatically install a version that is not strictly newer
  than the installed one.
- Clients fail closed for updates (nothing unverified is installed) and fail
  open for running (an unreachable server, expired metadata or a failed check
  never stops the installed version from running).

## Licence lease (signed document)

TUF-style envelope `{ "signed": {...}, "signatures": [{ "keyid", "sig" }] }`,
signed over canonical JSON by a licensing key:

```json
{
  "_type": "nexus-licence-lease",
  "spec": 1,
  "leaseId": "<uuid>",
  "licenceId": "<uuid>",
  "product": "<product slug>",
  "installationId": "<uuid>",
  "deviceKeyId": "<hex>|null",
  "licenceType": "perpetual",
  "status": "active",
  "features": [],
  "channels": null,
  "issuedAt": "...Z",
  "refreshAfter": "...Z",
  "validUntil": "...Z",
  "licenceExpiresAt": "...Z|null",
  "updateEligibleUntil": "...Z|null",
  "supportUntil": "...Z|null",
  "sequence": 3
}
```

- A client checks `_type`, `spec`, the signature against the licensing keys,
  `installationId`, the product, the device key (`deviceKeyId` is the TUF key
  ID of the device's Ed25519 public key, or its plain SHA-256) and the
  timestamps.
- A lease is valid offline until `validUntil`; the offline window is set per
  product or licence. After `refreshAfter` the client should refresh it.
- The licensing keys are those of `nexus/licensing-keys.json` as of the
  client's last metadata refresh. Clients that hold a lease re-sync that
  document with every metadata refresh and, when online, once their copy is
  older than a bound (1 hour by default in the TypeScript SDK).
- A lease signed only by a key that the current set no longer lists (a
  revoked licensing key) is invalid (`signing_key_revoked`), offline too: its
  contents can no longer be trusted. The client renews it online
  (`POST /api/licensing/v1/lease`) and treats it as invalid until that
  succeeds. A client that cannot reach the server cannot learn of a
  revocation and keeps the offline rules above.
- `sequence` increases with every lease issued for an activation. Clients
  send the sequence of the lease they hold as `leaseSequence` when
  refreshing.
- Products choose their own enforcement for expired, suspended or revoked
  licences (`continue`, `restrict_features` or `block`). Free products do not
  use leases.

## Lockdown extensions (licensed products only)

These apply when a product's `licensingMode` is `optional` or `required`. A
client knows they apply when its verified targets contain
`nexus/api-keys.json` (or when the app declares itself licensed). Free
products never use them, and their apps may be pointed at any server.

The C++ SDK does not implement these extensions yet; it currently serves free
products. The TypeScript SDK implements them.

### Installation keys

1. The client generates an Ed25519 key pair in software (never derived from
   hardware identifiers) and keeps the private key in its own state
   directory.
2. `GET /api/installations/v1/challenge` returns a `challenge`.
3. `POST /api/installations/v1/register` adds:
   - `publicKey`: the raw 32-byte public key, base64url (43 characters);
   - `challenge`;
   - `proof`: an Ed25519 signature (base64url, 86 characters) over the UTF-8
     string

     ```text
     nexus-register:v1\n{product}\n{challenge}\n{publicKey}
     ```

4. The response `keyId` is the TUF key ID of the public key:
   `sha256hex(canonicalJson({ "keytype": "ed25519", "keyval": { "public": "<hex>" }, "scheme": "ed25519" }))`.

Errors: 400 `installation_key_required` (key fields missing for a licensed
product), 401 `invalid_challenge` (unknown, expired or already used), 401
`invalid_key_proof`, 409 `installation_key_in_use`.

### Signed requests

Every request that carries the installation token of a keyed installation
(update check, TUF metadata, status, reports, licensing) also carries

```text
Nexus-Signature: keyid=<keyId>,ts=<unix seconds>,nonce=<nonce>,sig=<base64url>
```

- `nonce`: 16 to 64 characters of `[A-Za-z0-9_-]`, never reused (the SDKs use
  16 random bytes, base64url, 22 characters).
- `ts`: the current time. Requests whose `ts` is too far from server time are
  rejected, so clients need a reasonably accurate clock.
- `sig`: an Ed25519 signature (base64url, 86 characters) over the UTF-8 string

  ```text
  nexus-req:v1\n{METHOD}\n{path}{?query}\n{ts}\n{nonce}\n{sha256hex(body bytes)}
  ```

  `METHOD` is upper case. `path?query` is exactly what is sent on the request
  line, so proxies must not rewrite paths. The body hash covers the exact
  bytes sent (the hash of the empty string for GET).

Rejections (all 401): `request_signature_required` (no header),
`invalid_request_signature` (malformed or wrong signature),
`unknown_installation_key`, `request_clock_skew`, `replayed_request` (nonce
already used), `installation_key_revoked`. A keyed installation must sign
even requests that would also be allowed anonymously. An installation of a
licensed product registered without a key gets 401
`installation_key_required` and must register again.

### Signed responses

When a request to a licensed product carries `Nexus-Request-Nonce: <nonce>`
(same syntax as above; the SDKs reuse the request-signature nonce), the
response carries

```text
Nexus-Response-Signature: keyid=<api key id>,ts=<unix seconds>,sig=<base64url>
```

an Ed25519 signature over the UTF-8 string

```text
nexus-resp:v1\n{HTTP status}\n{nonce}\n{ts}\n{sha256hex(exact response body bytes)}
```

Error responses are signed too once the product is known. Clients take the
trusted response-signing keys only from the signed target
`nexus/api-keys.json`:

```text
{ "_type": "nexus-api-keys", "version": 1, "product": "<product>", "keys": [TufKey, ...] }
```

It lists active and retired keys, never revoked ones. In lockdown every 2xx
API response must carry a signature that verifies for the nonce of _this_
request; otherwise the client discards it (`response_signature_invalid`).
Unsigned error responses are reported as errors and never authorise
anything.

The client re-syncs `nexus/api-keys.json` with every metadata refresh
(comparing it by hash with its signed target), when a response names an
unknown `keyid`, and before it trusts a 2xx response when its copy is older
than a bound (1 hour by default in the TypeScript SDK, measured on the
client's trusted clock). If that refresh fails, the response is discarded
rather than verified against the stale set. A revoked key therefore stops
being accepted with the next metadata refresh, at the latest after the
bound.

Streams (artifact bytes, TUF metadata) are not signed this way;
they are verified against signed TUF targets.

### Signed endpoint configuration

`nexus/endpoints.json`:

```json
{
  "_type": "nexus-endpoints",
  "version": 2,
  "product": "<product>",
  "api": ["https://updates.example.org"],
  "downloads": ["https://cdn.example.org"],
  "pins": [{ "host": "updates.example.org", "spkiSha256": ["<hex>", "<hex>"] }]
}
```

- The configured API base URL must equal one of `api` (scheme, host, port
  and path; a trailing slash is ignored). Otherwise the client refuses to
  talk to it (`endpoint_not_allowed`).
- Artifact URLs must be on an origin listed in `downloads`.
- `pins` lists at least two SPKI SHA-256 hashes per host (one is a backup)
  for TLS public-key pinning.

### Revocation list

`nexus/revocations.json`:

```json
{
  "_type": "nexus-revocations",
  "version": 5,
  "product": "<product>",
  "licences": ["<uuid>"],
  "installations": ["<uuid>"],
  "installationKeys": ["<keyId>"]
}
```

It is republished whenever a licence, installation token or installation key
is revoked. Clients treat a cached lease whose `licenceId` is listed as
invalid (`licence_revoked`), even offline.

### Integrity attestation

`installationStatusRequest.integrity` and the lease-refresh `integrity`
field:

```json
{
  "components": [
    {
      "component": "server",
      "version": "1.6.1.6",
      "targetPath": "server/1.6.1.6/app.tar.gz",
      "treeDigest": "<hex>"
    }
  ]
}
```

`treeDigest` is the `sha256hex` of the concatenation, sorted by path (byte
order), of `"{path}\0{sha256hex(file)}\n"` for every regular file of the
package. `path` is the archive member path with a leading `./` removed and
`\` replaced by `/`. The server compares it with the signed
`custom.nexus.treeDigest` and answers with
`{ "status": "intact"|"tampered"|"unverifiable", "components": [{ "component", "version", "status" }], "leaseHold" }`.

After a `tampered` report the installation is held for review: lease
renewals answer 403 `installation_under_review` until the publisher resolves
it. The lease already held keeps working offline until it ends; nothing is
disabled remotely. Reporting `healthy` afterwards does not clear the state.

### Time high-water mark (client side)

Clients keep the highest of the local clock, the `ts` of verified response
signatures and the `issuedAt` of verified leases, persisted with their state.
Expiry checks (TUF metadata, leases) use `max(local clock, high-water mark)`,
so setting the clock back never extends a lease or revives expired metadata.
When the local clock is more than 24 hours behind the mark, an otherwise
valid lease reports `refresh_due` with reason `clock_behind` and the app
checks online. The unauthenticated HTTP `Date` header is not used.

### SDK error codes

`NexusVerificationError` codes for the lockdown: `response_signature_invalid`,
`endpoint_not_allowed`, `api_keys_unavailable`; `metadata_rollback` also
covers an older protection document. `NexusError`
`installation_key_missing`: the stored credentials belong to a keyed
installation but the key is not available, so the installation must register
again.

## Interop fixtures

`fixtures/interop/` holds a TUF repository, tampered variants with expected
error codes, downloads, leases, API responses and lockdown vectors (request
and response signatures, signed documents, lease evaluation) generated from
the TypeScript reference implementation. Both SDKs are tested against them.
