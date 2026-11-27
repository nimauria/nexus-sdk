# Integrating the TypeScript SDK

`@nimauria/nexus-client` (in `typescript/client`) is the Node.js client for
Nexus. It runs on Node.js 24 or later with no runtime dependencies other than
`@nimauria/nexus-tuf` (in `typescript/tuf`), the TUF 1.0 implementation it
uses for verification. Both packages ship TypeScript sources that Node runs
directly (type stripping).

The wire protocol is described in [PROTOCOL.md](PROTOCOL.md).

## Using the packages

The packages are not published to npm yet. Consume them from a checkout of
this repository, for example as a git submodule plus pnpm workspace entries
(`typescript/*`), or by copying both folders into your workspace. Keep
`typescript/tuf` next to `typescript/client`.

## Checking for and downloading updates

```ts
import { readFileSync } from 'node:fs';
import { FileTrustStore, NexusClient } from '@nimauria/nexus-client';

const client = new NexusClient({
  baseUrl: 'https://updates.example.org', // your Nexus distribution service
  product: 'my-app',
  // The product's root metadata, shipped read-only with the app: the trust anchor.
  bootstrapRoot: readFileSync(new URL('./nexus/1.root.json', import.meta.url)),
  // Persistent state, writable only by the app's own account.
  trustStore: new FileTrustStore('/var/lib/my-app/nexus'),
});

const result = await client.checkForUpdate({
  component: 'app',
  installedVersion: '1.4.0',
  channel: 'stable',
  platform: { os: 'linux', arch: 'x64' },
});

if (result.status === 'update_available') {
  // `requires` first (in order), then the offer itself. Every entry has already
  // been matched against freshly verified, signed TUF targets.
  for (const release of [...result.requires, result.offer]) {
    const file = await client.downloadArtifact(
      release,
      `/var/lib/my-app/downloads/${release.release.artifact.filename}`,
    );
    // file.sha256 / file.length match the signed target.
  }
}
```

- `checkForUpdate` throws `NexusUnavailableError` when Nexus cannot be
  reached. Keep running the installed version and retry at
  `policy.checkIntervalSeconds`.
- It throws `NexusVerificationError` when the offer or the metadata cannot be
  trusted. Never install anything in that case.
- `downloadArtifact` writes to `<destination>.partial`, resumes with HTTP
  `Range` after an interruption, and renames the file into place only after
  its length and SHA-256 match the signed target.
- `verifyFile(offer, path)` re-checks a file on disk against the signed
  target, for example right before installing it.

## Installing

`UpdateInstaller` replaces a program directory as a whole for `.tar.gz`
packages: it verifies the archive again, backs up through your hooks,
extracts with path and size limits, swaps directories, runs a health check
and rolls back on failure. It reports `started`/`succeeded`/`failed`/
`rolled_back` through `client.reportUpdate` when you pass the client as
`reporter`.

```ts
import { UpdateInstaller } from '@nimauria/nexus-client';

const installer = new UpdateInstaller({
  installDir: '/opt/my-app/app',
  stripComponents: 1,
  reporter: client,
  hooks: {
    async activate({ installDir }) {
      /* restart the service from installDir */
    },
    async healthCheck({ version }) {
      /* return false (or throw) to roll back */
      return true;
    },
  },
});

const outcome = await installer.install({
  offer: result.offer,
  archivePath: downloadedPath,
  fromVersion: '1.4.0',
});
```

Keep user data outside the program directory. Back it up and restore it
through the `backup`/`restore`/`migrate` hooks.

## Trust root and state

- Ship the product's current `N.root.json` with the application, read-only,
  and pass it as `bootstrapRoot`. Root key rotation needs no application
  release: the client follows the signed root chain.
- Put the `FileTrustStore` directory outside the program directory (which is
  replaced on every update) and make it writable only by the application's
  account. It holds rollback-protection state, installation credentials and
  any lease.

## Installations and licensing (restricted products)

```ts
await client.register({
  channel: 'stable',
  platform: { os: 'linux', arch: 'x64' },
  version: '1.4.0',
});
const activation = await client.activate(licenceKey); // binds the lease to a device key
const lease = await client.verifyLease(); // offline from cached keys and lease
if (lease.state === 'refresh_due') await client.refreshLease();
```

For licensed products, set `licensed: true` in the `NexusClient` options.
The client then generates an installation key at registration, signs every
authenticated request, requires signed responses and checks the configured
URLs against the signed endpoint list (see the
[lockdown extensions](PROTOCOL.md#lockdown-extensions-licensed-products-only)).
It also switches these on by itself as soon as the verified metadata
contains `nexus/api-keys.json`. There is no option to turn them off.

Licensing keys are trusted only through the signed TUF target
`nexus/licensing-keys.json`. A missing or invalid lease should restrict
features according to the product's own policy, never stop an installation
from running.

## Pointing at your own server

`baseUrl` (and `downloadsBaseUrl` or `allowedDownloadOrigins` for a CDN) can
point at any Nexus-compatible server. The client accepts only metadata signed
by keys that chain to the `bootstrapRoot` you ship, so a fork must ship its
own root metadata as well. See the main [README](../README.md).
