# Security policy

These SDKs decide whether an application installs an update or accepts a
licence, so we treat vulnerabilities in them seriously.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report it privately through GitHub:
**[Report a vulnerability](https://github.com/nimauria/nexus-sdk/security/advisories/new)**
(the "Security" tab of this repository, then "Report a vulnerability").

Please include:

- the affected component (`cpp/`, `typescript/tuf`, `typescript/client`) and
  version or commit;
- a description of the issue and its impact;
- steps or a proof of concept to reproduce it (fixtures in the style of
  `fixtures/interop/variants/` are ideal);
- any suggested fix.

## What to expect

- We aim to acknowledge reports within 7 days and to keep you updated while we
  investigate.
- We fix confirmed issues in the SDKs (and in the Nexus service when
  relevant), then publish a GitHub security advisory. We credit reporters who
  want to be credited.
- Please give us a reasonable time to release a fix before any public
  disclosure. We will agree on a date with you.

## Scope

In scope, for example:

- accepting metadata, targets or leases that are not correctly signed,
  expired, rolled back or otherwise invalid under [the protocol](docs/PROTOCOL.md);
- installing bytes that do not match the signed target;
- path traversal or unsafe extraction in the installer;
- credentials sent to the wrong origin;
- memory-safety bugs in the C++ SDK.

Out of scope: issues that need an attacker who already holds the product's
signing keys or full control of the user's machine, and bugs in vendored
third-party code that do not affect how the SDKs use it (please report those
upstream; we will update the vendored copy).

## Supported versions

Security fixes are made on `main`. There are no maintained release branches
yet.
