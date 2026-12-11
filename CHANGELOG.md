# Changes

All notable changes to LinTune are recorded here. Dates are UTC.

## Unreleased

### Added (2026-12-11): foundations and first enrolment

This is the first code, covering the core of delivery phases 0 and 1 of the design specification, version 0.9. [docs/STATUS.md](docs/STATUS.md) lists precisely what is included and what is not yet built.

The signed-message protocol: envelopes, key certificates, trust statements and manifests, with Ed25519 signatures, generation counters and expiry against replay, and verification that tests every rejection path.

The root key ceremony tool, `lintune-rootkey`: active and successor roots split by Shamir's scheme among named custodians, endorsement of each tenant's online key, the transport certificate authority, server certificates and the signed trust statement.

The signing service, `lintune-signer`: a Unix-socket service that alone holds the online keys and the certificate authority key, checks every request, refuses manifests that carry resources until the approval workflow exists, and keeps a hash-chained log of every signature.

The agent, split into an unprivileged fetcher and a privileged applier without network access: enrolment that verifies the server against the root named in the token before the token's secret is sent, heartbeat, inventory, verified manifest delivery, results reporting and certificate renewal.

The server: the agent API with client-certificate authentication, the administrator console with two-factor sign-in, tenants and roles, enrolment tokens, approval and retirement of systems, inventory views, static and built-in groups, a hash-chained audit record with verification, light, dark and VT100 themes, the manifest worker, and database accounts with least privilege for each part.
