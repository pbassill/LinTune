# Changes

All notable changes to LinTune are recorded here. Dates are UTC.

## 0.2.0 (2026-12-11): packages, separation and zero-touch builds

### Added

Reproducible Debian packages (`lintune-agent`, `lintune-server`, `lintune-signer`, `lintune-keytools`), built by `packaging/deb/build.sh`, and a signed apt repository published by `packaging/deb/publish-repo.sh` and served by the agent instance at `/repo`.

`lintune-bootstrap`, which installs the agent on a fresh system only after verifying the server's root-signed trust statement with openssl, fetches the repository key over a connection pinned to the trusted authority, and lets apt verify the package. A first-boot enrolment service, `lintune-enrol`, and `lintune-agent enrol -token-file`, which refuses a token file that others can read.

Zero-touch builds: the console generates Ubuntu autoinstall files for workstations (26.04) and servers (24.04 and 26.04) carrying a pre-approved build token, and shows the progress of each built machine.

Asset register, filled by hand or from CSV; systems whose serial number is registered are linked to their record and placed in its role group at enrolment. Labels on systems.

Administrator management in the console, with a fresh authenticator code required for every change, protection against changing one's own account, and a guarantee that the last global administrator remains.

### Changed

The agent API and the console now run as separate Apache instances under separate accounts (`packaging/apache/setup-instances.sh`), and each part of the server has its own configuration file holding only its own database account (`packaging/config`). Only the agent API and the worker can reach the signing service; the health check learns the signer's state from the worker.

### Fixed

The applier wrote its result files readable only by root, so an unprivileged fetcher could not report them. They are now group-readable by the fetcher's account.

## 0.1.0

### Added (2026-12-11): foundations and first enrolment

This is the first code, covering the core of delivery phases 0 and 1 of the design specification, version 0.9. [docs/STATUS.md](docs/STATUS.md) lists precisely what is included and what is not yet built.

The signed-message protocol: envelopes, key certificates, trust statements and manifests, with Ed25519 signatures, generation counters and expiry against replay, and verification that tests every rejection path.

The root key ceremony tool, `lintune-rootkey`: active and successor roots split by Shamir's scheme among named custodians, endorsement of each tenant's online key, the transport certificate authority, server certificates and the signed trust statement.

The signing service, `lintune-signer`: a Unix-socket service that alone holds the online keys and the certificate authority key, checks every request, refuses manifests that carry resources until the approval workflow exists, and keeps a hash-chained log of every signature.

The agent, split into an unprivileged fetcher and a privileged applier without network access: enrolment that verifies the server against the root named in the token before the token's secret is sent, heartbeat, inventory, verified manifest delivery, results reporting and certificate renewal.

The server: the agent API with client-certificate authentication, the administrator console with two-factor sign-in, tenants and roles, enrolment tokens, approval and retirement of systems, inventory views, static and built-in groups, a hash-chained audit record with verification, light, dark and VT100 themes, the manifest worker, and database accounts with least privilege for each part.
