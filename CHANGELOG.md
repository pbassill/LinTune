# Changes

All notable changes to LinTune are recorded here. Dates are UTC.

## 0.3.0 (2026-12-11): adoption, alerts, monitoring, backup and conformance

### Added

Observe mode, which lets existing systems be adopted:
- a token can enrol systems that change nothing;
- the mode is carried in the signed manifest, so the agent enforces it;
- administrators take systems over from the console.

Discovery:
- the inventory adds services, package repositories, other management tools and files that declare another manager;
- the applier adds what only root can read (sudo policy, SSH keys as fingerprints, password status without hashes, SSH server settings) and leaves it for the fetcher to send;
- the console shows a discovery report for each system, and what each group's members have in common and where they differ.

Alerts: conditions on the estate and on LinTune itself, each raised once while it lasts and cleared when it ends. They are acknowledged in the console.

Notification rules:
- delivery by email over SMTP, to a Matrix room, or by webhook signed with HMAC-SHA256;
- at once or as an hourly digest;
- alerts of one type merged into one message;
- escalation of unacknowledged alerts.

Monitoring:
- Prometheus metrics at `/api/v1/metrics`, behind a bearer token;
- a Nagios plugin, `check_lintune`;
- a Health page in the console.

Backup and restore:
- `lintune-backup`, encrypted to an OpenPGP key and holding no private key, with a daily timer;
- `lintune-restore-drill`, which restores into a scratch database and verifies the audit chain and a sample of manifest signatures, with a monthly timer.

Protocol conformance vectors (`core/conformance/vectors.json`). A second, independent verifier in PHP is held to the same vectors as the Go reference.

The vulnerability handling process (`docs/vulnerability-handling.md`).

### Changed

The worker may now open network connections, so that it can deliver notifications.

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
