# Changes

All notable changes to LinTune are recorded here. Dates are UTC.

## 0.4.0 (2026-12-11): people, access and privilege

The first part of phase 2 of the specification.

### Added

People, in a directory of their own:
- every person has a username and a numeric ID from 20000, neither of which is ever issued again;
- people are staged until they enrol, then active, and can be disabled, deleted and, within the retention period, restored;
- deleted accounts are removed from every system once the retention period ends, with their home directories kept (owned by root) or deleted as the tenant chooses;
- accounts nobody has used for the inactivity period, ninety days unless changed, are disabled by the worker, which learns each account's last login from the agents.

Access by grant: user groups, whose members may log in to the systems of the system groups they are granted. Accounts and groups reach each system in its signed manifest, and the agent applies them with Ubuntu's own tools. An account no longer granted is disabled at the system's next check-in.

Privilege:
- the `sysadmin` group, ID 64999 everywhere, the only group that may use sudo or become root;
- administrative accounts, a person's username with `-adm` added, from 60000, the only accounts that may join `sysadmin`;
- sudo roles, lists of commands granted to `sysadmin` on system groups, written by the agent as sudoers files checked with `visudo`, always asking for a password and logging sessions;
- once a system has someone who can administer it, LinTune locks root's password, limits `su` to `sysadmin`, gives `sysadmin` the administrator's role in polkit, and empties the groups that amount to root;
- two-person approval: giving a person an administrative account, and granting a sudo role, need a second global administrator, who approves with a fresh authenticator code.

SSH by certificate:
- each tenant may have an SSH user authority, made at the key ceremony with `lintune-rootkey ssh-ca-init` and held by the signing service;
- systems accept only certificates from it, for keys held on a security key, for `sysadmin`, with no passwords, plain keys, root login or forwarding;
- certificates name one administrative account, last sixteen hours, and require the key's PIN and a touch at every login.

The self-service portal, a third Apache instance running as `lintune-portal`:
- people enrol with a one-time code, choosing a password and setting up an authenticator, and are given ten recovery codes;
- they sign in with two factors, change their password, reset a forgotten one with their authenticator or a recovery code, and renew their recovery codes;
- administrators set their administrative account's password, register security keys and collect their daily certificate;
- light, dark and VT100 themes.

In the console: People, Access (user groups, grants and sudo roles) and Approvals; a People administrator role; alerts for privilege that LinTune did not grant, for login accounts it does not manage, and for systems where root is still open because nobody can administer them yet.

Mail to people, queued by the console and portal and sent by the worker: notices that a password changed or a sign-in was reset.

### Changed

- The signing service signs manifests carrying identity resources, each of which must pass strict rules written once in `core/resources` and enforced again by the agent. Any other kind of resource is still refused. The threat model sets out what this changes.
- The signing service and the agent now depend on `golang.org/x/crypto`, the Go project's own supplementary library, to parse SSH keys and issue SSH certificates. It is pinned at a version that builds with Go 1.22, as packaged in Ubuntu 24.04.
- The worker runs every ten seconds rather than fifteen, and issues waiting SSH certificates first.
- Only one applier acts at a time on a system. The service and a run by hand (`lintune-agent applier-once`) take the same lock, and each reads the last generation applied once it holds it, so that a manifest is never applied twice or by two at once.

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
