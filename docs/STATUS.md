# Status

LinTune is under construction and is not ready for production use. This page says exactly what exists, so that nobody relies on something that has not been built. It is updated with every change that alters what LinTune can do. It describes version 0.4.0 as of 11 December 2026 (UTC), measured against the delivery phases in the design specification, version 0.9.

## What works today

**Installation.** LinTune is built as four Debian packages: `lintune-agent`, `lintune-server`, `lintune-signer` and `lintune-keytools`. The build is reproducible: the same commit gives byte-identical packages wherever it is built, and the end-to-end test checks this every time. The packages are published as an apt repository signed with an OpenPGP key, which the LinTune server serves to agents.

**Separation between the parts of the server.** The server runs as three Apache instances under separate accounts. The agent API runs as `lintune-agentapi`, the console as `lintune-console` and the self-service portal as `lintune-portal`. The worker runs as `lintune-worker`, and the signing service as `lintune-signer`. Each part reads its own configuration file, which holds only its own database account, so no part can read another's credentials. Only the agent API and the worker can reach the signing service; neither the console nor the portal can ask it for anything. The console's health check reports the signing service through what the worker last saw.

**The key ceremony.** It creates an active and a successor root. Each is split among named custodians, so that any quorum can use it and fewer cannot. The ceremony also:
- endorses an online signing key for each tenant;
- creates the transport certificate authority and the server certificate;
- signs the trust statement, which tells agents which roots, which authority and which server names to trust.

The signing service listens on a Unix socket, holds the online keys and the authority key, and refuses to start if its own log has been altered.

**Administrators.** Every administrator signs in with a password and then an authenticator code, and enrols the authenticator at first sign-in. Global administrators manage other administrators from the console: they add them, change their roles, disable and re-enable them, unlock them, issue new temporary passwords and reset second factors. Each of these changes asks again for the acting administrator's own authenticator code, so an unattended session cannot be used to create or alter privileged accounts. No administrator can make these changes to their own account, and the last active global administrator cannot be demoted or disabled. Temporary passwords are shown once and must be replaced at first sign-in. Other safeguards:
- Ten failed passwords lock an account for fifteen minutes.
- Each authenticator code can be used once.
- Sessions are bound to the browser that created them, and expire after thirty minutes idle and eight hours in all.
- Every form is protected against cross-site requests.

**Building and enrolling systems.** There are two ways in:

- *Zero-touch build.* An administrator chooses a workstation (Ubuntu 26.04) or a server (Ubuntu 24.04 or 26.04), a role, a number of machines and a validity. LinTune returns an Ubuntu autoinstall file. The file carries a pre-approved build token and the `lintune-bootstrap` program. During installation it installs the agent from LinTune's repository, and the machine enrols itself at first boot.
- *One-command build.* An administrator creates an ordinary token and runs `lintune-bootstrap --token …` on a freshly installed system.

Either way, `lintune-bootstrap` first checks the server's signed trust statement against the root fingerprint in the token. Only then does it trust the server's certificate authority, fetch the repository key over a connection pinned to that authority, and install the agent with apt, which verifies the package.

A system enrolled with an ordinary token waits for approval. A system enrolled with a build token is approved at once. If the machine's serial number matches a record in the asset register, it is linked to that record and placed in the record's role group without anyone acting. The asset register can be filled in by hand or by pasting CSV. Systems carry labels (name and value) set by administrators.

**Managing enrolled systems.** Once a system is approved:

- The worker has the signing service sign a manifest for it.
- The agent's unprivileged fetcher downloads and verifies the manifest.
- The applier, which runs without network access, verifies it again, applies it and records the result.
- The fetcher reports the result back to the server.

Inventory arrives with the first heartbeat after approval, and whenever an administrator asks for it. It covers the operating system, kernel, hardware, accounts, listening ports, interfaces, disks and every installed package. Certificates renew themselves when a third of their thirty-day life remains. Retiring a system revokes its certificates at once. The builds page shows each built machine's progress: enrolled, role identified, approved, first manifest applied, and inventory received.

**The console.** It shows the estate, with presence for each system:
- Servers are silent after five minutes without a heartbeat.
- Workstations are offline after fifteen minutes, and silent after seven days.

It also shows:
- the detail, inventory, labels and asset record of each system;
- static groups, and the built-in groups for all systems, all workstations and all servers;
- enrolment tokens;
- builds;
- the asset register;
- administrators;
- the audit record, whose hash chain can be verified from the console or the shell.

It offers light, dark and VT100 terminal themes, the last with green, amber or white phosphor.

**People and access.** The console keeps a directory of the people who use the estate. Each person has a username and a numeric ID from 20000, and neither is ever issued again. A person is added with an enrolment code, shown once, with which they set up their sign-in in the self-service portal. People are given access through user groups: a grant lets a user group's members log in to the systems of a system group. The worker puts each system's accounts and groups into its signed manifest, and the agent creates, changes, disables and removes them with Ubuntu's own tools. A change reaches each system at its next check-in.

The life of an account follows the person:
- disabling a person locks and expires their accounts on every system, ends their processes and sets their scheduled jobs aside, and enabling them restores both;
- withdrawing a grant disables the accounts it gave;
- deleting a person disables their accounts at once, revokes their SSH keys, and removes the accounts from every system once the retention period ends, thirty days unless changed, keeping their home directories (owned by root) or deleting them as the tenant chooses;
- an account unused for the inactivity period, ninety days unless changed, is disabled, the worker having learned each account's last login from the agents.

**Privilege.** Only the `sysadmin` group, ID 64999 on every system, may use sudo or become root, and only administrative accounts may join it. A person who administers systems has one, their username with `-adm` added, numbered from 60000, separate from their everyday account. Sudo roles are lists of commands, or `ALL`, granted to `sysadmin` on system groups. The agent writes each as a sudoers file, checked with `visudo`, which always asks for the administrative account's password and logs the session. Giving a person an administrative account and granting a sudo role both need a second global administrator, who approves with a fresh authenticator code.

On a system where someone can administer it (an active administrative account with a sudo role there), LinTune also:
- locks root's password;
- lets only `sysadmin` use `su`;
- gives `sysadmin` the administrator's role in polkit;
- empties `sudo`, `admin`, `wheel`, `lxd`, `docker`, `libvirt`, `disk` and `kvm`.

Until then it leaves root as it found it, and an alert says so. The worker also raises alerts for privilege that LinTune did not grant (members of those groups, sudo rules outside LinTune's files, rules without a password) and for login accounts outside LinTune's ranges.

**SSH.** Each tenant may have an SSH user authority, created at the key ceremony and held by the signing service. On every system LinTune has closed, the SSH server accepts only certificates from that authority, for keys held on a security key such as a YubiKey, for `sysadmin`. It refuses passwords, plain keys, root and forwarding. An administrator registers their security key in the portal and collects a certificate there each working day. The certificate names only their administrative account, lasts sixteen hours, and needs the key's PIN and a touch at every login.

**The self-service portal.** People enrol with their code: they choose a password that meets the Cyber Essentials rule, set up an authenticator app and keep ten recovery codes. They then sign in with their password and their authenticator or a recovery code, change their password, reset a forgotten one with their second factor, and make new recovery codes. Administrators also set their administrative account's password there, register security keys and collect certificates. Ten failures lock an account for fifteen minutes. People are emailed when their password changes or their sign-in is reset. The portal offers light, dark and VT100 themes.

**Adopting existing systems.** A token can enrol systems in observe mode. Their manifests say so, and the agent then changes nothing: it reports each manifest as observed. The mode is part of the signed manifest, so a server cannot quietly switch it. An administrator takes a system over, or puts it back into observe mode, from its page.

Every system's inventory now includes the facts needed to adopt it:
- its services and package repositories;
- other management tools present (Ansible, Puppet, Salt, Chef, cloud-init, Landscape, Intune, Defender, Wazuh and others);
- the files under `/etc` that declare another manager.

The agent's privileged half adds what only root can read: the sudo policy, SSH authorised keys and the SSH server's settings. It adds these as fingerprints and settings only. Password hashes are reduced to whether a password is set, empty or locked.

The discovery report sorts all of this into what matters for a takeover:
- accounts to be matched to LinTune users;
- accounts whose IDs collide with LinTune's ranges;
- sudo rules that bypass passwords or grant named accounts full root;
- SSH settings that differ from LinTune's standard;
- third-party repositories.

Each group's page shows what its members have in common, which package versions differ between them, and what most but not all of them have.

**Alerts and notifications.** The worker watches the estate and LinTune itself for these conditions:
- systems gone silent;
- systems awaiting approval;
- agents that refused a manifest;
- a tenant's signing key certificate approaching expiry, at twenty-one days and critically at seven;
- an altered audit record;
- a backup older than thirty-six hours;
- a failed restore drill, or none in thirty-five days.

Each condition is one alert while it lasts, counted rather than repeated, and it clears itself when the condition ends. Rules send alerts by email (SMTP, with STARTTLS required beyond the local machine), to a Matrix room, or to a webhook signed with HMAC-SHA256. Each rule chooses the types and least severity it covers, and whether to send at once or hourly. Alerts of one type are merged into one message, and nothing is sent twice. An alert left unacknowledged past a rule's escalation time is sent once more, by the rule it escalates to. The console shows open alerts, with a count in the navigation bar.

**Monitoring LinTune.** `/api/v1/metrics` publishes LinTune's own health in the Prometheus format, to a scraper holding a bearer token. It covers:
- systems by presence;
- recent check-ins;
- compile backlog;
- open alerts;
- notification failures;
- the worker's heartbeat;
- the signing service's availability and latency;
- the expiry of each tenant's key certificate and of the server's certificates;
- the age of the last backup, restore drill and repository publication;
- whether the audit chain verifies.

`check_lintune` reports the same to Nagios and compatible systems. The console's Health page shows it too.

**Backup and restore drill.** `lintune-backup`, run daily by a timer, takes a consistent dump of the database, the configuration, the signing service's public records and log, and the package repository. It leaves out every private key, which are backed up separately under split custody. It encrypts the archive to an OpenPGP public key, so that the server can make backups but cannot read them, and records each backup.

`lintune-restore-drill`, run monthly on a host that holds the backup key, then proves a backup can be used:
- it decrypts the backup and checks its contents against their checksums;
- it restores the database into a scratch database;
- it verifies the audit record's hash chain;
- it verifies the signatures on a sample of manifests against the roots in the backup, using an independent implementation of the protocol;
- it records the result.

**Conformance.** The protocol has published conformance vectors: thirty cases covering every acceptance and rejection rule. Both the Go reference and the PHP verifier are tested against them on every change; see [conformance.md](conformance.md). The vulnerability handling process is written down in [vulnerability-handling.md](vulnerability-handling.md).

## What is deliberately limited in this release

**Manifests carry identity and nothing else.** The signing service signs accounts, groups, sudo roles and the root and SSH policies once each passes strict rules, which the agent enforces again, and refuses every other kind of resource. Applications and patching arrive in phase 3 and operating system configuration in phase 4. Before phase 7, the signing service does not itself demand an administrator's signature on identity changes; the second approval for changes that give root is enforced by the console. [threat-model.md](threat-model.md) sets out what a compromised server could and could not do meanwhile.

**Workstation login does not yet ask for a second factor.** People log in with the password they set in the portal with two factors. The security-key prompt at login, at the screen lock and for sudo (`pam_u2f`) arrives with YubiKey issuing in the second part of phase 2. SSH to systems LinTune has closed already needs a security key.

**There is no break-glass account yet.** Once root is closed on a system, only an active administrative account with a sudo role can become root there by hand. The specification's sealed break-glass credential arrives in the second part of phase 2.

**Accounts carry no leases yet.** The specification's time-limited access for contractors arrives in the second part of phase 2; the agent already applies an account's expiry date when given one.

**Builds stop short of the specification's eight stages.** A zero-touch build installs Ubuntu, installs and enrols the agent, and reaches its role. The specification's other stages arrive with the phases that build them, together with the signed build record:
- the baseline;
- identity and privilege;
- security;
- tooling;
- patching;
- verification.

Until then the build file installs to an unencrypted LVM layout, because managed disk encryption bound to the TPM is phase 4. The installer's only account is a build account whose password nobody knows. An administrator may instead name an interim administrator with an SSH key or a password, so that the machine can be reached before its first manifest gives it LinTune's accounts.

**Console and portal sign-in use an authenticator app (TOTP) as their second factor.** The specification's hardware-key sign-in, by WebAuthn and YubiKey, arrives in the second part of phase 2, together with YubiKey issuing for staff.

**The repository key is trusted through the transport authority.** `lintune-bootstrap` fetches it only over a connection pinned to the authority that the root-signed trust statement names. The repository key itself is not yet named in the trust statement; [protocol.md](protocol.md) explains this.

**Trust statements are not yet redelivered.** An agent fetches the trust statement when it enrols and keeps it. Delivering a newer statement to agents already enrolled is not yet built. Until it is, rotating the transport authority or retiring a root means enrolling the affected agents again.

**A restore drill records its result only where it can reach the live database.** Where the drill host cannot reach it, the result is printed but not recorded.

**One addition to the agent API.** `GET /agent/v1/trust` is not listed in the specification's Appendix A. It is recorded in [protocol.md](protocol.md).

## What remains of phases 0 and 1

The delivery items of phases 0 and 1 are in place. These pieces are left over:
- Tenants are still created from the shell, and their keys endorsed at the key ceremony; the console does not create them.
- The ticketing adaptor for alerts is not built.
- Escalation offers one further step, not a chain.

## What remains of phase 2

The second part of phase 2 is still to come:
- YubiKey issuing, attestation and firmware tracking;
- the security-key prompt at login, at the screen lock and for sudo on workstations (`pam_u2f`);
- WebAuthn sign-in to the console and the portal;
- the sealed break-glass credential;
- time-limited leases for contractors' accounts.

## Phases not yet started

Phases 3 to 10 of the specification:
- applications and daily patching;
- operating system configuration, the Cyber Essentials and Level 1 and Level 2 standard configurations, and managed disk encryption;
- application configuration, remote support and the standard tooling;
- security controls, including USB control, malware protection and Wazuh;
- assurance reporting and approvals;
- servers and sites;
- service providers;
- verified trust.
