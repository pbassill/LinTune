# Status

LinTune is under construction and is not ready for production use. This page says exactly what exists, so that nobody relies on something that has not been built. It is updated with every change that alters what LinTune can do. It describes version 0.2.0 as of 11 December 2026 (UTC), measured against the delivery phases in the design specification, version 0.9.

## What works today

**Installation.** LinTune is built as four Debian packages: `lintune-agent`, `lintune-server`, `lintune-signer` and `lintune-keytools`. The build is reproducible: the same commit gives byte-identical packages wherever it is built, and the end-to-end test checks this every time. The packages are published as an apt repository signed with an OpenPGP key, which the LinTune server serves to agents.

**Separation between the parts of the server.** The server runs as two Apache instances under separate accounts. The agent API runs as `lintune-agentapi` and the console as `lintune-console`. The worker runs as `lintune-worker`, and the signing service as `lintune-signer`. Each part reads its own configuration file, which holds only its own database account, so no part can read another's credentials. Only the agent API and the worker can reach the signing service; the console cannot ask it for anything. The console's health check reports the signing service through what the worker last saw.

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

## What is deliberately limited in this release

**Manifests carry no resources yet.** They prove the signing and delivery path from end to end, and keep each agent's anti-replay counter moving, but they do not yet change anything on a system. The signing service refuses any manifest that contains a resource, so policy content cannot be slipped in before the approval workflow that must govern it exists. It arrives with applications and patching (phase 3) and operating system configuration (phase 4), and dual approval in phase 7.

**Builds stop short of the specification's eight stages.** A zero-touch build installs Ubuntu, installs and enrols the agent, and reaches its role. The specification's other stages arrive with the phases that build them, together with the signed build record:
- the baseline;
- identity and privilege;
- security;
- tooling;
- patching;
- verification.

Until then the build file installs to an unencrypted LVM layout, because managed disk encryption bound to the TPM is phase 4. The installer's only account is a build account whose password nobody knows. An administrator may instead name an interim administrator with an SSH key or a password, so that the machine can be reached before LinTune manages accounts on systems (phase 2).

**Console sign-in uses an authenticator app (TOTP) as its second factor.** The specification's hardware-key sign-in for administrators, by WebAuthn and YubiKey, arrives with phase 2, together with YubiKey issuing for staff.

**The repository key is trusted through the transport authority.** `lintune-bootstrap` fetches it only over a connection pinned to the authority that the root-signed trust statement names. The repository key itself is not yet named in the trust statement; [protocol.md](protocol.md) explains this.

**One addition to the agent API.** `GET /agent/v1/trust` is not listed in the specification's Appendix A. It is recorded in [protocol.md](protocol.md).

## What remains of phases 0 and 1

From phase 0:
- a conformance suite that other agent implementations can be tested against;
- a written vulnerability handling process beyond [SECURITY.md](../SECURITY.md).

From phase 1:
- observe mode for existing systems, with its discovery report;
- notification rules;
- health metrics;
- the backup and restore drill;
- console management of tenants.

## Phases not yet started

Phases 2 to 10 of the specification:
- users and two factors on managed systems, YubiKeys and the self-service portal;
- applications and daily patching;
- operating system configuration, the Cyber Essentials and Level 1 and Level 2 standard configurations, and managed disk encryption;
- application configuration, remote support and the standard tooling;
- security controls, including USB control, malware protection and Wazuh;
- assurance reporting and approvals;
- servers and sites;
- service providers;
- verified trust.
