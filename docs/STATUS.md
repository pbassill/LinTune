# Status

LinTune is under construction and is not ready for production use. This page says exactly what exists, so that nobody relies on something that has not been built. It is updated with every change that alters what LinTune can do. It describes the code as of 11 December 2026 (UTC), measured against the delivery phases in section "Delivery phases" of the design specification, version 0.9.

## What works today

A LinTune server can be installed on Ubuntu with Apache, PHP, MySQL and Valkey from the main component, configured with the files in `packaging`. The offline key ceremony creates an active and a successor root, each split among named custodians so that any quorum can use it and fewer cannot; endorses an online signing key for each tenant; creates the transport certificate authority and the server certificate; and signs the trust statement that tells agents which roots, which authority and which server names to trust. The signing service runs on a Unix socket readable only by the web server's group, holds the online keys and the authority key, and refuses to start if its own log has been altered.

An administrator created from the server's shell signs in to the console with a password and then an authenticator code, enrolling the authenticator at first sign-in, and must replace the password that was set for them. Ten failed passwords lock an account for fifteen minutes. Each code can be used once. Sessions are bound to the browser that created them, expire after thirty minutes idle and eight hours in all, and every form is protected against cross-site requests.

An administrator creates an enrolment token, optionally limited in uses and lifetime and tied to a group. On a freshly built Ubuntu system with the agent installed, `lintune-agent enrol --token …` fetches the trust bundle, checks it against the root fingerprint in the token, and only then sends the token's secret with a certificate request and first facts. The system appears in the console awaiting approval. Once approved, the worker has the signing service sign a manifest for it; the agent's fetcher downloads and verifies it, and the applier, without network access, verifies it again, applies it and records the result, which the fetcher reports. Inventory (operating system, kernel, hardware, accounts, listening ports, interfaces, disks and every installed package) arrives with the first heartbeat after approval and whenever an administrator asks for it. Certificates renew themselves when a third of their thirty-day life remains. Retiring a system revokes its certificates at once.

The console shows the estate with presence for each system (servers are silent after five minutes without a heartbeat; workstations are offline after fifteen minutes and silent after seven days), the detail and inventory of each system, static groups and the built-in groups for all systems, all workstations and all servers, enrolment tokens, administrators, and the audit record, whose hash chain can be verified from the console or the shell. It offers light, dark and VT100 terminal themes, the last with green, amber or white phosphor.

## What is deliberately limited in this release

Manifests carry no resources yet. They prove the signing and delivery path from end to end and keep each agent's anti-replay counter moving, but they do not yet change anything on a system. The signing service refuses any manifest that contains a resource, and the agent refuses any resource kind it does not know, so policy content cannot be slipped in before the approval workflow that must govern it exists. Policy content arrives with applications and patching (phase 3) and operating system configuration (phase 4); dual approval verified by the signing service arrives in phase 7, as the specification sets out.

Console sign-in uses an authenticator app (TOTP) as its second factor. The specification's hardware-key sign-in for administrators, by WebAuthn and YubiKey, arrives with phase 2, together with YubiKey issuing for staff.

Administrators are added and recovered from the server's shell with `lintune-admin`; adding them from the console arrives with the hardware-key work. Every shell action is written to the audit record.

The three faces of the server use separate database accounts with only the privileges each needs, but in this release they run in one Apache instance. Running each face in its own Apache instance, so that the agent face cannot read the console's database password, is a packaging task for the remainder of phase 1.

The agent API offers one call the specification's Appendix A does not list: `GET /agent/v1/trust`, which returns the signed trust bundle without a client certificate. It is needed so that an enrolling agent can check the server against the token's root before it sends the token's secret; the bundle is signed data and reveals nothing that is not already public to any agent. [protocol.md](protocol.md) records this.

## What remains of phases 0 and 1

From phase 0: the reproducible build and package signing pipeline, Debian packages for the agent and server, the conformance suite that other agent implementations can be tested against, and a written vulnerability handling process beyond [SECURITY.md](../SECURITY.md).

From phase 1: zero-touch builds through Ubuntu autoinstall with build status and build records; observe mode for existing systems; asset records beyond inventory; notification rules; health metrics; the backup and restore drill; console management of administrators and tenants; and separate Apache instances for each face.

## Phases not yet started

Phases 2 to 10 of the specification: users and two factors on managed systems, YubiKeys and the self-service portal; applications and daily patching; operating system configuration, the Cyber Essentials and Level 1 and Level 2 standard configurations, and managed disk encryption; application configuration, remote support and the standard tooling; security controls including USB control, malware protection and Wazuh; assurance reporting and approvals; servers and sites; service providers; and verified trust.
