# Threat model

LinTune holds the power to change every system it manages, so it is itself one of the most valuable targets on any network where it runs. This document sets out what it protects, whom it protects against, and which part of the design answers each threat. It covers the code as it stands (see [STATUS.md](STATUS.md)) and the controls the specification adds later, which are marked as such.

## What is protected

The integrity of every managed system comes first: nothing should run as root on a managed system unless an authorised administrator of that system's tenant meant it to. After that come the confidentiality of what LinTune knows about the estate (inventory, accounts, later the recovery keys for encrypted disks), the integrity of the audit record, and the availability of management, in that order.

## Whom it protects against

An outside attacker on the network between agents and server, who can read, alter, replay and withhold traffic. An attacker who has compromised the web application, or the database, or both. An attacker who has compromised one managed system, including root on it. A malicious or coerced administrator. An attacker who has stolen fewer custodian shares than the quorum. Insiders who would alter the record of what was done.

LinTune does not protect against an attacker who holds a quorum of root key shares, nor against an attacker who holds root on the signing service's host, beyond the evidence its hash-chained log leaves. Those are the points the whole design rests on, and the custody procedures in the specification exist to keep them out of reach.

## Threats and answers

**Traffic is altered or replayed between agent and server.** Every instruction an agent acts on is a manifest signed by a key certified by an offline root, verified by both halves of the agent. Generations only increase and manifests expire, so an old manifest cannot be replayed and a captured one is only briefly useful. TLS 1.3 to a pinned authority protects confidentiality; integrity does not depend on it.

**The web application or database is compromised.** The web application holds no signing key and cannot make an agent do anything; it can only ask the signing service, which checks every request for itself. In this release the signing service refuses any manifest that carries a resource, so a compromised server can at worst stop delivering manifests or deliver empty ones. Once policy content exists, the signing service will sign only what was approved under keys held by administrators (phase 7), so a compromised server still cannot author policy. The application's database accounts cannot alter or delete the audit record.

**An attacker poses as the server during enrolment.** The token carries the fingerprint of the root. The agent verifies the trust statement under that root, and the server's identity under the authority the statement names, before it sends the token's secret.

**An enrolment token leaks.** Tokens are limited in uses and lifetime, can be revoked, and are stored only as hashes. A system that enrols with a leaked token waits for an administrator's approval unless the token was created for automatic approval, which the console marks as a risk.

**A managed system is compromised.** Its certificate identifies only that system, and the server answers it only with that system's own data and manifests. Its reports and inventory are treated as claims, not facts. Retiring it revokes its certificate at once.

**The agent's network-facing code is exploited.** The fetcher, which handles all network input, runs as an unprivileged account. The applier, which runs as root, has no network access (`PrivateNetwork=yes` in its systemd unit) and reads only the spool, which it verifies again before acting.

**A malicious administrator.** Every administrative change is written to the audit record in the same transaction as the change, with the administrator's identity and address. In later phases, consequential actions need a second administrator's approval verified by the signing service, and consequential actions are rate limited (phase 7).

**The audit record is altered.** Each entry carries the hash of the one before; removal or alteration breaks the chain, which the console and the shell can verify. The application accounts can only insert and read. An attacker with the database's administrative account could rewrite the whole chain consistently; shipping the record to an external store as it is written (phase 7, SIEM streaming) closes that gap.

**Console credentials are stolen.** Sign-in needs a password and an authenticator code; codes cannot be reused; ten failures lock the account. Sessions are bound to the browser, short-lived, and replaced after the second factor. Hardware keys replace authenticator codes for administrators in phase 2.

**A root key is lost or a custodian leaves.** Each root needs a quorum of shares, and the successor root, held at another site, can sign a new trust statement that retires the lost one. Every agent keeps only the roots the latest trust statement lists.

**Browser-side attacks on the console.** The content security policy forbids inline script and style and any third-party source; every value is escaped at output; every state change requires a CSRF token; cookies are `__Host-`, `Secure`, `HttpOnly` and `SameSite=Strict`; frames are refused.

**A part of the server is compromised.** Each part runs under its own account and reads a configuration file that holds only its own database account; the agent API and the console run in separate Apache instances. The console cannot reach the signing service at all, so a compromised console cannot obtain a signature or a certificate even by asking.

**The agent package is substituted.** `lintune-bootstrap` installs nothing until it has verified the root-signed trust statement, fetches the repository key only over a connection pinned to the authority that statement names, and apt verifies the package against that key. The packages are reproducible, so anyone can check that a published package was built from the published source.

**A build file is lost.** A zero-touch build file carries a pre-approved build token. It is limited in machines and in days (at most thirty), is shown once and never stored, can be revoked at once under Enrolment, and every machine it enrols is recorded with the token that enrolled it. The installer's build account has a random password that is never disclosed. An interim administrator, where one is named, is stored only as an SSH public key or a salted SHA-512 password hash.

**An unattended console session.** Changes to administrators ask again for the acting administrator's authenticator code, so a session left open cannot be used to create or alter privileged accounts; no administrator can change their own account, and the last global administrator cannot be removed.

## Known gaps in this release

Valkey, used for rate limits and short-lived caches, has no authentication when reached over its Unix socket, which is restricted to the `valkey` group, whose only LinTune members are the console, agent API and worker accounts. The applier does not yet report a rejected manifest to the server; it logs it and records it in its status file, and the fetcher will carry it in its next report from phase 3.
