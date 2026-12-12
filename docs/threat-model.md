# Threat model

LinTune holds the power to change every system it manages, so it is itself one of the most valuable targets on any network where it runs. This document sets out what it protects, whom it protects against, and which part of the design answers each threat. It covers the code as it stands (see [STATUS.md](STATUS.md)) and the controls the specification adds later, which are marked as such.

## What is protected

The integrity of every managed system comes first: nothing should run as root on a managed system unless an authorised administrator of that system's tenant meant it to. After that come the confidentiality of what LinTune knows about the estate (inventory, accounts, later the recovery keys for encrypted disks), the integrity of the audit record, and the availability of management, in that order.

## Whom it protects against

An outside attacker on the network between agents and server, who can read, alter, replay and withhold traffic. An attacker who has compromised the web application, or the database, or both. An attacker who has compromised one managed system, including root on it. A malicious or coerced administrator. An attacker who has stolen fewer custodian shares than the quorum. Insiders who would alter the record of what was done.

LinTune does not protect against an attacker who holds a quorum of root key shares, nor against an attacker who holds root on the signing service's host, beyond the evidence its hash-chained log leaves. Those are the points the whole design rests on, and the custody procedures in the specification exist to keep them out of reach.

## Threats and answers

**Traffic is altered or replayed between agent and server.** Every instruction an agent acts on is a manifest signed by a key certified by an offline root, verified by both halves of the agent. Generations only increase and manifests expire, so an old manifest cannot be replayed and a captured one is only briefly useful. TLS 1.3 to a pinned authority protects confidentiality; integrity does not depend on it.

**The web application or database is compromised.** The web application holds no signing key and cannot make an agent do anything; it can only ask the signing service, which checks every request for itself. The application's database accounts cannot alter or delete the audit record.

In this release manifests carry identity resources: groups, accounts, sudo roles, the root policy and the SSH policy. Before the approval workflow of phase 7 exists, the signing service signs these without an administrator's signature, so this is a deliberate and bounded change to the earlier position that it signed no resources at all. It signs only resources that pass strict rules, written once in `core/resources` and enforced again, independently, by the agent:
- Accounts take numeric IDs only from LinTune's ranges, so no resource can name root, a system account or an existing person's account. The agent also refuses to take over any account it finds with a different ID.
- Only accounts whose names end in `-adm`, from the administrative range, may join `sysadmin`. No account may join a group that amounts to root (`sudo`, `admin`, `wheel`, `lxd`, `docker`, `libvirt`, `disk`, `kvm`).
- A sudo role may be given only to `sysadmin`, and never without a password.
- The root policy can only close access: lock root, restrict `su` to `sysadmin` and empty the root-equivalent groups.
- The SSH policy can only accept certificates for hardware-backed keys from at most four authorities, for `sysadmin` alone.

A compromised server could therefore, before phase 7, create, disable or remove people's accounts in LinTune's ranges, and could add an administrative account to `sysadmin` on a managed system. The second is the consequential case, and the console refuses it without a second global administrator's approval, recorded in the audit record. That control lives in the web application, so it does not yet bind an attacker who controls the application or the database. Phase 7 moves the approval into the signing service, which will then sign identity changes only with an administrator's signature.

**An attacker poses as the server during enrolment.** The token carries the fingerprint of the root. The agent verifies the trust statement under that root, and the server's identity under the authority the statement names, before it sends the token's secret.

**An enrolment token leaks.** Tokens are limited in uses and lifetime, can be revoked, and are stored only as hashes. A system that enrols with a leaked token waits for an administrator's approval unless the token was created for automatic approval, which the console marks as a risk.

**A managed system is compromised.** Its certificate identifies only that system, and the server answers it only with that system's own data and manifests. Its reports and inventory are treated as claims, not facts. Retiring it revokes its certificate at once.

**The agent's network-facing code is exploited.** The fetcher, which handles all network input, runs as an unprivileged account. The applier, which runs as root, has no network access (`PrivateNetwork=yes` in its systemd unit) and reads only the spool, which it verifies again before acting.

**A malicious administrator.** Every administrative change is written to the audit record in the same transaction as the change, with the administrator's identity and address. In later phases, consequential actions need a second administrator's approval verified by the signing service, and consequential actions are rate limited (phase 7).

**The audit record is altered.** Each entry carries the hash of the one before; removal or alteration breaks the chain, which the console and the shell can verify. The application accounts can only insert and read. An attacker with the database's administrative account could rewrite the whole chain consistently; shipping the record to an external store as it is written (phase 7, SIEM streaming) closes that gap.

**Console credentials are stolen.** Sign-in needs a password and an authenticator code; codes cannot be reused; ten failures lock the account. Sessions are bound to the browser, short-lived, and replaced after the second factor. An administrator who registers a security key signs in with it by WebAuthn from then on, and authenticator codes are refused for them, so a code phished or read over a shoulder is of no use. A WebAuthn answer is bound to the console's address, so a look-alike site cannot pass one on. Registering a first key needs a fresh authenticator code; a further key can be added only within fifteen minutes of signing in with one already held. Sensitive actions are confirmed with a touch of the key.

**A root key is lost or a custodian leaves.** Each root needs a quorum of shares, and the successor root, held at another site, can sign a new trust statement that retires the lost one. Every agent keeps only the roots the latest trust statement lists.

**Browser-side attacks on the console.** The content security policy forbids inline script and style and any third-party source; every value is escaped at output; every state change requires a CSRF token; cookies are `__Host-`, `Secure`, `HttpOnly` and `SameSite=Strict`; frames are refused.

**A part of the server is compromised.** Each part runs under its own account and reads a configuration file that holds only its own database account; the agent API, the console and the self-service portal run in separate Apache instances. The console and the portal cannot reach the signing service at all, so neither, if compromised, can obtain a signature or a certificate even by asking.

**The self-service portal is attacked.** The portal is the part most likely to face the internet, so it holds the least. Its database account can read the directory's people and groups, change only their sign-in fields (password hash, authenticator, enrolment, lockout), add and revoke SSH keys, queue certificate requests and mail, and ask for new manifests. It cannot read administrators, grants, systems or facts, nor change anyone's groups, status or privilege; the code checks that each person acts only on their own records, and the database bounds what a compromised portal could do instead. Its authenticator secrets are encrypted under a key that only the portal holds. Sign-in needs a password and a code from an authenticator or a one-time recovery code; ten failures lock the account for fifteen minutes, and each address is rate limited. A forgotten password is reset only with the second factor, and the portal checks that factor before it says anything about the new password, so its answers cannot be used to test passwords. An enrolment code works once, for three days, and is stored only as a hash. People are told by email when a password changes or a sign-in is reset. Certificate requests are only queued: the worker, which alone can reach the signer, issues them after checking that the account and key are still active.

**An administrator's SSH credentials are stolen.** Servers accept no passwords and no plain keys. They accept only certificates, from the tenant's SSH authority, for security-key types, naming one administrative account, lasting at most sixteen hours, and carrying `verify-required`, so that each login needs the physical key, a touch and its PIN. The certificate allows a terminal and nothing else: no port, agent or X11 forwarding. A stolen certificate without the key is useless; a stolen key without its PIN is useless; and either expires within a day. The authority key is held by the signing service, not the web application.

**A security key is counterfeit, cloned or out of date.** A key is issued only once its WebAuthn attestation chains to a root the operator has pinned, so a key not made by Yubico cannot be issued in its name. A signature counter that goes backwards is refused as the mark of a clone. Firmware below the tenant's minimum is refused at issue, and keys already issued are checked against the advisories LinTune knows (EUCLEAK, YSA-2024-03, among them), with an alert naming the keys to replace.

**A security key is lost.** Its holder reports it in the portal, or an administrator in the console, and everything it held is withdrawn at once: its workstation sign-in credentials, its WebAuthn registrations and the SSH keys it held. Servers list those SSH keys as revoked, so an unexpired certificate for one is refused too. A YubiKey's one-time passwords are checked only by the portal, whose key alone opens their secrets, and each is accepted once, in order.

**A workstation is reached with a stolen password.** Every sign-in on a workstation also needs a touch of the person's security key: at the login screen, the screen lock, `su`, sudo and polkit. This is enforced by PAM on the machine, so it binds people and not someone already root there. Administrative accounts cannot open a graphical session. A bypass for one person on one workstation lasts a day at most, needs a second global administrator, is reported, and ends by itself.

**Everything else fails on a system.** The break-glass account is the way in when the agent, sudo and every administrative account are unavailable. Its password is unique to each system, made there, and sealed to the tenant's escrow key, which only the signing service holds; the web application and its database hold only sealed copies. Retrieving one needs a reason, a second global administrator and the signing service. The password is re-sealed for the one administrator who asked, shown to them once, never stored in the clear, raised as a critical alert, and changed hours later, or as soon as the account is used. A compromised server cannot read any break-glass password; it could ask the signing service for one only by forging an approval, which is why phase 7 moves approvals into the signing service.

**A person leaves or stops working here.** Deleting a person disables their accounts on every system at its next check-in, ends their portal sessions and revokes their SSH keys; their accounts are removed after the retention period. Withdrawing a grant disables the accounts it gave. Accounts nobody has used for the inactivity period, ninety days unless changed, are disabled by the worker. A fixed-term person's accounts stop on their end date, on every system, without the system needing to be told; a system group's lease makes accounts stop on a system that has been out of contact too long. Numeric IDs and names are never issued twice, so files left behind cannot fall to a newcomer.

**The agent package is substituted.** `lintune-bootstrap` installs nothing until it has verified the root-signed trust statement, fetches the repository key only over a connection pinned to the authority that statement names, and apt verifies the package against that key. The packages are reproducible, so anyone can check that a published package was built from the published source.

**A build file is lost.** A zero-touch build file carries a pre-approved build token. It is limited in machines and in days (at most thirty), is shown once and never stored, can be revoked at once under Enrolment, and every machine it enrols is recorded with the token that enrolled it. The installer's build account has a random password that is never disclosed. An interim administrator, where one is named, is stored only as an SSH public key or a salted SHA-512 password hash.

**An unattended console session.** Changes to administrators ask again for the acting administrator's authenticator code, so a session left open cannot be used to create or alter privileged accounts; no administrator can change their own account, and the last global administrator cannot be removed.

## Known gaps in this release

Valkey, used for rate limits and short-lived caches, has no authentication when reached over its Unix socket, which is restricted to the `valkey` group, whose only LinTune members are the console, agent API, worker and portal accounts. The applier does not yet report a rejected manifest to the server; it logs it and records it in its status file, and the fetcher will carry it in its next report from phase 3.

The security-key prompt on workstations is enforced by PAM on each machine: someone with root there, or with an unencrypted disk in hand, can take it away. Managed disk encryption arrives in phase 4. Use of the break-glass account is noticed from the record of last logins that arrives with each inventory, at most four hours later, and its password is changed then.

Approvals, including those for break-glass retrievals and sign-in bypasses, are enforced by the web application and recorded in the audit record; an attacker who controls the application or its database could forge one. The signing service will check approvals itself in phase 7.
