---
title: "LinTune"
subtitle: "Design Specification"
author: "Prepared for Peter Bassill"
date: "Version 0.9, draft for review, 11 December 2026"
---

# Purpose and scope

LinTune is an open-source endpoint management platform for Linux workstations and servers. Its aim is to give an administrator of a Linux estate the same single place to manage people and machines that Microsoft Intune gives an administrator of a Windows estate: one console in which users are created and removed, systems are enrolled and grouped, applications are deployed, and the configuration of the operating system and of the applications on it is set centrally and kept in place.

The brief sets two areas of function. The first is user management: adding, modifying, disabling and deleting users. The second is systems management: creating groups of systems for different configurations, and then deploying applications, core operating system configuration and application configuration to a single system, to every system in a group, or to every system in the estate. This document designs both, and designs the parts that both depend upon: enrolment, the agent, the policy pipeline, the console, the data model and the security architecture.

It is a design specification and not yet an implementation plan. It describes what LinTune is, how its parts fit together and why each significant choice was made, in enough detail that work could begin on a first release. Where a choice is properly Peter's to make, the document recommends an option, gives the reasoning, and lists the decision in the final section.

The first release manages Linux only. Windows, macOS and mobile devices are out of scope and nothing in the design assumes they will follow. LinTune is also not a monitoring system, a SIEM, a backup system or a general-purpose automation engine; it reports to those systems and leaves their work to them.

# Changes since version 0.1

Version 0.9 adds YubiKeys as the standard security key, with a mechanism that covers their whole life: issue, proof that each key is genuine, enrolment, use for every sign-in, codes for the self-service portal, disk unlocking, custody of root key shares, loss, replacement and the tracking of firmware that cannot be updated. One decision is added.

Version 0.8 recorded five further decisions. The restart limits are accepted. The custodians of the root keys are members of the sysadmin group. Remote support is a required part of LinTune, used by the sysadmin group to support staff workstations and servers. Two-factor authentication is enforced on every workstation, every server and LinTune itself. And the LinTune web interface includes a self-service password reset portal for staff, which needs a two-factor code. Server access is by SSH key with a second factor and no password, as Peter specified; each sysadmin has their own key, certified by LinTune, so that access stays individual as Cyber Essentials requires.

Version 0.7 recorded four decisions Peter took on version 0.6. Passwords are kept in the company's own Nextcloud. The Nextcloud desktop synchronisation client is installed on every workstation. The engagement virtual machine is Ubuntu 26.04 with the penetration testing toolkit. The universe packages listed for the penetration testing and SOC roles are approved. The tooling tables and the list of decisions are updated to match.

Version 0.6 added the standard build process, in which a machine built from stock Ubuntu media installs the agent and the agent deploys everything else; the role catalogue; the standard desktop, which is GNOME on the Mutter compositor; the standard office tooling for every workstation and the standard tooling for the penetration testing and SOC teams; and the sysadmin group as the only route to root, with separate administrative accounts as Cyber Essentials requires. The Cyber Essentials access requirements are tabulated against the design. Four decisions are added.

Version 0.5 recorded Peter's decision that the estate is Ubuntu throughout, with every workstation on 26.04 LTS and servers moving from 24.04 LTS to 26.04 LTS over time. Every component LinTune relies on was checked against the package indexes of both releases, and each one found outside the main component has been replaced or made optional; the findings are tabulated under patching and vulnerability management. Managed release upgrades and firmware updates are added. Debian moves from the first release to a later phase.

Version 0.4 removed every dependence on a vendor subscription, after Peter ruled out Ubuntu Pro on cost. Kernel live patching was no longer assumed, and restarts were designed to do that work. A new part of the patching section dealt with Ubuntu's community-maintained packages, which receive Canonical's fixes only under subscription.

Version 0.3 designed every gap that version 0.2 recorded, on Peter's instruction that all of them be filled and that managed disk encryption, daily patching and vulnerability management are firm requirements. It added sections on patching and vulnerability management, disk encryption, certificates, workstations, servers, systems outside the usual pattern, asset lifecycle, remote support, attestation, operating LinTune, service providers, policy tooling, and test and release discipline. It added elevation on request and access review to user management, and the adoption of existing systems and a lost-device workflow to systems management. The delivery phases were re-ordered to bring patching and encryption forward, and six decisions were added.

Version 0.2 followed Peter's review of the first draft. It added three standard configurations, for Cyber Essentials and for two levels of hardening; a section on security controls, covering removable devices, malware protection, deployment of the Wazuh agent and central control of Wazuh active response; and a section on assurance reporting against Cyber Essentials Plus, ISO/IEC 27001, Defence Cyber Certification and other standards. It recorded seventeen further gaps and added three decisions. The architecture and the assignment model have not changed in either revision.

# Assumptions made in this draft

The brief is short, so this draft rests on several assumptions that should be confirmed or corrected.

The server is built on the stack Peter works in: PHP with PDO against MySQL, a Redis-compatible store where it earns its place, Apache on Ubuntu 26.04 LTS, Bootstrap 5 and Font Awesome for the interface, with light, dark and VT100 terminal themes. All of it is hardened by default, and all times are held and shown in UTC.

"Users" in the brief is taken to mean the Linux accounts of the people who use the managed systems, which is the equivalent of the directory side of Intune. The administrators who operate LinTune itself are a second, separate population and are designed separately.

"Clone" is taken to mean functional equivalence for a Linux estate, expressed in LinTune's own design and code. No Microsoft code, interface design or protocol is reproduced.

The platform is assumed to be multi-tenant from the first release, so that a managed service provider can run one installation for several client organisations with strict separation between them. A single organisation simply runs with one tenant.

# Design principles

Eight principles shape every later section. They are stated first because most of the design choices that follow are consequences of them.

**The management server is the most valuable target in the estate, and is designed on that basis.** A platform that can install software and change configuration on every machine is, if taken over, a way to do the same for an attacker. In March 2026 the medical technology company Stryker had tens of thousands of devices wiped through its own Intune tenant after an administrator account was compromised. The company reported that no malware had been deployed, and commentary afterwards observed that the platform's multi-administrator approval control had, by those accounts, not been enabled. LinTune therefore treats a compromised console, and even a compromised server, as events the design must contain, and it makes the containing controls part of the product and not options.

**Agents pull; the server never reaches in.** No managed system listens for LinTune. Every connection is made outbound by the agent over mutually authenticated TLS. There is no SSH from the server, no open management port on an endpoint, and no stored credential on the server that would grant a login anywhere. Remote support keeps to the same rule: the managed system opens the connection, on a signed request, to a relay that carries encrypted traffic but holds no credential and cannot open a session itself.

**Policy is signed, and the web tier cannot sign.** Everything an agent will act upon is signed by a key that the web application does not hold. An agent verifies the signature against a root of trust pinned at enrolment before it changes anything. Taking over the web application is therefore not sufficient to instruct the fleet.

**State is declared, not scripted.** An administrator describes how a system should be: this package present, this setting in force, this user disabled. The agent works out what must change, changes it, and reports. Typed, declarative resources can be validated, previewed, compared and rolled back in ways that a script run as root cannot. Arbitrary script execution exists, but as a separate, gated capability that is off by default. LinTune itself never runs an interactive shell on a managed system; where a person needs one, a member of the sysadmin group opens it with their own credentials, as described under remote support.

**Managed systems keep working when LinTune is unavailable.** Users can still log in, services still run and the last valid policy is still enforced if the server is down or the network is lost. LinTune must never be a dependency of a login or of a boot.

**LinTune owns only what it places.** Configuration is delivered as drop-in files and discrete resources that LinTune marks as its own. It does not rewrite the distribution's main configuration files. Removing an assignment removes LinTune's file and returns the system to the distribution default, and hand-managed configuration elsewhere on the system is left alone.

**Every change is attributable, reviewable and reversible.** Profiles are versioned. Each revision records who wrote it and who approved it. The audit record is append-only and tamper-evident. Any revision can be re-deployed.

**The administrator can always see why.** For any setting on any system, both the console and the agent's command line can show which profile set it, through which assignment, and what it overrode. Unexplained behaviour is the commonest complaint about policy systems, and LinTune treats explanation as a feature of the first release.

# How LinTune corresponds to Intune

The table below maps the concepts an Intune administrator already knows to their LinTune equivalents. It is intended as orientation; the detail of each is in the sections that follow.

| Intune concept | LinTune equivalent | Notes |
|:---------------------|:---------------------|:--------------------------------------------|
| Entra ID users and groups | Directory: users and user groups | LinTune is the source of truth, or follows an external identity provider |
| Device enrolment and Autopilot | Zero-touch build | Stock Ubuntu media and the agent; no golden image |
| Enrollment Status Page | Build status | Logins held until the build is complete and verified |
| Device groups, assigned and dynamic | System groups, static and dynamic | Dynamic rules evaluate inventory facts |
| Configuration profiles and settings catalogue | OS configuration profiles | Typed settings delivered as drop-in files |
| App deployment: required, available, uninstall | Application assignments: required, available, prohibited | Native package managers do the installing |
| App configuration policies | Application configuration profiles | Bound to an application in the catalogue |
| Security baselines | Standard configurations | Cyber Essentials, Level 1 and Level 2, supplied ready to assign |
| Endpoint security policies | Security controls | Removable devices, malware protection, Wazuh agent and active response |
| Reports | Assurance reports | Evidence-based technical reports against a named standard |
| Windows Autopatch | Daily patching | Security updates applied every day, with a health gate between rings |
| Feature updates | Release upgrades | Readiness report, then replacement or in-place upgrade, sequenced |
| Defender Vulnerability Management | Vulnerability management | Advisory matching, exposure view, end-of-support detection |
| BitLocker management | Managed disk encryption | LUKS set up at build, TPM binding, recovery keys in escrow |
| Endpoint Privilege Management | Elevation on request | Time-limited, approved grants in place of standing privilege |
| Access reviews | Access review | Scheduled confirmation of every grant by its owner |
| Certificate profiles | Certificate profiles | Machine and user certificates issued and renewed automatically |
| Remote Help | Remote support | Consented screen sharing on workstations and SSH to workstations and servers, for the sysadmin group, through a relay |
| Self-service password reset | Self-service portal | Staff reset their own passwords with a two-factor code |
| Multifactor authentication | Two factors everywhere | Workstations, servers, the LinTune console and the portal |
| FIDO2 security keys | YubiKeys | Issued, proved genuine, inventoried and revoked centrally; one key serves every sign-in |
| Device attestation | Attestation | TPM-verified boot state in place of self-report |
| Compliance policies and Conditional Access | Compliance policies and compliance signals | State is exposed by API and webhook for access decisions elsewhere |
| Update rings | Update rings and maintenance windows | Staged rollout with automatic halt on failure |
| Remediation scripts | Gated scripts | Off by default, signed, dual-approved |
| Windows LAPS | Break-glass credential escrow | Unique per-system credential, rotated after use |
| Role-based access control and scope tags | Roles and scopes | Scope is a tenant and a set of system groups |
| Multi-admin approval | Dual approval | Enforced by the signing service, not the console |
| Remote actions | Actions | Sync, reboot, isolate, retire, erase |
| Company Portal | The `lintune` command and self-service portal | Shows status, available applications and the reason for any setting |

# Architecture overview

LinTune has four parts: a control plane that administrators use and agents report to, a signing service that is the only thing able to authorise change, a content repository from which software and files are served, and an agent on every managed system. Figure 1 shows how they relate and where the trust boundaries lie.

![Figure 1. LinTune architecture and trust boundaries. Agents connect outbound only; the signing service sits behind its own boundary and is the only component able to authorise change on a managed system.](figures/fig1-architecture.svg){width=16.5cm}

## Control plane

The control plane is a PHP application served by Apache. It is divided into four faces that share a codebase but run as four separate Apache instances under separate operating system accounts, each with its own MySQL account holding only the privileges that face requires.

The administration console is the web interface. The administration API is a REST interface that offers everything the console offers, since the console is itself a client of it. The agent API is the only face a managed system ever speaks to; it is served from its own virtual host, accepts nothing without a valid client certificate, and its database account can read a system's own manifest and write that system's own reports and nothing else. A flaw in the agent API therefore cannot be used to read administrator credentials or to alter a profile, because the database will refuse. The fourth face is the self-service portal for staff, described under user management. It is the only face that may be exposed beyond the management network, and its database account can change only the record of the person who has signed in to it.

Behind these faces sit a small number of worker processes, written in PHP and run from the command line under systemd. They compile policy, evaluate dynamic group membership, ingest reports, calculate compliance and send notifications. Work reaches them through Valkey streams. MySQL is the single source of truth; Valkey holds only what can be rebuilt from it, namely the work queues, rate-limit counters, short-lived caches and the small per-system record that makes the heartbeat cheap.

## Signing service and certificate authority

The signing service is a small separate process, running under its own account and reachable only over a local socket, or on its own host where greater assurance is wanted. It holds two things the rest of the control plane does not: the policy signing key, with which every manifest an agent will accept is signed, and the issuing key of the internal certificate authority, with which each agent's client certificate is issued.

It does not sign whatever it is handed. Before signing a manifest it checks, from its own records, that every profile revision in that manifest carries the approvals that the rules require. From the phase in which dual approval is introduced, an approval is a WebAuthn assertion made by the approving administrator's security key over the hash of the revision, and the signing service verifies that assertion itself against the public keys it holds. The web tier can relay an approval but cannot manufacture one. This is the control that turns "the console was compromised" from a fleet-wide event into a contained one.

Above the online signing key sits an offline root key, kept off the server altogether. The root signs the online key with a limited lifetime, agents pin the root at enrolment, and the online key can therefore be rotated or revoked without touching every machine. Each manifest carries a generation number that only ever increases and a date after which it must not be newly applied, so that an attacker who can replay old traffic can neither roll a system back to a weaker policy nor hold it indefinitely on a stale one.

## Content repository

LinTune does not invent a packaging format. Applications are installed by the system's own package manager from repositories that LinTune defines and pins, each with its own signing key. The content repository is the part of LinTune that hosts such repositories where an organisation wants its own: an internal APT repository for in-house packages, and staged snapshots of upstream repositories so that the estate installs what was tested and not whatever was published this morning. It also stores the files that configuration profiles deliver, addressed by their SHA-256 hash so that an agent can verify what it fetched against what the signed manifest named.

## Agent

The agent is a small program installed on each managed system from a signed package. It is split into two processes with different privileges, described in detail later: an unprivileged process that talks to the network and verifies what it receives, and a privileged process that applies verified policy and has no network conversation with the server at all. A command-line tool, `lintune`, lets a user or administrator at the machine see its status and the reasons for its configuration.

## Check-in and delivery

Each agent sends a heartbeat once a minute, with a few seconds of random jitter. The heartbeat is a very small request answered from Valkey: the server replies with the generation number of the policy that system should be running and whether any action is waiting. If the number matches what the agent holds, nothing further happens. If it does not, the agent fetches its new manifest, verifies it, applies it and reports. A full report and inventory refresh also takes place every few hours regardless.

This gives a change made in the console about a minute to begin taking effect on any connected system, without long-lived connections that would tie up server processes and without any inbound path to the endpoint. At ten thousand systems the heartbeat amounts to roughly 170 small requests a second, which a single modest server answers comfortably.

Figure 2 shows the path a change takes from an administrator's edit to a verified result.

![Figure 2. The path of a change. Nothing reaches a managed system unless it has been approved, compiled and signed, and nothing is applied until the agent has verified the signature for itself.](figures/fig2-policy-flow.svg){width=16.5cm}

# User management

## Two populations

LinTune holds two kinds of people and keeps them apart. Managed users are the people who log in to the estate's workstations and servers; they are what the brief asks to add, modify, disable and delete. Console administrators are the people who operate LinTune. One person may be both, but the two records are separate, live in separate tables and are authenticated in different ways, so that gaining a login on a workstation is never a step towards the console.

## Identity model

LinTune is the source of truth for managed users and materialises each user as a local account on exactly those systems the user is entitled to use. It does not require the estate to run a central directory that every login depends upon.

This is the most consequential choice in the user design, and the reasoning is as follows. A networked directory such as LDAP with Kerberos gives one place to change a password, but it makes every login depend on the directory being reachable, adds a service that must itself be highly available and defended, and suits roaming laptops poorly. Local accounts created and maintained by the agent need nothing at the moment of login, keep working through any outage, and leave no additional authentication service exposed. Their weakness is that a change takes effect only when the agent next checks in, which the one-minute heartbeat and the lease mechanism described below reduce to a short and bounded window. For organisations that already run a directory, a later phase adds a mode in which LinTune configures the directory client and the access rules on each system and leaves the accounts where they are.

Every user has a username, a display name, a numeric user ID and a primary group with the same number, a login shell, a home directory, a status, and optionally an expiry date. LinTune allocates the numeric ID itself from a range reserved for it, by default 20000 to 59999, so that the same person has the same ID on every system and file ownership stays coherent across the estate and across backups. Administrative accounts, described below, are allocated from a separate range, 60000 to 64999, so that firewall and audit rules on every system can recognise them by number alone. An ID is never issued twice, even after its user has been deleted, so files left behind by a former user can never silently become the property of a new one. Usernames are treated as permanent; renaming is possible but is a separate, deliberate operation because of what it does to home directories and ownership.

Users are gathered into user groups. Entitlement is then granted from user groups to system groups: the engineering group may log in to the engineering workstations; the platform team may log in to the production servers with a named level of privilege. A user appears on a system only because some grant says so, and disappears from it when the grant is withdrawn.

## Lifecycle

A managed user moves through the states shown in Figure 3.

![Figure 3. The lifecycle of a managed user. Disabling is immediate and fully reversible; deletion is deliberate, delayed and approved.](figures/fig3-user-lifecycle.svg){width=16.5cm}

**Adding a user.** An administrator with the user administration role creates the record, or it arrives from an external identity provider. The user is placed in groups, and the grants attached to those groups determine the systems on which an account will exist. A user may be created in a staged state ahead of a start date and become active automatically at 00:00 UTC on that day. On each entitled system the agent creates the account, the home directory from the configured skeleton, the group memberships and the authorised keys at its next check-in.

**Modifying a user.** Changes to attributes, group membership, keys and privilege are made on the central record and carried to every affected system. Adding a user to a group may create accounts on new systems; removing a user from a group removes the account from systems the user is no longer entitled to, with the home directory handled according to the same retention rule as deletion.

**Disabling a user.** Disabling is designed to be something an administrator can do instantly and without hesitation, because it removes access completely and destroys nothing. Locking a password is not enough on Linux, since a locked account can still be entered with an SSH key and may still have running sessions and scheduled jobs. On every system where the account exists the agent therefore locks the password and expires the account, withdraws the authorised keys, ends the user's sessions and processes, and suspends the user's scheduled jobs and lingering services. Centrally, any SSH certificates issued to the user are revoked and any portal session is ended. The home directory and its contents are untouched, and re-enabling the user restores everything as it was. Connected systems act within about a minute; the console shows, system by system, where the disablement has been confirmed and where it is still pending.

**Deleting a user.** Deletion happens in two stages. The first marks the user as deleted, which has the full effect of disabling and starts a retention period, thirty days by default, during which the deletion can be undone. At the end of that period the account is removed from each system. What happens to the home directory is a matter of policy set per tenant: it may be archived, encrypted to an escrow key and uploaded before removal; it may be retained in place under root ownership; or it may be removed. The agent then reports any files elsewhere on the system still owned by the departed user's ID, so that nothing is orphaned unnoticed. Deleting many users at once requires a second administrator's approval.

## Authentication material and privilege

Remote login uses no passwords. Servers, and workstations when they are supported remotely, accept SSH only from administrative accounts using their own key with a second factor, certified by LinTune's SSH authority, as described under remote support. No authorised-keys files exist on managed systems, so access cannot be extended by adding a key by hand, and revocation is central.

Where a password is needed, for workstation login and for confirming privileged commands, the user sets it through the self-service portal. LinTune keeps only a salted hash in the format the target systems use and never the password itself, and delivers that hash only to systems on which the user is entitled to log in. Every sign-in needs a second factor, as described below under two factors everywhere.

Privilege is granted through named sudo roles and never by editing files by hand. A sudo role is a described set of permitted commands; a grant attaches it to a user group on a system group. The agent renders each role as its own file, checks it with the system's own syntax checker before installing it, and refuses to install a file that fails.

The agent manages only accounts within LinTune's ID range and only files it placed. Every other local account is left alone but is recorded in the inventory. An account that appears outside LinTune's management, particularly one with a login shell or with root's ID, is reported and can be made a compliance failure. The estate therefore gains a continuous census of local accounts as a by-product.

## Systems that are offline

A system that is switched off or disconnected cannot hear that a user has been disabled. Two measures bound the risk. Short-lived SSH certificates expire of their own accord. And a tenant may switch on account leases, under which the agent sets each managed account to expire a set number of days ahead and renews that date at every successful check-in; a machine that has been out of contact for longer than the lease stops accepting managed logins until it has checked in again. Leases are a trade between availability and assurance, so they are a policy choice per system group: sensible for laptops, rarely for a server in a rack.

## Break-glass access

Every managed system carries one local administrative account that is outside the normal user model, for use when everything else has failed. Its credential is unique to that system, generated by the agent, encrypted to an escrow key and stored centrally. Retrieving it requires the appropriate role, is recorded prominently in the audit log, raises a notification, and causes the credential to be rotated automatically shortly after use. This is the same service that LAPS provides on Windows.

## Console administrators and roles

Console administrators sign in with a password and a hardware security key or passkey; no sign-in to LinTune, by anyone, uses a single factor, and sensitive operations ask for the key again at the moment they are performed. Sessions are short and bound to the browser that began them. Sign-in through an external identity provider using OpenID Connect is supported for organisations that have one.

What an administrator may do is determined by role, and where they may do it by scope. A scope is a tenant together with a set of system groups and user groups. The built-in roles are set out below. The role that writes policy and the role that approves it are distinct, and a person holding both cannot approve their own revision.

| Role | May do |
|:-----------------------|:----------------------------------------------------------------|
| Global administrator | Everything within a tenant, including managing other administrators |
| User administrator | Create, modify, disable and delete users and user groups; manage grants |
| Systems administrator | Enrol and retire systems, manage system groups, run non-destructive actions |
| Application manager | Maintain the application catalogue, repositories and update rings |
| Policy author | Create and edit configuration profiles and assignments, as drafts |
| Approver | Approve or reject revisions and destructive actions raised by others |
| Helpdesk | View users and systems, trigger a sync, approve device exceptions, report a device lost, issue an authenticator recovery when a second person approves |
| Remote support | Open support sessions to workstations and servers; held only by members of the sysadmin group |
| Group owner | Approve elevation requests and complete access reviews for the groups they own; change nothing else |
| Client viewer | Read their own tenant's estate, compliance and reports through the client portal; sign off exceptions |
| Auditor | Read everything, including the audit log; generate assurance reports; change nothing |

## The sysadmin group and administrative accounts

On every managed system, the only people who can run commands as root are members of the sysadmin group, and they do so only through administrative accounts kept for that purpose. This is a fixed rule of the design and not a setting. It also meets the Cyber Essentials requirement that administrative work is done from separate accounts that are not used for email, web browsing or other everyday activity.

Each member of the sysadmin group therefore holds two accounts. The everyday account is used for mail, documents and the web, and never carries privilege. The administrative account is named after the person with a fixed suffix, such as `peter-adm`, takes its ID from the administrative range, and is the only kind of account LinTune will place in the sysadmin group. Three controls keep it to administrative work. It cannot start a graphical session, because the login screen refuses members of the sysadmin group. Its processes cannot reach the internet, because a host firewall rule on every managed system, matching the administrative ID range, permits them to reach only the LinTune server, the internal package mirrors and managed systems over SSH; mail and browsing are therefore prevented and not merely forbidden. And it authenticates to servers over SSH only with a hardware security key, using OpenSSH's own security-key types. A sysadmin at a workstation switches to the administrative account from the everyday session, or connects to a server with it, and then uses sudo, which asks for the account's password each time after a short interval. Every command run through sudo is logged and forwarded to the SIEM.

The rule is enforced on both sides. The server will not compile a sudo grant for any group other than sysadmin, will not add an everyday account to that group, and needs the approval of two people to create an administrative account. The agent will not install a sudo rule that names anyone else, and reports any sudo rule it did not write. When a person leaves the sysadmin group their administrative account is disabled at once, and membership of the group is confirmed at every access review.

Every other way to root is closed. The root account has no usable password and cannot log in over SSH. Switching to root with `su` is limited to the sysadmin group. Polkit, which authorises privileged actions on the desktop such as installing software, changing system settings or managing disks, recognises only the sysadmin group as administrators, so those prompts ask for an administrative account. Ubuntu's own `sudo` and `admin` groups are kept empty, and so are the groups that are equivalent to root, among them `lxd`, `docker`, `libvirt` and `disk`, unless a policy places administrative accounts in them. The temporary account used during a build is removed when the build completes. A member found in any of these groups, or a privileged rule that LinTune did not write, is a compliance failure and an event for the SOC.

The break-glass account described below is the single exception. It is not a person's account, its credential is unique to each system and held in escrow, its use requires approval and raises an alert, and it is rotated after every use.

## Security teams without root

Penetration testers and SOC analysts are not members of the sysadmin group and cannot be given sudo, yet some of their tools need privileged access to the network. The design meets this without root in two ways.

The first is narrow capability. A tool that needs a specific privilege receives that privilege alone, on that program alone: raw sockets for the port scanners, packet capture for Wireshark's capture helper, the right to listen on low ports for Responder. The program is executable only by the team's group, and the capability is granted only on that team's workstations. A package update replaces the program and drops the capability, so the agent re-applies it after every update. Each capability granted is listed in the system's inventory and in assurance reports. The capability to administer network interfaces does allow its holder to reconfigure them, which is an accepted risk on a testing workstation and is recorded as such.

The second is the disposable virtual machine. Anything that genuinely needs root, such as a custom exploit, a tool that insists on running as root, or the detonation of a malware sample, runs in a virtual machine that is built from Ubuntu 26.04 with the team's toolkit, runs as the user's own process on the host, and is discarded at the end of the engagement or case. The user is root inside the guest and an ordinary user on the host. Where a guest needs to reach a client's network directly, it is attached to a bridge that LinTune creates and names, through QEMU's bridge helper, whose own allow-list states which bridges may be used; no privileged group is required.

## Cyber Essentials and access control

The table sets out how the requirements of Cyber Essentials v3.3 for user access control and secure configuration are met on managed systems, and what evidence LinTune holds for each.

| Requirement | How LinTune meets it | Evidence held |
|:----------------------|:------------------------------------------|:----------------------|
| A process to create and approve accounts | Accounts are created only through LinTune or from the HR system through SCIM; administrative accounts need two approvals | Audit log, account records |
| Unique credentials for each user | Named individual accounts only; the only shared account is break-glass, unique to each system and held in escrow | Account census of every system |
| Remove or disable accounts no longer needed, including after a defined period of inactivity | Leavers disabled at once; accounts unused for 90 days disabled automatically | Lifecycle records, inactivity report |
| Remove special privileges when no longer needed | Administrative account disabled on leaving the sysadmin group; quarterly access review | Signed review campaigns |
| Separate accounts for administration, not used for email or browsing | Administrative accounts in their own ID range, with no graphical login and no internet access | Firewall rule and login policy in force |
| Authenticate before access; device locking | No automatic login; screen locks after idle time and on suspend | Desktop settings in force |
| Password quality | At least 12 characters with no maximum, checked against a list of common passwords, on systems and in the portal | Password policy in force |
| Brute-force protection | Account locks after 10 failed attempts | Lockout policy in force |
| Unlock credential of at least 6 characters | The account password, of at least 12 characters, with a touch of the user's security key | Desktop settings in force |
| Multi-factor authentication | Two factors at every sign-in: password and security key on workstations, SSH key with PIN on servers, password and security key in the LinTune console, password and code in the portal; cloud services are outside LinTune and reported as not assessable | Key and authenticator enrolment records |
| Auto-run disabled | Desktop media auto-run disabled and locked | Desktop settings in force |
| Remove unnecessary accounts, software and services; change defaults | Minimal installation plus role only; build account removed; SSH on workstations reachable only through the support relay; prohibited applications removed | Signed build record, inventory |
| Software licensed and supported; updates within 14 days | Approved sources only; users cannot install software; daily patching | Patching and vulnerability records |

The figures are those of the standard as it stands in v3.3, which permits a password of at least 12 characters, or at least 8 with a deny list, and requires locking after no more than 10 failed attempts or throttling to no more than 10 in 5 minutes. LinTune applies the stricter combination of both.

## Two factors everywhere

Every sign-in to a managed system and to LinTune needs two factors. There is no setting that turns this off.

At a workstation, staff sign in with their password and a touch of their own hardware security key, and unlock the screen in the same way. The security key works without a network connection: when a person enrols a key, the desktop companion creates the credential on the key and sends only its public part to LinTune, which distributes it to every system the person is entitled to use. The module that checks the key at sign-in, `pam_u2f`, is in Ubuntu's universe component and is approved by name for every role. A person whose key is lost or broken can be given a bypass for one device, for no more than a day, by the helpdesk with a second person's approval; the bypass is recorded and the SOC is told.

Administrative accounts use their security key with its PIN for every SSH connection, which is two factors in one device, and sudo then asks for the account's password. On a workstation, switching to the administrative account needs both its password and a touch of the key.

The LinTune console needs a password and a hardware security key or passkey, and asks for the key again before any sensitive action. API tokens are created only from a session that has passed both factors, and expire. The self-service portal needs a password and a code from an authenticator application, or the person's security key.

Two narrow exceptions are deliberate. The encrypted disk on a laptop is unlocked at boot by the TPM and a PIN, which are themselves two factors, before any sign-in takes place. The break-glass account is used when everything else has failed, possibly when security keys are not to hand; it therefore takes its escrowed password alone at the machine, but obtaining that password needs two-factor sign-in to LinTune and a second person's approval, and every use raises an alert.

## YubiKeys

YubiKeys are the standard security key. Any FIDO2 key that meets the policy can be admitted, but YubiKeys are managed through their whole life, and one YubiKey serves every factor a person needs.

**What a YubiKey is used for.** A YubiKey provides a different credential for each use, all held on the same key. Sign-in and screen unlock on workstations use a FIDO2 credential, checked by `pam_u2f`. SSH uses an OpenSSH security-key credential that requires the key's PIN, which LinTune's SSH authority certifies as described under remote support. The LinTune console and the self-service portal use WebAuthn. Codes for the portal come from the key's one-time password slot: a touch of the key types a single-use code into the field. LinTune programmes that slot with a secret of its own when the key is issued and checks the codes itself, so no code is ever checked by Yubico's cloud service and a person needs no telephone. A laptop's encrypted disk can be unlocked at boot with the YubiKey and its PIN, through systemd's own FIDO2 support, as an alternative or an addition to the TPM and PIN. And the shares of the root keys held by the custodians are each stored on a YubiKey.

**Issue.** A YubiKey is issued at a key issuing station, a workstation role reserved for members of the sysadmin group. The station checks that the key is genuine by verifying the attestation certificate it presents for its FIDO2 credentials against Yubico's attestation root, which LinTune pins; a key that cannot prove it was made by Yubico is refused. The station records the key's serial number, model and firmware version in the asset register against the person, configures the one-time password slot, and requires the person to set the FIDO2 PIN before first use. The person then enrols the key's credentials through the desktop companion, which creates each credential on the key and sends only its public part to LinTune. LinTune distributes the public credentials to every system the person is entitled to use, so a single key works at every desk and offline.

**Two keys for each person.** The proposal is that every member of staff holds two YubiKeys, both enrolled: one carried and one kept safely. Losing one key then locks nobody out, and the bypass described above is rarely needed.

**Loss and departure.** A person who loses a key reports it in the portal with their other key, or to the helpdesk. One action then withdraws everything that key held: its sign-in credentials are removed from every system at the next check-in, its SSH certificates are added to the revocation list, its WebAuthn registrations are deleted, and its one-time password secret is disabled. When someone leaves, their keys are returned and reset, and either reissued or destroyed, and the asset register records which.

**Firmware that cannot be updated.** A YubiKey's firmware is fixed when it is made and cannot be changed afterwards. When a flaw is found, the only remedy is to replace the affected keys, as happened in 2024 with the side-channel flaw known as EUCLEAK, which affected YubiKey 5 keys with firmware before 5.7. LinTune therefore treats key firmware versions like any other software inventory: it matches them against published advisories, lists the affected keys and their holders, and raises them for replacement. A policy can refuse keys below a minimum firmware version at issue.

**Device control.** A YubiKey presents itself as a keyboard as well as a security key, because that is how it types its one-time codes. Device control therefore permits YubiKeys by Yubico's vendor identity and, once a key is issued, by its serial number, while still refusing an unknown keyboard that appears alongside an existing one.

**Packages.** On staff workstations a YubiKey needs only `pam_u2f`, which is already approved, and components in main: the FIDO2 library, OpenSSH, systemd and its rules for security keys. Configuring the one-time password slot and the key's other applications at issue uses Yubico's management tool, which is in universe and is admitted for the key issuing station alone.

## The self-service portal

Staff manage their own credentials in a portal that is part of LinTune's web interface. It is the fourth face of the control plane, runs as its own Apache instance, and can change only the record of the person signed in to it. It is the one part of LinTune that may be reachable from outside the management network, because a person who has forgotten their password will often be using a telephone to reach it.

The portal offers five things: resetting a forgotten password, changing a known one, enrolling or replacing an authenticator application, generating a fresh set of single-use recovery codes, and seeing the security keys and devices registered to the person. Resetting a forgotten password needs the username and a single-use code, which can come from the person's YubiKey at a touch or from an authenticator application, or a WebAuthn sign-in with their YubiKey, or one of their single-use recovery codes. Changing a known password needs the current password and a code. A new password must meet the same rule as everywhere else, at least 12 characters with no maximum, and is checked against a local list of common and breached passwords held on the server, so that no password is sent outside.

Several measures protect the reset itself, since it is the route an attacker would most like to use. Attempts are limited for each username and each network address, and lock after repeated failures. Every response is worded the same whether or not the username exists, so that the portal cannot be used to discover usernames. Every reset, and every change to an authenticator, is announced to the person by email at once, so that a reset they did not make is noticed. Authenticator secrets are stored encrypted under a key held in the signing boundary. Administrative accounts cannot be reset through the portal at all; they are reset by another member of the sysadmin group, with approval.

A person enrols their authenticator when they first start, using a one-time enrolment code issued through LinTune when their account is created, and receives ten recovery codes at the same time. Someone who has lost both their authenticator and their recovery codes is re-enrolled by the helpdesk after confirming who they are, with a second person's approval.

A new password takes effect on every system the person may use at that system's next check-in, normally within a minute. A laptop that is switched off or out of contact keeps the old password until it next connects, and the portal says so. Passwords are not changed on the systems themselves: the `passwd` command on a managed system refers the person to the portal, so that the central record and the systems never disagree. The company's other services, such as Nextcloud, mail and Matrix, keep their own sign-in. Making LinTune the identity provider for them, through OpenID Connect, would give staff one password and one set of factors everywhere; it is a natural next step but is not yet designed.

## Elevation on request

Elevation applies only within the sysadmin group. An administrative account may hold its sudo role on systems in its scope as a standing grant, or receive it by request, as the tenant decides for each group of systems; the proposal for UK Cyber Defence is standing grants on workstations and grants by request on production servers. No other account can request elevation or receive it. An administrative account that needs a sudo role on a system asks for it, with the `lintune elevate` command or from the portal, stating the role, the system, the reason and how long it is needed. The request goes to the owner of the system group, who approves it with a security key. A tenant may mark particular low-risk roles as self-approving, in which case the user's own security key is sufficient and the request is still recorded.

An approved request becomes a grant that is signed like any other policy and delivered at the next heartbeat. The agent writes it as a sudo rule carrying its own expiry time, so that sudo itself stops honouring the rule when the time passes, even if the agent has stopped. Commands run under an elevated grant are logged and forwarded to the SIEM, and a tenant can ask for the terminal session to be recorded for chosen roles. A standard configuration can require that privilege on a group of systems is available only in this way.

Elevation needs the system to receive the signed grant, so it needs a connection. A system that is cut off is what break-glass access is for.

## Access review

Every grant has an owner, and owners are asked on a schedule to confirm that each grant is still needed. A review campaign covers a set of groups, runs quarterly by default, and presents each owner with the people who hold access to their systems, the privilege each holds, when it was last used and who approved it. The owner confirms, reduces or withdraws each one. A grant left unanswered at the deadline is escalated and then, if the tenant's policy says so, suspended.

The same mechanism reviews console administrators and their roles, exceptions to standard configurations, permitted removable devices and retrievals of break-glass credentials. Each completed campaign is frozen and signed as evidence, and assurance reports cite it.

Between reviews, LinTune watches for accounts that have gone unused. A managed account with no login anywhere for a set period, ninety days by default, is flagged to its owner and can be disabled automatically.

## Federation

LinTune need not be the place where a person is first created. It accepts provisioning from an external identity provider over SCIM 2.0, so that a joiner, mover or leaver recorded in the organisation's identity system arrives in LinTune as an add, a modify or a disable without anyone touching the console. LinTune still allocates the numeric IDs and still decides, through grants, where accounts exist.

# Systems management

## Enrolment

A system joins LinTune by presenting an enrolment token. A token is created in the console, is bound to a tenant and to the system group its systems should land in, and expires after a set time or a set number of uses. The agent is installed from LinTune's signed package repository and enrolled with a single command, or with no command at all when the token is supplied through cloud-init or an Ubuntu autoinstall file, which makes enrolment part of building the machine. The standard build process that uses this is described under standard builds.

At enrolment the agent generates its own key pair, on the machine's TPM where one is present so that the key cannot be copied off, and sends a certificate request together with the token and a first set of facts. The server returns a client certificate and the root of trust. The private key never leaves the system. Certificates are short-lived and renewed automatically. A system enrolled with an ordinary token waits in a pending state until an administrator approves it; tokens marked as pre-approved, intended for automated builds, skip that step. If two machines ever present the same identity, as happens when a disk image is cloned after enrolment, the mismatch in their counters is detected and both are held for review.

## Adopting existing systems

Most estates that take up LinTune will already be running, so enrolment has a second form for machines that were built and configured by other means. An existing system is enrolled in observe mode, in which the agent changes nothing. It reads the system's present state across every domain of the settings catalogue, together with its accounts, privileges, packages, repositories and services, and reports it.

From that the console produces a discovery report, which compares the machine with the profiles of the group it is destined for and with any standard configuration, and sorts every setting into one of three kinds: already as intended, different, or not covered. It can also work in the other direction and capture a machine's present values as a draft profile. Across a set of similar machines it shows the values most of them share and the machines that differ, which is usually the quickest way to find out what an estate's real standard is.

Existing local accounts are matched to LinTune users by name. Where the numeric ID differs from the one LinTune would allocate, the administrator chooses between keeping the old ID for that user as a recorded override and renumbering in a maintenance window, in which the agent changes the ownership of the user's files to match. Existing SSH keys and sudo rules are imported into their managed forms for review, not silently adopted.

The agent detects other management tools on the system, including Ansible, Puppet, Salt, Chef and cloud-init, and files that declare themselves managed by something else, and the discovery report lists every place where LinTune and another tool would manage the same thing. A yield list names paths that LinTune will leave alone. Takeover then proceeds one domain at a time, each first in audit mode and then enforced. Groups, labels and keys can be imported from an Ansible inventory or a CSV file to save typing.

## Inventory

Each system reports what it is: hardware, firmware and Secure Boot state, distribution and kernel, installed packages and versions, services, listening ports, local accounts, disks and whether they are encrypted, network interfaces, time of last boot and whether a restart is pending. Facts are sent in full at enrolment and as changes thereafter. Inventory is the raw material for dynamic groups, for compliance and for reporting, and administrators can attach their own labels to a system, such as its role, owner or location.

LinTune inventories machines and does not observe people. It does not collect browsing history, keystrokes, screen contents, file contents or geographic position, and the design does not provide a way to add them.

## System groups

A system group is a named set of systems, and is the unit to which configuration is normally assigned. Groups are of two kinds. A static group contains the systems an administrator places in it. A dynamic group contains every system whose facts satisfy a rule, for example every system running Ubuntu 26.04 that carries the label `role=web`; membership is recalculated whenever a relevant fact changes, so a newly enrolled web server joins the group and receives its configuration without anyone acting.

Rules are written in a small expression language of comparisons joined by `and`, `or` and `not`. They are parsed and evaluated by LinTune's own evaluator and are never passed to a general-purpose interpreter. A system may belong to any number of groups. Three groups are built in and cannot be removed: all systems, all workstations and all servers. Groups do not nest in the first release; nesting makes the answer to "why does this system have this setting" markedly harder to give, and membership of several groups meets the same need.

## The assignment model

The brief asks for the same thing three times: applications, operating system configuration and application configuration must each be deployable to one system, to a group, or to everything. LinTune meets this with a single assignment model used identically by all three, so that an administrator learns it once.

An assignment joins a thing to a target. The thing is an application, an OS configuration profile or an application configuration profile. The target is one of three kinds: a single system, a system group, or the whole tenant. An assignment may also name exclusions, so that a profile can be given to every server except those in a named group.

When several assignments reach the same system and disagree, the more specific wins. An assignment to a single system outranks one to a group, which outranks one to the whole tenant. Where two groups disagree, each group carries a priority number set by the administrator and the higher priority wins. An exclusion always beats an inclusion. Figure 4 illustrates this.

![Figure 4. Assignment precedence. The same model governs applications, operating system configuration and application configuration.](figures/fig4-precedence.svg){width=16.5cm}

Resolution takes place setting by setting and not profile by profile. If a tenant-wide profile sets twenty SSH options and a group profile sets one of them differently, the system receives nineteen from the first and one from the second. Settings whose value is a list declare whether lists from different profiles are merged or whether the winner replaces the rest.

Two things make this predictable in practice. The console shows the effective policy for any system or group before anything is deployed, with every conflict and its resolution marked, and it warns at the time of writing when a new assignment would be wholly overridden. And every assignment can be made in audit mode first, in which agents report what they would change and change nothing.

## Application deployment

An application in LinTune's catalogue is a description: its name and publisher, the package that provides it on each supported distribution, the repository that package comes from, an optional version constraint, and any configuration profiles that belong to it. Packages may be native DEB or RPM packages, Snaps or Flatpaks. A fifth type, a signed bundle of files with a manifest, exists for software that is published in no other form.

An application is assigned with one of three intents. Required means the application is installed and kept installed. Available means a user of a workstation may install it for themselves from the self-service portal or with the `lintune` command, without administrative rights. Prohibited means the application is removed if found and kept absent. A version may be pinned or held where a specific release matters.

Repositories are objects in their own right. Each has a location, a signing key that is trusted for that repository alone, and a priority. LinTune configures them on the systems that need them and removes them from those that do not, which also means that the set of places from which a system will accept software is itself under central control and visible in one list.

Rollout is staged. An update ring is an ordered series of system groups with a delay between each: a pilot group first, then a wider group, then the rest. Within a ring, changes are applied only inside the maintenance window defined for each group. If the proportion of failures in a stage passes a threshold the rollout halts itself and waits for a person. Restarts are never forced on a server outside its window, and a workstation user is warned and given the chance to defer. These rings govern new applications, version changes and feature updates. Security updates follow the faster daily cycle described under patching and vulnerability management.

Because an agent installs through the native package manager, a failed installation leaves the system in whatever state that package manager's own transaction handling leaves it, which is generally sound. Where the filesystem supports snapshots, a profile may ask for one to be taken before a change so that it can be reverted as a unit.

## Core operating system configuration

Operating system configuration is delivered through profiles built from a catalogue of typed settings. A setting has an identifier, a type, permitted values, a description, the distributions and versions it applies to, and a provider in the agent that knows how to put it into effect and how to check it. Because settings are described as data, the console builds its forms from the catalogue, validation is uniform, and new settings can be contributed without new code running on the server. The domains the catalogue covers at first release are listed in Appendix B and include accounts and authentication, the SSH server, sudo, kernel parameters and modules, filesystems, time, name resolution, the host firewall, logging and audit, mandatory access control, updates, removable storage, the desktop session, certificate trust, network profiles and services.

Wherever the subsystem supports it, the agent applies a setting by writing a drop-in file with a recognisable LinTune name into the directory that subsystem provides for the purpose, and leaves the distribution's own file as shipped. Where a subsystem offers no such directory the agent manages a clearly delimited block or the whole file, and the catalogue says which.

Three safeguards apply to every change. Before a new configuration is activated it is checked with the subsystem's own validator wherever one exists, and a configuration that fails is not installed. The previous state is kept, so that a failed activation is reversed automatically. And for changes that could cut a system off, meaning the firewall, the network and the SSH server, the agent applies the change provisionally and makes it permanent only once it has completed a fresh check-in with the server; if it cannot, it reverts. A mistaken firewall rule therefore costs a few minutes and not a visit to every machine.

A profile is assigned in one of two modes. In enforce mode the agent corrects any drift it finds at each evaluation, and watches the files it manages so that a change made by hand is noticed and reported at once and not hours later. In audit mode it reports differences and leaves the system alone. Those reports of unexpected change are forwarded as events and are a useful signal to a security operations team in their own right.

LinTune is supplied with three standard configurations built from this catalogue, for Cyber Essentials and for two levels of hardening. They are described in their own section below.

## Application configuration

An application configuration profile sets the configuration of one application and is attached to that application in the catalogue. It is assigned through the same model as everything else, so that a web server's configuration can be set once for the tenant, varied for a group, and overridden on a single machine.

A profile is made of managed items of three kinds. A structured item sets named keys in a configuration file whose format LinTune understands, such as INI, JSON, YAML, TOML or XML, and changes only those keys, leaving the rest of the file as it was. A drop-in item places a whole file in a directory the application reads. A template item renders a whole file from a template. Templates are deliberately logic-less: they substitute values and repeat sections, and cannot execute anything.

The values come from variables, which are defined at tenant, group and system level and resolved with the same precedence as assignments, together with the system's own facts. One profile can therefore serve an estate in which each machine needs its own hostname, address or peer list. Secrets are a distinct kind of variable. They are stored encrypted under a key held by the signing service, are never shown again in the console once entered, and are delivered to an agent encrypted to that system's own public key, so that a secret intended for one machine is of no use if intercepted or if read from another's manifest.

Each application definition names how its configuration is checked and how the application is told to take up a change, whether by reloading or restarting. Those commands are fixed in the definition, which is itself approved, and are not free text in a profile. The agent orders the work so that an application is installed before it is configured and is reloaded once after all of its changes, and it skips configuration for an application that is not present.

The catalogue is supplied with definitions for commonly managed applications, among them the Firefox and Chromium policy files, Apache, nginx, PHP, MySQL, the OpenSSH client, Docker and the Wazuh agent, and is intended to grow by contribution.

## Compliance

A compliance policy states conditions a system should meet: the disk is encrypted, Secure Boot is on, no security update is more than fourteen days outstanding, the assigned standard configuration is in force, no unmanaged account has a login shell. Each system is evaluated as compliant, non-compliant, within a grace period, or unknown where it has not reported recently. The result is shown in the console, summarised in reports, and published through the API and by webhook, so that a VPN concentrator, an identity provider or a network access controller can decline to admit a system that has fallen out of compliance. LinTune supplies the signal and leaves the enforcement to the system that owns the door.

## Actions

Beyond standing policy, an administrator can ask a system to do something once. The non-destructive actions are to synchronise now, to collect a diagnostic bundle, to restart at a stated time, and to rotate the break-glass credential. The consequential actions are to isolate a system, which applies a firewall profile that leaves it able to reach only LinTune and nominated security systems; to retire it, which removes LinTune's configuration, credentials and agent and returns the machine to an unmanaged state; and to erase it, which on an encrypted workstation destroys the disk's key slots so that the data is unrecoverable.

Every consequential action requires a second administrator's approval, verified by the signing service. Each carries a short delay during which it can be cancelled. And each is subject to a rate limit per tenant that no single approval can lift: a request to erase or retire more than a small number of systems in an hour is refused outright until the limit is raised by a separate approved change. An attacker who gains an administrator's session cannot use LinTune to destroy the estate in an afternoon.

Gated scripts complete the picture. Some tasks do not fit any typed resource, and a managed, reviewed script is better than an administrator logging in to fifty machines. A tenant may switch the capability on; it is off by default. Scripts are stored and versioned, require approval for each revision, are signed like any other policy, and run in a confined transient unit with a time limit and their output captured to the audit record.

## Lost or stolen devices

Reporting a device lost is a single action, open to the helpdesk, that sets everything else in motion. The system is marked lost. Its certificate is from that moment accepted for one purpose only, which is to collect the instruction waiting for it; every other request it makes is refused. The certificates issued to it for network access and VPN are revoked. The user's SSH certificates are revoked and their sessions elsewhere are ended if the tenant's policy says so. LinTune then lists every secret that was ever delivered to that device, because it knows exactly which they were, and marks each for rotation.

The instruction waiting for the device is either to lock, which ends sessions and refuses logins, or to erase, which destroys the disk's key slots and powers the machine off. Erasure needs a second approval like any other. A device that never connects again is protected by what was already in place: its disk is encrypted, its accounts may be under lease, and the tenant may have chosen the option, described under disk encryption, that withdraws automatic unlocking after a period without contact.

The outcome is a record fit to give to an insurer or a regulator: the encryption state of the disk as last verified, the time and network address of the last contact, the classification of data the asset record says the device held, each action taken and when, and confirmation of erasure if it was received. LinTune does not track the position of devices; the network address is the one any server sees when a client connects. A device that is found again is re-enrolled from a clean build.

# Standard builds

Every machine is built the same way: from unmodified Ubuntu installation media and the LinTune agent, with everything else arriving as policy. There is no golden image. An image has to be rebuilt whenever anything in it changes and is out of date from the day it is made; a machine built from policy is current on the day it is built and explains itself, because everything on it can be traced to the profile that put it there.

## Roles

A role is a system group that carries everything a kind of machine needs: its configuration profiles and standard configuration, its applications and toolkits, the user groups entitled to log in to it, its Wazuh agent group, its patching policy and its maintenance window. A machine's role is the one decision taken about it at build time; everything else follows. The roles proposed for UK Cyber Defence are set out below. LinTune supplies them as examples that any tenant can copy.

| Role | Who can log in | What it carries |
|:---------------------|:---------------------|:------------------------------------------------|
| Office workstation | All staff | Standard desktop and office tooling, Cyber Essentials and Level 1 configurations |
| Penetration testing workstation | The pentest group | Office workstation, plus the penetration testing toolkit, engagement workspaces and the scope guard |
| SOC workstation | The SOC group | Office workstation, plus the SOC toolkit, case workspaces and analysis virtual machines |
| Key issuing station | Administrative accounts of the sysadmin group only | YubiKey attestation checks, Yubico's management tool, the asset register |
| Cracking server | No interactive login; jobs submitted by the pentest group | GPU drivers, hashcat, job queue, Level 2 configuration |
| Server roles | Administrative accounts of the sysadmin group only | One role for each service, each with its Level 2 configuration, health checks and cluster membership |

Members of the sysadmin group use whichever workstation their other work requires and administer from their administrative accounts; there is no separate administrator workstation.

## The build

There are two ways to start a build, and they end in the same place. In a zero-touch build the machine boots the stock Ubuntu 26.04 installer, which reads a LinTune autoinstall file supplied on a small second USB stick or over the network; Ubuntu's desktop installer has accepted autoinstall files since 23.04 and its server installer since 20.04. The file asks for a minimal installation, creates an encrypted root volume bound to the TPM, creates a temporary build account with a random password that is never disclosed, and installs and enrols the agent. In a one-command build, someone who has just installed Ubuntu by hand runs a single bootstrap command with an enrolment token. The token carries the server's address and the fingerprint of the LinTune root, so the very first connection is authenticated, and the agent is fetched from LinTune's signed repository and verified before it is installed. From that point both routes are identical and need no one.

The agent then works through eight stages, shown in Figure 5. It enrols, generating its key in the TPM and proving its boot state. It identifies its role, first from the asset record, where machines can be registered in advance by serial number with a role and a primary user, then from the group bound to the enrolment token, and otherwise by waiting for a systems administrator to assign it. It lays the baseline: package sources pinned to LinTune's mirrors, the component policy, the host firewall, time, logging, and the encryption check. It applies the identity and privilege model: the sysadmin rules, polkit, the closing of root, the accounts of the users entitled to the role, and the removal of the build account. It applies security: the standard configuration, the Wazuh agent in the role's group, malware protection and device control. It installs the role's tooling. It patches to the current daily snapshot and restarts. Finally it verifies: the compliance evaluation runs, attestation is repeated, the role's health checks pass, and only then does the machine declare itself ready.

![Figure 5. The standard build. Every machine starts from stock Ubuntu media and reaches the same verified state; logins are held until stage 8 completes.](figures/fig5-build.svg){width=16.5cm}

While the build is in progress the login screen says so and shows the stage reached, and the agent refuses every login except the break-glass account. A stage that fails is retried, then reported to the console with its cause, and because every step is idempotent a build resumes where it stopped once the cause is fixed.

A completed build produces a build record, signed by the agent and countersigned by the server: the role, every package and version installed, the configuration applied, the compliance result at the moment of release, and the time taken. It is kept with the asset record and is the evidence an assessor sampling devices for Cyber Essentials Plus would ask to see.

A machine can be rebuilt with one approved action. The agent destroys the disk's key slots, the machine starts the build again, and with an asset record in place it returns to the same role and the same primary user without anyone visiting it. Servers are built in the same way from the Ubuntu Server installer, into server roles.

# Standard tooling

## Where tools come from

Every tool on a managed machine comes from one of four sources, in this order of preference. The first is Ubuntu's main component. The second is the tool's publisher's own signed package repository, where the publisher maintains one. The third is a LinTune toolkit package: LinTune's content pipeline fetches the tool's upstream release, verifies its signature or published checksum, and builds a signed package that is installed, patched, inventoried and listed in the software bill of materials like any other. Python tools are packaged as self-contained environments with every dependency pinned by hash, and Go and Rust tools as the verified upstream binaries, so nothing is fetched at run time and no package manager for a language is needed on the workstation. The fourth is Ubuntu's universe component, admitted by name for a particular role and watched: if a critical or high flaw in such a package has no fix available without a subscription within the fourteen days that Cyber Essentials allows, LinTune raises it, and the tool is switched to a toolkit build or removed until it is fixed.

The toolkits are a commitment. A tool built by the pipeline is LinTune's to keep current, so each one has a named owner in the team that uses it, and the console shows how far each build is behind its upstream.

## Standard desktop

Every workstation runs the standard Ubuntu 26.04 desktop: GNOME Shell 50 on the Mutter compositor. Ubuntu 26.04 is the first long-term support release whose GNOME desktop runs only on Wayland; there is no Xorg session, and applications written for X11 run through Xwayland. GNOME Shell uses Mutter's library, which is in main; the separate `mutter` package, which runs Mutter on its own, is in universe and is not needed.

The desktop is configured through the dconf system database with its settings locked where policy requires: the screen lock and idle time, the disabling of media auto-run, the login banner, the approved shell extensions, which are those Ubuntu ships, and the disabling of extensions installed by users. Installing software from the App Center requires an administrative account through polkit, so the self-service catalogue in the desktop companion is how users obtain approved applications. Snap applications are refreshed in the daily window that LinTune sets, and their versions are reported like any other package.

Wayland changes three things for tooling. Screen sharing and remote support go through the desktop portal, which asks the user's consent; tools that capture the screen or inject keystrokes by X11 methods do not work and are not supplied; and older X11 tools in the security toolkits run through Xwayland, and each of them is tested under Xwayland in the conformance suite.

## Office tooling for every workstation

| Need | Standard | Source |
|:-------------------------|:----------------------------------------|:------------------------|
| Desktop and files | GNOME Files, Text Editor, Ptyxis terminal, Papers document viewer, Loupe image viewer, Calculator, Disks, Document Scanner, Snapshot camera, Showtime video player | main |
| Office suite | LibreOffice Writer, Calc, Impress and Draw, with the British English language pack, spelling and hyphenation | main |
| Web browser | Firefox, with policy set centrally | snap from Ubuntu, maintained by Mozilla |
| Email | Pulse Mail in the browser; Thunderbird where a desktop client is needed | none; snap |
| Files, calendar and contacts | The company Nextcloud through GNOME Online Accounts, with documents edited in Collabora in the browser | main |
| File synchronisation | The Nextcloud desktop client, keeping files available offline | universe, watched |
| Chat | Element Desktop, connected to the company Matrix server | Element's signed repository |
| Video calls | Jitsi in the browser | none |
| Remote desktop | Remmina | main |
| Encryption and keys | GnuPG, Passwords and Keys | main |
| Password manager | The Passwords app in the company Nextcloud, with its browser extension | none |
| Fonts | Liberation fonts; Carlito and Caladea, metrically compatible with Calibri and Cambria, delivered as managed font files | main; LinTune |
| Printing and scanning | CUPS with driverless printing, HPLIP | main |
| Fingerprint login | fprintd, where the hardware has a reader | main |
| Protection | ClamAV, the Wazuh agent and the LinTune desktop companion | main; Wazuh's repository; LinTune |

LibreOffice Base is in universe and is not included. The Nextcloud desktop client is the one universe package on every workstation; it is admitted for the office role by name and watched in the same way as the packages admitted for the security roles.

## Penetration testing tooling

The penetration testing workstation adds the following to the office workstation. Tools marked as watched are approved from universe for this role only, as described above. The engagement virtual machine is built from Ubuntu 26.04 with this toolkit, so it stays within the estate and under LinTune's management.

| Purpose | Tools | Source |
|:-------------------------|:----------------------------------------|:------------------------|
| Discovery and scanning | Nmap and Ncat, Masscan, arp-scan, ike-scan, onesixtyone | universe, watched |
| Reconnaissance and web discovery | nuclei, httpx, subfinder, naabu and katana; ffuf, gobuster and feroxbuster; Amass | toolkit |
| Web application testing | Burp Suite Professional | publisher, licensed for each tester |
| | OWASP ZAP, Nikto, WPScan | toolkit |
| | sqlmap, testssl.sh | universe, watched |
| Network and Active Directory | Impacket, NetExec, Responder, Certipy, the BloodHound collector, evil-winrm, Kerbrute | toolkit |
| | Samba client, LDAP utilities, SNMP tools | main |
| Exploitation | Metasploit Framework | Rapid7's signed repository |
| | Exploit Database and searchsploit | toolkit |
| Credentials | John the Ripper | main |
| | Hydra | universe, watched |
| | hashcat, on the cracking server; SecLists and wordlists | toolkit |
| Wireless | Aircrack-ng | universe, watched |
| Traffic | Wireshark and tshark | universe, watched |
| | tcpdump | main |
| | mitmproxy | toolkit |
| Pivoting and tunnelling | proxychains4 | universe, watched |
| | socat, OpenVPN, WireGuard | main |
| | Chisel, Ligolo-ng | toolkit |
| Reverse engineering and exploit development | Ghidra, with OpenJDK 25 from main; pwntools | toolkit |
| | radare2, binwalk, ExifTool | universe, watched |
| | GDB, strace, compilers, Python 3, Go, Rust | main |
| Remote access testing | FreeRDP | universe, watched |
| Vulnerability scanning | Nessus Professional, where licensed | Tenable's package |
| Engagement virtual machines | QEMU with a software TPM and UEFI firmware | main |
| Reporting | LibreOffice with the company template | main |

Five further provisions belong to this role. Each engagement has its own encrypted workspace, opened only by the testers assigned to it, and closed at the end of the engagement by destroying its key, with an erase certificate kept against the engagement; client data therefore never outlives the engagement on any workstation. An optional scope guard holds the engagement's in-scope addresses and limits traffic leaving the testing interface, and leaving engagement virtual machines, to those addresses, so that a mistyped range cannot reach a system outside the client's authorisation. Password hashes are cracked on the cracking server and not on laptops, and are deleted with the engagement. Testing workstations report to their own Wazuh group, whose rules record expected tool activity without raising it as an incident while still alerting on tampering with the agent, the workspace or the scope guard. Malware scanning excludes only the hash-verified toolkit directories, and scans engagement workspaces in report-only mode so that a payload a tester has built is recorded and not deleted.

## SOC and blue team tooling

The SOC workstation adds the following to the office workstation.

| Purpose | Tools | Source |
|:-------------------------|:----------------------------------------|:------------------------|
| Consoles | Pulse, Graylog and the Wazuh dashboard, in Firefox | none |
| Working with data | jq; Python 3 | main |
| | An analyst Python environment; ripgrep and yq | toolkit |
| Detection engineering | sigma-cli and pySigma; YARA-X | toolkit |
| Windows event log triage | Chainsaw, Hayabusa | toolkit |
| Network analysis | Wireshark and tshark | universe, watched |
| | tcpdump | main |
| | Zeek | the Zeek project's signed packages |
| | Suricata, for replaying captures | universe, watched |
| Disk and timeline forensics | The Sleuth Kit, Plaso, ewf-tools, dc3dd | universe, watched |
| Memory forensics | Volatility 3 | toolkit |
| Live response | Velociraptor | toolkit |
| | osquery | osquery's signed repository |
| Malware triage, in the analysis virtual machine | Ghidra, capa, FLOSS, oletools, pdfid | toolkit |
| | radare2, UPX | universe, watched |
| Decoding | CyberChef, served locally and opened in Firefox | toolkit |
| Hashing and similarity | ssdeep, hashdeep | universe, watched |
| Host inspection | AIDE, auditd, bpftrace, the BCC tools | main |
| Analysis virtual machines | QEMU with a software TPM and UEFI firmware | main |

Four provisions belong to this role. Each case has an encrypted workspace that is closed and erased when the case is closed, with an erase certificate kept against it. Malware samples are held in an encrypted store and opened only in an analysis virtual machine that has no network, or only an isolated bridge to a sinkhole, and that reverts to a clean snapshot after every sample; malware scanning reports on that store and never deletes from it, so that evidence is not destroyed. Packet capture is available to the SOC group through the capture helper's capability, without sudo. Removable storage is blocked on SOC workstations except for the company's issued and encrypted evidence drives.

# Standard configurations

LinTune is supplied with three standard configurations that an administrator can assign on the day a system is enrolled: Cyber Essentials, Level 1 hardening and Level 2 hardening. The second and third follow the two profile levels of the CIS Benchmarks, and the question of what they may be called is dealt with below.

A standard configuration is a named, versioned and signed set of OS configuration profiles, application assignments and compliance checks. It is built entirely from the settings catalogue and is assigned through the ordinary assignment model, so it can be given to one system, to a group or to the whole tenant, and the precedence rules apply to it as to anything else. Each comes in a workstation and a server variant. Level 2 contains Level 1 and adds to it. Cyber Essentials and a hardening level can be assigned together. Each setting in a standard configuration declares which direction is the stricter, and where two standard configurations set the same thing the stricter value is applied.

## What a standard configuration contains

Every setting in a standard configuration carries a reference to the requirement it serves, which is what later allows a report to say which control a setting evidences. Values an organisation may reasonably vary, such as the idle time before a screen locks, are exposed as variables with the standard's value as the default and its permitted range enforced.

A standard configuration is first assigned in audit mode. The console then shows a readiness view for each system and group: which requirements are already met, which settings would change, and which changes are known to affect function, such as a Level 2 setting that disables a filesystem type or a wireless interface. Enforcement is a deliberate second step.

Each configuration is versioned against the version of the standard it follows. The Cyber Essentials configuration follows the NCSC's Requirements for IT Infrastructure, version 3.3, which has applied to assessments since 27 April 2026. The hardening levels follow the benchmark published for each distribution release, which at the time of writing is version 1.0.0 for Ubuntu 26.04 LTS and version 2.0.0 for Ubuntu 24.04 LTS. When a standard is revised, the new version of the configuration is offered beside the old with the differences shown. It is never applied silently.

## Cyber Essentials

The Cyber Essentials configuration brings a managed Linux system to the scheme's requirements under each of its five technical controls. For firewalls, it turns on the host firewall with inbound connections refused by default, and requires a recorded reason for every rule that opens a port. For secure configuration, it removes or disables accounts and software that are not needed, refuses default and blank passwords, switches off automatic running of content from removable media, and applies the scheme's device-locking and sign-in throttling requirements. For security update management, it requires a supported operating system and supported software, turns on automatic updates, and tracks every fix rated critical or high against the scheme's fourteen-day limit. For user access control, it requires named individual accounts, confines administrative privilege to the administrative accounts of the sysadmin group, and applies the password, lockout and multi-factor rules tabulated under user management. For malware protection, it requires one of the two mechanisms described under security controls below.

Two limits on what this achieves should be stated plainly. The first is that Cyber Essentials is assessed across an organisation's whole scope, which includes boundary firewalls and routers, cloud services, mobile devices and any Windows or macOS machines. LinTune brings the Linux systems it manages to the device-level requirements and produces the evidence an assessor will ask for. It does not make an organisation compliant by itself, and Cyber Essentials Plus remains a set of hands-on tests that an assessor carries out. The second is that the fourteen-day rule is a matter of operation and not of setting. The configuration therefore constrains the update rings of any group it is assigned to, so that their combined delays cannot carry a critical or high fix past fourteen days, and the console warns when a ring is edited in a way that would.

## Level 1 and Level 2 hardening

Level 1 is the practical baseline: settings that reduce the attack surface with little effect on how a system is used. Level 2 is for systems where security matters more than convenience, and some of its settings will remove function that some estates rely on. For each recommendation in the benchmark, the configuration either contains a LinTune setting that implements and checks it, or lists it as one that must be assessed by hand.

There is a licensing point here that affects what LinTune may ship and what it may call it. CIS publishes its benchmarks as free PDFs for non-commercial use. Integrating them into a product for commercial use is licensed through its SecureSuite Product Vendor membership, which carries a certification requirement, and its terms for non-members restrict claims of compliance with a benchmark. The proposal is therefore that LinTune's settings are written independently, as the sysctl values, service states and file permissions that they are, and that the configurations are published as "Level 1" and "Level 2" until the position with CIS is settled, whether by membership and certification or by written agreement. Whether the recommendation numbers may be carried as cross-references is a question to put to CIS directly. This is an observation and not legal advice.

## Exceptions

No standard fits every machine. An exception disapplies one setting of a standard configuration for one system or group. It records the reason, the person who owns the risk and an expiry date, and it needs approval in the same way as any other change. Exceptions appear in every report that covers the system, and when one expires the setting is enforced again after notice to its owner.

# Security controls

Four areas raised at review are designed here as features in their own right and not left as entries in the settings catalogue: control of removable devices, malware protection, deployment of the Wazuh agent, and central control of Wazuh active response.

## Removable device control

A device control policy states, for each class of device, whether it is allowed, blocked, or in the case of storage allowed read-only. The classes are mass storage, keyboards and pointing devices, network adapters, audio and video devices, smart cards and security keys, phones and media players, printers, and wireless adapters. Within a class, a policy can allow particular devices by vendor, product and serial number, which is how an organisation permits only the encrypted drives it issues. For storage, a policy can further require that a writable device is encrypted, prevent programs being run from it, and switch off automatic mounting. Thunderbolt and other ports that give direct access to memory are governed by the same policy. Policies are assigned to a system, a group or the tenant like everything else.

On the system, the agent enforces authorisation itself through the kernel's own USB authorisation interface, so that a blocked device is never bound to a driver and no additional package is needed; read-only and mount restrictions are applied through udev and the desktop's storage service; and the strictest policy removes the storage driver altogether. Devices already connected when a policy first applies are kept and listed for an administrator to review, so that a new policy cannot remove the only keyboard from a server. A policy can also refuse a second keyboard that appears while one is already present, which is the usual sign of a malicious device; issued YubiKeys, which also present themselves as keyboards, are exempt by serial number, as described under user management.

A user who needs a blocked device can ask for it with the `lintune` command or from the desktop prompt. The request goes to the helpdesk, and an approved exception applies to that device, on that system, for a stated time, and then lapses. Every connection, permitted or refused, is recorded with the device's identity and sent to the console and to the SIEM.

## Malware protection

LinTune manages malware protection through providers, so that policy and reporting are the same whichever engine does the work. A policy sets whether files are scanned as they are opened and in which locations, when scheduled scans run, what is excluded, where signatures are fetched from, and what happens on a detection.

The provider supplied by default is ClamAV, which is open source. LinTune installs it, configures the scanning daemon and on-access scanning, points signature updates at a mirror held in the content repository so that endpoints need no direct internet access for them, and reports the engine version, the age of the signatures, the time of the last scan and every detection. On-access scanning has a cost in performance, so the server variant of a policy applies it by default only to locations that receive files from outside, such as upload and mail directories.

A second provider implements application allow-listing, under which only approved programs may run. On Ubuntu it is built from AppArmor and from mounting every location a user can write to without permission to execute, both of which are in main; the dedicated allow-listing daemon is in universe and is used only where an exception admits it. Cyber Essentials accepts this as an alternative to anti-malware software, and on a server with a fixed purpose it is often the better control. The provider interface also allows a commercial product to be deployed and reported on through the same policy.

A detection is an event. It is shown in the console, sent to the SIEM, and makes the system non-compliant until it has been resolved.

## Wazuh agent deployment

The Wazuh agent is built in as a managed integration and not treated as one more application. A tenant holds one or more Wazuh connections, each consisting of the address agents should report to, the enrolment secret and a read-only credential for the manager's API. Figure 6 shows how responsibility is divided.

![Figure 6. LinTune and Wazuh. LinTune decides whether the agent and its responders are present, genuine and permitted; Wazuh decides what to detect and when to respond.](figures/fig5-wazuh.svg){width=16.5cm}

For every system in scope, LinTune installs the agent from a pinned repository, enrols it, and keeps it running. The enrolment secret is delivered as a secret sealed to each system and never appears in a profile. Because a Wazuh agent must not be newer than the manager it reports to, LinTune reads the manager's version and holds agent updates back until the manager has been upgraded. LinTune's system groups are mapped to Wazuh agent groups, so that group membership is defined once and the agent arrives in the right group without anyone editing it on the manager.

Deployment is then verified from the other side. LinTune asks the manager whether each agent is registered, connected and in the expected group, and the answer becomes a compliance fact. Two lists fall out of the comparison and both are useful: managed systems with no connected agent, and agents on the manager that LinTune does not manage. When a system is retired its agent can be removed from the manager as part of the same action.

The division of responsibility needs to be explicit, because the Wazuh manager can itself distribute configuration to its agents. The recommendation is that Wazuh continues to decide what is detected, through its shared group configuration, and that LinTune owns whether the agent is installed, enrolled, grouped, running and unaltered. LinTune also sets the agent's local options so that commands embedded in shared configuration are refused unless a policy allows them, since that feature is otherwise a way to run commands on every endpoint from outside LinTune's signed and approved path.

Wazuh managers are Linux servers and can be managed systems like any other. Their rules, decoders and lists can then be held in a Git repository and deployed as application configuration, through approval and update rings, in place of a deployment script run by hand.

Finally, LinTune's own events, namely administrative changes, drift, device connections and malware detections, are written in a documented format with a decoder and rule set supplied for Wazuh, so that the security operations team sees the management plane beside the endpoint telemetry.

## Wazuh active response

Active response has two halves. The manager decides, from its rules, that a named command should run on an agent, and the script that implements the command must already be present on that agent. LinTune gives central control of both.

The scripts are held in a responder library as versioned, approved and signed content. They are deployed to agents by group, watched for change, and any script found in the agent's response directory that did not come from the library is reported or removed, as policy directs. Which responders are active on which system groups is set in the console; a responder whose script is absent from a system cannot be run there, whatever the manager asks. Where the manager is itself a managed system, the bindings between rules and responders are held as approved application configuration, and the console shows them as a table of responder against rule against group.

Guard rails apply to every responder. A protected list, delivered to each system and consulted by the supplied scripts, names addresses that a responder must never block, including the LinTune server, the Wazuh managers, the administrative gateways and the system's own default route. Blocking responders must carry a time limit. A responder can be run in a rehearsal mode that records what it would have done. Each execution is reported back and appears in the system's record and in assurance reports.

Some responses are better carried out by LinTune than by a script, among them isolating a system, locking its sessions and disabling a user across the whole estate. These can be pre-authorised. A response permission, approved and signed in advance as part of a system's manifest, states which of these responses may be triggered locally and by what. A responder script can then call `lintune respond isolate`, and the applier acts at once, without waiting for the server, because the permission to do so has already been verified. Only reversible responses can be pre-authorised. Erasing or retiring a system never can.

One caution belongs with this design. Active response is by nature a privileged action started from the manager, so whoever controls the manager can trigger whatever responders are installed. LinTune does not remove that property. Its contribution is to make the set of responders on each system small, known, signed and visible.

# Assurance reporting

LinTune produces, for one system or for one or more groups, an in-depth technical report against a named standard, drawn from evidence it already holds.

## Standards as data

Each standard is described by a framework pack. A pack lists the standard's controls by identifier and short title, and for each control names the checks that evidence it: settings in force, inventory facts, the state of updates, accounts and privileges, and recorded events. The packs supplied at first cover Cyber Essentials and Cyber Essentials Plus, ISO/IEC 27001:2022 Annex A, Defence Cyber Certification at Levels 0 to 3 against Def Stan 05-138 Issue 4, and the two hardening levels. Others, such as NIS2, PCI DSS and the NIST Cybersecurity Framework, can be added as data without new code. A pack carries identifiers and short titles only; the text of each standard remains its publisher's and is not reproduced.

## Advisory tracking

A report on patching needs to know more than which updates are outstanding. It needs to know when each fix was released and how severe the flaw it corrects is. It draws on the advisory data described under patching and vulnerability management, which records for each outstanding fix its severity, its age and whether the fixed code is actually running. This is what allows a report to state that every critical and high fix on a system was applied within fourteen days, or to list those that were not.

## What a report contains

A report opens with its scope: the systems covered, the moment in UTC at which the evidence was taken, the version of the framework pack, and the configurations assigned. A summary gives the number of controls in each status. The body then takes each control in turn and gives its status and the evidence for it, which for each system is the value observed, the value expected, the time of observation and the check that produced it. Exceptions in force are listed with their reason, owner and expiry. For anything not met, the report names the setting or profile that would correct it.

An appendix for each system gives its identity, operating system and support status; its outstanding updates by severity and age; its accounts, group memberships and privileges; its installed software and whether each item is still supported; the state of malware protection, device control, the firewall and the Wazuh agent; and the changes made to it in the reporting period, with who made and who approved them. A report on a group adds a table of systems against controls. Two reports taken at different dates can be compared to show what changed.

## Four statuses

A control in a report has one of four statuses. It is met, not met, excepted, or not assessable by LinTune. The fourth matters most. Much of ISO/IEC 27001 and of Defence Cyber Certification concerns policy, people, suppliers and premises, and Cyber Essentials reaches boundary devices and cloud services that LinTune does not manage. For those controls the report says that LinTune holds no evidence, and provides a place to record manual evidence, such as a document reference or a named attestation, so that the report can still serve as the complete pack. A control that has not been assessed is never counted as met.

For ISO/IEC 27001 this means that LinTune evidences the technological controls of Annex A, among them endpoint devices, privileged access, secure authentication, protection against malware, technical vulnerabilities, configuration management, logging, clock synchronisation and software installation, together with a small number of others such as the asset inventory, access rights and storage media. For Cyber Essentials Plus the report follows what the assessor will test, so that the audit sample holds no surprises, but it does not replace the assessor's own scans and tests.

## Integrity, format and delivery

A report is generated from an evidence snapshot: the set of facts as they stood at one moment, frozen, hashed and signed by the signing service. The same snapshot always regenerates the same report, and an auditor can verify that neither has been altered.

Reports are produced as an editable ODT document and as PDF, with the underlying evidence also available as JSON and CSV. Each tenant can apply its own template and branding. The default template uses plain language and data, with no commentary; it colours severity consistently, with critical in purple with white text, high in red with white text, medium in orange with black text and low in yellow with black text; and it includes charts of control status and of update age. Reports can be run on demand or on a schedule for each group and delivered to named recipients or through the API. Generating a report requires the auditor role or higher, and reports are kept for a period set per tenant.

# Patching and vulnerability management

Patching is how fixes arrive. Vulnerability management is how an organisation knows what is still exposed, and why. LinTune does both, and treats them as one loop.

## Daily patching

Every managed system looks for and applies security updates every day. This is a standing rule and not a campaign: it is approved once, as a patching policy assigned to a system, a group or the tenant, and thereafter each day's fixes flow under it without a fresh approval for each package.

The content repository synchronises the security updates of every supported distribution several times a day and matches them to the advisories that describe them. Each day it takes a snapshot. The pilot ring installs from that snapshot in its next daily window. A health gate then decides whether the snapshot is promoted: the pilot systems must have checked in, reported the updates applied, kept their services running and passed any health checks defined for them. If the gate passes, the snapshot becomes the one every other ring installs from in its own next window, and if it does not, promotion stops and a person is told. The promotion is a small signed pointer issued by the signing service under the standing rule, so agents still act only on what has been signed. Figure 7 shows the cycle.

![Figure 7. The daily patching cycle. A fix reaches the whole estate within about two days of publication, or at the next heartbeat when it is expedited.](figures/fig6-patching.svg){width=16.5cm}

A server takes its updates in its nightly maintenance window. A workstation takes them at a set time each day or, if it was switched off, shortly after it next starts, with a random delay so that a whole office does not download at once. The default policy applies security updates daily and other updates weekly; a tenant can make both daily. Snaps, Flatpaks and packages from third-party repositories are refreshed on the same cycle, and so is the LinTune agent.

Some fixes cannot wait for two windows. An expedited update names a fix and a scope, takes one approval, bypasses the ring delay and is applied at each system's next heartbeat. The same lane serves a fix for LinTune itself.

Before each run the agent checks for the usual causes of failure, such as held packages, a full disk or an interrupted earlier transaction, and repairs or reports them. A system that fails to patch on two consecutive days is raised to its owner.

## Restarts and the meaning of patched

An update that has been installed is not yet a fix. The old code keeps running until the service restarts or, for the kernel, until the machine does. LinTune therefore counts a fix as applied only when the fixed code is running, and reports the difference as restart debt.

After each run the agent restarts the services that are still using replaced libraries, within the same window. A kernel fix takes effect only at a restart. The design assumes no kernel live patching, because on the supported distributions it is offered only under a paid subscription, and a restart policy does the work in its place. A server restarts in its next window, subject to the orchestration rules described under servers, and no later than a set number of days after the fix. Where a kernel fix is rated critical or is known to be exploited, that limit shortens to the next window. A workstation user is told that a restart is needed, may put it off within a limit, and is then restarted at the next idle moment after a final warning. Proposed defaults are three days for workstations and seven for servers, and they are a decision listed at the end.

Two things keep frequent restarts tolerable. Restarts of clustered servers are sequenced by permits, so the service stays up while its members restart in turn. And the agent can restart a machine directly into its new kernel without passing back through the firmware, which removes most of the delay on server hardware. An organisation that does hold a live patching subscription, from Canonical or from another supplier, can enable a provider that uses it, and restart debt is then calculated accordingly. Nothing in LinTune depends on it.

## Advisory data

LinTune ingests the security advisories of each supported distribution, the OSV database for language ecosystems, the severity scores published with them, CISA's catalogue of vulnerabilities known to be exploited, and the EPSS estimate of how likely each is to be exploited. The server holds its own copy, refreshed several times a day, so that matching needs no outbound query that reveals what an estate runs.

## Vulnerability management

Every system's inventory is matched against that data continuously, on the server. For each system the console lists the vulnerabilities present with, for each, its severity, whether it is known to be exploited, whether a fix exists, how long it has been outstanding, and whether the affected software is merely installed or is running and reachable on a listening port. Order of attention follows from that: known exploitation first, then reachable and severe, then the rest. Severity is coloured consistently with the reports.

The view also runs the other way. Given an advisory, the console answers at once which systems are affected, from inventory it already holds, without scanning anything. When an advisory of high severity arrives, the tenant is notified with that count.

A vulnerability policy sets the time allowed for each severity. The fourteen days of Cyber Essentials for critical and high is the outer limit; with daily patching a tenant can reasonably set two or three. Each system's record shows the time from publication to running fix for every vulnerability, which is the measure reports use.

## Software outside the package manager

The package database does not see everything. The agent also inventories language packages installed with pip, npm, gem and Composer, container images present on the host, Snaps and Flatpaks, and programs placed by hand under locations such as `/opt` and `/usr/local`. The result is a software bill of materials for each system, matched against OSV. Software the agent finds but cannot identify is listed as unknown, which is itself worth knowing.

## End of support

A system can be fully patched and still unsupported. LinTune tracks the end-of-support date of each distribution release and of widely used software, using published lifecycle data, and warns ninety days ahead. Unsupported software is a Cyber Essentials failure and is reported as one.

## Operating without a vendor subscription

LinTune is designed to be run without Ubuntu Pro or any other vendor subscription, and that has one consequence which the design must face directly. On Ubuntu without a subscription, Canonical maintains the packages in the main component for five years at no charge. The much larger universe component is maintained by the community on a best-effort basis, and the fixes Canonical itself produces for universe packages are published only to subscribers. An estate can therefore hold a package that is installed, has a known vulnerability, and has a fix that the system is not entitled to fetch. LinTune makes that class of package visible and gives three ways to shrink it.

The first is classification. Every installed package is recorded with the archive component it came from, and the vulnerability view carries a distinct status for a flaw whose fix exists only under subscription, so that it is neither hidden nor mistaken for a flaw with no fix at all.

The second is a component policy, assigned like any other. Its strict form permits packages from main only, lists the universe packages already present on each system, and refuses new ones unless an exception is granted. The standard configurations and the application definitions supplied with LinTune use a package from main wherever one exists.

The third is replacement. Where an estate needs a package that Ubuntu carries only in universe, the application catalogue can take it from the upstream project's own signed repository, or from a build held in the content repository and rebuilt when upstream publishes a fix. Either way the daily cycle then carries its updates like any other. An in-house build is a commitment to keep building it, and the console shows how old each one is against its upstream.

A fourth route, moving a workload to Debian, where the whole archive is covered without charge, is open to other adopters of LinTune. It is not used here, because the estate is Ubuntu throughout.

## LinTune's own dependencies on Ubuntu

LinTune holds itself to the main-only policy. Every component the design relies on was looked up in the package indexes of Ubuntu 24.04 LTS and 26.04 LTS on 11 December 2026. The table gives the result and what the design does about each. The server runs on 26.04; the agent runs on both.

| Need | Package | 24.04 | 26.04 | What LinTune does |
|:-----------------|:---------------|:--------|:--------|:--------------------------|
| Web server | `apache2` | main | main | Used |
| PHP inside Apache | `libapache2-mod-php` | main | main | Used |
| PHP-FPM | `php-fpm` | universe | universe | Not used; four Apache instances give the same separation |
| Database | `mysql-server` | main | main | Used; 8.4 on the server |
| Redis | `redis-server` | universe | universe | Not used |
| Valkey | `valkey-server` | absent | main | Used on the server |
| PHP extension for Redis | `php-redis` | universe | universe | Not used; a small client in LinTune's own code |
| Web application firewall | `libapache2-mod-security2` | universe | universe | Optional and external |
| Repository tools | `reprepro`, `aptly`, `debmirror` | universe | universe | Not used; `apt-utils` and GnuPG from main, mirroring in LinTune's own code |
| PHP dependency manager | `composer` | universe | universe | Build time only; libraries ship inside the release |
| Firewall, audit, confinement, time | `nftables`, `auditd`, `apparmor`, `chrony` | main | main | Used |
| Updates and restarts | `unattended-upgrades`, `needrestart`, `kexec-tools` | main | main | Used |
| Firmware updates | `fwupd` | main | main | Used |
| Malware scanning | `clamav` | main | main | Used |
| Allow-listing daemon | `fapolicyd` | universe | universe | By exception; AppArmor and mount options otherwise |
| USB authorisation daemon | `usbguard` | universe | universe | Not used; the agent does it through the kernel |
| Disk encryption | `cryptsetup`, `systemd` | main | main | Used |
| TPM unlock at boot | `dracut` | universe | main | From main on 26.04 only |
| Network unlock | `clevis`, `tang` | universe | universe | By exception only |
| TPM command-line tools | `tpm2-tools` | universe | universe | Not used; the agent talks to the TPM directly |
| Security-key login | `libpam-u2f` | universe | universe | Approved for every role and watched; OpenSSH's own security-key types for remote login |
| Remote desktop | `gnome-remote-desktop` | main | main | Used for attended support on workstations |
| YubiKey management | `yubikey-manager` | universe | universe | Key issuing station only, by exception |
| FIDO2 library | `libfido2-1` | main | main | Used by the agent, OpenSSH and systemd |
| Application formats | `snapd`, `flatpak` | main, universe | main, universe | Snaps supported; Flatpak by exception |
| Printing, network, desktop, office suite | `cups`, `network-manager`, `dconf-cli`, `libreoffice-core` | main | main | Used |
| Load balancing and clustering | `haproxy`, `keepalived`, `pacemaker` | main | main | Used |
| Wazuh agent | `wazuh-agent` | vendor | vendor | From Wazuh's own signed repository |

Two packages that the design requires on every workstation are in universe and have been approved by name: the security-key module for local login and the Nextcloud desktop client. Both are watched for fixes in the same way as the packages approved for the security roles. Four capabilities remain available only by exception: a dedicated allow-listing daemon, network unlocking of disks, Flatpak applications, and a web application firewall on the LinTune server itself. The reference build of each release repeats this check automatically and fails if a required package has moved out of main.

## Release upgrades

Moving a server from 24.04 to 26.04 is a change LinTune manages and does not leave to a person at a console. It begins with a readiness report for each system, which lists third-party repositories, held packages, packages from universe, free disk space, and any application in the catalogue that has no definition for the new release. It also shows the policy the system will receive on 26.04, since settings and standard configurations are versioned by release, so the effect of the upgrade is known before it is made. Changes between the releases that need a decision, such as PHP moving from 8.3 to 8.5 and MySQL from 8.0 to 8.4, are listed for the systems they touch.

There are two ways to carry out the move, chosen per group. A server that holds no state of its own is replaced: a new 26.04 system is built from the unattended template, receives its policy at enrolment, passes its health checks and takes over, and the old one is retired. A server that holds state is upgraded in place with the distribution's own upgrader, run unattended. Because LinTune writes only drop-in files and leaves the distribution's configuration files as shipped, the upgrader has no local changes to ask about. A snapshot is taken first where the storage supports one, since an in-place upgrade cannot otherwise be reversed.

Either way the work is sequenced by the orchestration described under servers: a pilot group first, one member of a cluster at a time, each drained beforehand and checked afterwards, with the rollout halting on failure. The console shows the estate by release and the progress of the move. Standard maintenance of 24.04 ends five years after its release, in the spring of 2029, and end-of-support tracking counts down to that date for every server still on it.

Workstations are built on 26.04 from the start and take the same route to the release after it.

## Firmware

Firmware is patched like software. The agent uses the firmware update service that Ubuntu carries in main to inventory the firmware of each machine and its devices, to apply updates within the maintenance window, and to keep the Secure Boot revocation list current. Firmware versions and outstanding updates appear in the inventory and in reports. The updates themselves are fetched from the firmware vendors' shared public service, which the content repository can mirror so that endpoints need no direct access to it.

How an assessor regards community-maintained packages under Cyber Essentials is a judgement for the assessor. The Cyber Essentials configuration reports them separately from supported and unsupported software, so that the judgement is made on facts.

## When no fix exists

Some vulnerabilities have no fix yet. For these the console records the exposure and allows a mitigation to be attached: a profile that disables the affected feature or service, linked to the advisory, assigned through the usual model and removed automatically once the fix is running. Where neither fix nor mitigation is possible, an exception records the accepted risk, its owner and its expiry.

## Relationship to scanning and to Wazuh

LinTune's view is from the inside, from an agent that knows exactly what is installed. It does not probe a system from the network and does not replace an external or internal scan, or the scans an assessor performs. Findings from a network scanner can be imported and reconciled against the inventory, so that both views appear together. Wazuh has a vulnerability detector of its own; the recommendation is that LinTune is the authority for remediation and shares its results with Wazuh, and that the two are not left to disagree.

# Disk encryption

LinTune manages disk encryption and does not merely check for it. The mechanism is LUKS2.

## Encryption at build

Encryption is established when a system is built, because that is when it is simple. The unattended installation templates that LinTune supplies for each distribution create an encrypted root, with encrypted swap, and enrol the machine in the same step. A disk encryption policy, assigned like any other, states which volumes must be encrypted, the cipher and key derivation settings, how the volume unlocks at boot, and how recovery keys are handled. The agent enforces the policy on data volumes it is asked to create and verifies it on all of them.

## Unlocking at boot

How a disk unlocks is a choice between convenience and assurance, and the policy offers four answers. A laptop is bound to its TPM and asks for a PIN, so that neither the disk alone nor the laptop alone is enough. A workstation in a controlled office may be bound to its TPM without a PIN. A server that must restart unattended is bound to its TPM, or unlocks over the network from a key server on the organisation's own network, which means a stolen server will not start anywhere else. A passphrase typed at the console remains available where none of these suits. On a laptop, the person's YubiKey and its PIN can be used in place of the TPM and PIN, or required as well as the TPM, through systemd's own FIDO2 enrolment, which is in main. TPM binding is tied to the Secure Boot state, so that a tampered boot chain does not unlock the disk.

The two Ubuntu releases differ here, and without a subscription the difference matters. On 26.04 the parts that TPM unlocking of a root volume needs, systemd's enrolment tool and the dracut initial filesystem, are in main; this is the route for every workstation and is to be proved in a build test before it is relied upon. On 24.04 dracut is in universe, and the network unlock tooling is in universe on both releases. A 24.04 server that must be encrypted therefore has three routes until it is upgraded. It can unlock by passphrase, which prevents unattended restarts and so works against daily patching. It can keep an unencrypted root and encrypt its data volumes, which the agent unlocks after boot with a key it has sealed in the TPM itself, needing no further package. Or the network unlock tooling can be admitted by a time-limited exception. The recommendation is the second route, with servers that need full encryption placed first in the queue for 26.04.

## Recovery keys

Every encrypted volume carries a recovery key in a key slot of its own. The agent generates it on the system, encrypts it to the tenant's escrow key and deposits it with the server; the server stores it and cannot read it without the signing boundary. Retrieval needs the appropriate role, is recorded and notified, and causes the key to be rotated at the system's next check-in, so that a recovery key read out over the telephone is not valid for long. The agent periodically proves that the key in escrow still opens the volume, without using it, and reports a volume whose escrowed key no longer works. Key slots that LinTune did not create are reported.

A tenant may switch on one further protection for portable machines. If a device has not checked in for a set number of days, the agent removes the TPM binding, and the next start needs the recovery key from escrow. A machine that has been stolen and kept offline therefore stops unlocking itself. It is off by default because it will also catch the laptop left in a drawer over a long absence.

## Existing unencrypted systems

A system found without encryption at adoption is flagged. The normal remedy is to rebuild it from an encrypting template, which the adoption process makes routine. Converting a volume in place is possible, but it must be offline to begin and needs free space for the header, which for a root filesystem means a maintenance boot; LinTune can schedule that for data volumes and for systems where a rebuild is not practical.

## Evidence

The encryption state of every volume is a compliance fact: encrypted or not, how it unlocks, whether a working recovery key is in escrow, and when that was last proved. It is the first thing the record of a lost device relies on.

# Certificates

LinTune issues certificates as well as distributing trust. A certificate profile states a purpose, such as wired or wireless network access with 802.1X, a VPN, a client identity for mutual TLS, or a server certificate for an internal service. It states how the subject is formed from the system's or user's attributes, the key type, where the key is kept, the lifetime, and how long before expiry to renew. Profiles are assigned to systems or groups, and user certificate profiles follow user groups.

The key is always generated on the device, in its TPM where the profile asks for that, and only a signing request leaves it. LinTune's own authority, held in the signing boundary under the offline root, signs the request; or the profile names an external authority and LinTune forwards the request to it over ACME, EST or SCEP. The agent installs the certificate where it is needed, including into the network connection profiles that use it, and renews it without anyone's involvement. Separate issuing authorities are kept for device identity, network access and users, so that a certificate issued for one purpose is not accepted for another.

Revocation follows events LinTune already knows about: a system retired or reported lost, a user disabled. Revocation lists and a status responder are published for the services that rely on the certificates.

The agent also inventories every certificate it finds in the usual system locations, whoever issued it, and warns before any of them expires.

# Workstations

A workstation is used by someone who did not configure it and should not have to. This section covers what that person and their administrator expect beyond security.

## Desktop companion

The `lintune` command suits administrators. Other users get a small desktop application that sits in the system tray. It shows that the machine is managed and healthy, announces when a restart is needed and lets the user choose the moment within the limit, offers the catalogue of available applications, and is where a user asks for a blocked device, for elevation or for help. It runs without privilege and speaks only to the local agent.

## Printers and shares

A printer profile defines print queues, using driverless IPP where the printer supports it and a supplied driver where it does not, and sets a default by group or site. A share profile mounts network file shares on demand at login with the user's own credentials, and presets the address of a file synchronisation client where the organisation uses one.

## Desktop settings

The catalogue gains the settings that shape the desktop session: default applications by file type, fonts, language and keyboard layout, wallpaper and login screen branding, power management, permitted desktop extensions, and entries that start at login. Login and logout scripts are supported, but as scripts they pass through the gated script mechanism and its approvals.

Some of these belong to the machine and some to the person. Settings that apply per user are applied at login by a helper running as that user, from the signed policy the agent holds, and locked where the policy says they are mandatory.

## Browser, mail and office suite

The applications through which most hostile content arrives are managed as typed settings and not as raw files. For Firefox and for Chromium-based browsers a policy sets permitted and required extensions, the home page, the password manager, secure DNS, update behaviour and trusted certificates. For Thunderbird it sets account configuration from the user's directory attributes, remote content and add-ons. For LibreOffice it sets macro security, trusted locations, the handling of linked and remote content and default file formats, written to the suite's system-level configuration and marked final so that it cannot be changed from within the application.

# Servers

A change that is safe on one workstation at a time is not safe on every member of a cluster at once. Servers need coordination.

## Clusters and rolling change

A cluster is a named set of systems with a stated minimum number that must remain healthy. Any change marked as disruptive, which includes restarts, service restarts and upgrades of the software the cluster exists to run, is applied to a cluster's members in turn and never to more of them at once than the minimum allows. Dependencies between groups can be declared, so that database servers are changed and confirmed healthy before the application servers that use them.

Because agents pull, this ordering is enforced with permits. A disruptive change reaches every member in its signed manifest, but each member's applier waits for a permit before carrying it out. The server issues permits one at a time, and issues the next only when the previous member has reported healthy. If the server cannot be reached, no permits are issued and no rolling change proceeds, which is the safe outcome.

## Health checks and draining

A health check is defined on an application or a group: a service is active, a port answers, an HTTP address returns the expected status, replication lag is under a limit. Checks run before a change, so that a system already unhealthy is not made worse, and after it, so that failure halts the rollout and reverses the change where it can be reversed.

Before a disruptive change a member can be drained and afterwards restored. The supplied hooks take a member out of an HAProxy backend, put a Pacemaker node into standby, cordon and drain a Kubernetes node, and move a virtual address. They are typed, with parameters, and are not free-form commands.

## Maintenance mode and change freezes

A system or group placed in maintenance mode receives no changes except those explicitly directed at it, and LinTune tells monitoring systems to expect the downtime. A change calendar records freezes, during which only expedited changes proceed and those need a second approval, and shows every scheduled change in UTC.

# Systems outside the usual pattern

The design so far assumes a long-lived machine with a steady connection. Three kinds of system are different.

## Short-lived systems

Cloud instances and build workers appear and vanish. An enrolment token for such a group is pre-approved and, where the platform provides a signed statement of an instance's identity, the server verifies it in place of a person's approval. Systems in a short-lived group are retired automatically when they have not been seen for a set time. Where machines are created from an image, the agent is installed in the image in an unenrolled state, so that each copy enrols as itself, and a build-time mode applies a group's policy while the image is being made and produces a compliance report for the image. LinTune manages container hosts and inventories the images on them; it does not manage what runs inside a container.

## Image-based distributions

Some distributions are updated as a whole image and cannot be changed one package at a time. The agent declares which kinds of resource it can manage on the system it is running on, and the console offers only what applies. On these systems configuration under `/etc` is managed as usual, applications are delivered in the forms the distribution supports, and patching means moving to a new image, with the distribution's own rollback if the health check fails.

## Disconnected and low-bandwidth sites

Some sites have no connection to the server, or a poor one, and the signing model was chosen partly with them in mind. For a disconnected site the server exports a bundle: the signed manifests for the systems there, the content they name, and the day's package snapshot as a difference from the last. The bundle travels on removable media or across a one-way link. A relay at the site, or an agent directly, imports it and verifies every item exactly as if it had been fetched, and the generation counter prevents an older bundle being replayed. Reports travel back the same way, signed by each agent. Manifests for a disconnected site are given a longer validity than usual, set by policy.

For a slow link the agent sends smaller heartbeats less often, fetches only what has changed, resumes interrupted downloads, keeps within a bandwidth limit and schedule, and fetches security content before anything else. A relay at the site holds one copy of everything for all the systems there.

# Asset lifecycle

Inventory says what a machine is. The asset record says whose it is and where it is in its life. Each system has an asset tag, an owner, a custodian where that is someone else, a cost centre, a site entered by an administrator, the classification of the data it handles, its supplier, purchase date and warranty end, and a planned replacement date. Its state moves from ordered through in stock, deployed and in repair to retired and disposed, and every change of holder is kept as history. Records can be imported and exported, and the agent reports any change of hardware, such as a replaced disk, as an event against the asset.

Disposal ends with evidence. The erase action produces a certificate that states the device and disk serial numbers, the method used, which is destruction of the key slots followed where the hardware supports it by the drive's own secure erase, the time, who requested and who approved it, and the verification result. The certificate is signed, kept with the asset record after the system itself is gone, and cited by assurance reports.

# Remote support

Remote support is a required part of LinTune. It lets members of the sysadmin group help staff at their workstations and work on servers without being in the room, and it is open to no one else. Every session is opened from the LinTune console, which needs two-factor sign-in, and every session is recorded in the audit log: who opened it, to which system, for whom, when and for how long.

## The relay

No managed system listens on the internet for support. When a sysadmin opens a session, LinTune issues a signed support request for that system; the agent verifies it and opens an outbound connection to the support relay on the LinTune server, and the sysadmin's own client connects to the relay from the other side. The relay joins the two connections and carries traffic that is encrypted end to end between them. It holds no credential and cannot open a session by itself. The tunnel closes when the session ends or when its time limit passes.

## Workstations, with the user present

When a member of staff wants help, the sysadmin opens an attended session. The user sees a prompt naming the person who is asking, and nothing happens until they accept. The session uses GNOME's own remote desktop service, which is in main, through the desktop's screen-sharing portal, which enforces the user's consent independently of LinTune. It begins as view-only, and the sysadmin can take control only if the user separately agrees. An indicator is visible throughout, the user can end the session at any moment, and it ends by itself after a time limit. The screen is not recorded.

## Workstations and servers, at the command line

Administrative work at the command line uses SSH, on workstations and servers alike. On a workstation the SSH server listens only for the relay, and only for the duration of a session. On a server it listens on the management network, and through the relay where the server is at another site.

SSH accepts no passwords anywhere, and no interactive prompts. Each member of the sysadmin group has their own SSH key, created on their own hardware security key and protected by its PIN, so that using it needs both the key and the PIN. This is the SSH key with a second factor that Cyber Essentials Plus accepts. The key belongs to that person alone: the standard also requires unique credentials, and a key shared between people cannot show who did what, nor be withdrawn from one leaver without being changed for everyone.

Servers are not given a copy of each person's key. Instead, when a sysadmin signs in to LinTune with both factors, LinTune's SSH authority signs their public key into a certificate that names their administrative account and lasts for one working day. Every managed system trusts that authority, which gives the convenience of one credential that every server accepts, while each person's access remains individual. Nothing needs to be copied to a server when someone joins the group, and nothing needs to be removed when they leave; their certificates expire within the day, and can be revoked at once through a revocation list that every system holds.

After connecting, the sysadmin uses sudo, which asks for the administrative account's password. Every command run through sudo is logged and forwarded to the SIEM, and sessions on chosen groups of servers can be recorded.

# Attestation

Compliance as designed so far rests on what each agent says about its own system. Attestation lets the server check part of that for itself.

When a system with a TPM enrols, the agent creates an attestation key inside the TPM and proves, through the manufacturer's certificate for that chip, that the key lives in genuine hardware. Thereafter the server periodically sends a fresh challenge, and the agent returns a statement signed by that key of the measurements the TPM took during boot, with the log that explains them. The server verifies the signature and the challenge, replays the log against the measurements, and compares the result with what policy expects: Secure Boot on with the expected keys, and a bootloader, kernel and initial filesystem that correspond to packages the system is supposed to be running. With the kernel's integrity measurement enabled, the same method covers the agent's own program.

Three things follow. Facts confirmed in this way are marked attested in the console and in assurance reports, and all others are marked reported, so that a reader knows the grade of each piece of evidence. A policy can withhold secrets and certificates from a system that fails attestation. And an agent that has been replaced or altered is detected by something other than itself.

Attestation covers the state of the system at boot, not everything that happens afterwards; virtual machines need a virtual TPM; and a system with no TPM simply remains at the reported grade.

# The agent in detail

The recommendation is to write the agent in Go and to ship it as a single statically linked program, even though the server is written in PHP. An agent written in PHP would require a PHP runtime on every managed server and workstation, which enlarges the attack surface of the very systems LinTune is there to harden, ties the agent to whichever PHP version each distribution carries, and complicates privilege separation. A static binary has no runtime dependencies, behaves identically on every distribution and architecture, and is straightforward to confine. The cost is a second language in the project. The protocol between agent and server is specified independently of either, so the choice does not leak into the server.

The agent runs as two services. The fetcher runs as an unprivileged account. It is the only part that converses with the server: it sends heartbeats, downloads manifests and content, verifies signatures and hashes, and places verified material in a spool directory. The applier runs as root, because creating users and installing packages requires it, but it opens no connection to the server and reads nothing from the network. It takes verified manifests from the spool, checks the signature a second time for itself, and applies them. When a package must be installed it starts the system's package manager as a child process, and that package manager fetches from the repositories named in policy and performs its own signature checks. Both services run under systemd with the confinement that each can bear: no new privileges, a read-only view of everything they need not write, a restricted set of system calls, and for the applier no network address families beyond the local socket.

The effect is that the code exposed to hostile network input holds no privilege, and the code that holds privilege handles only material that has been verified twice.

Applying a manifest proceeds in the same way every time. The applier builds the set of resources the manifest describes, orders them by their dependencies, and compares each with the system as it stands. The differences form a plan. In audit mode the plan is reported and discarded. In enforce mode each step is carried out with its previous state saved, validated where a validator exists, and reversed if it fails; services affected by several changes are reloaded once at the end. The outcome of every resource is reported to the server, including those that needed no change.

Agents hold their state locally and carry on without the server. An agent that cannot reach LinTune continues to enforce the last manifest it verified. Once that manifest passes its not-after date the agent marks itself stale and will apply nothing new, but it never removes configuration or re-opens access merely because it has lost contact; the only loss of contact that changes anything is the optional account lease described earlier.

The agent updates itself as an ordinary managed application through an update ring, so a faulty agent release reaches a pilot group and stops there.

At the machine, the `lintune` command reports enrolment and compliance status, forces a sync, lists and installs available applications, and explains configuration: `lintune why` followed by a setting names the profile, revision and assignment responsible for its current value and anything that was overridden.

The first release supports Ubuntu 26.04 LTS and Ubuntu 24.04 LTS on 64-bit x86 and ARM, and needs nothing from outside main on either. It talks to the TPM directly and does not rely on the TPM command-line tools, which are in universe. Support for Debian and for the Red Hat family follows in a later phase, and the provider model exists so that others can be added by contribution.

# The server in detail

## Platform

The server runs on Ubuntu Server 26.04 LTS and uses only packages from the main component: Apache 2.4, PHP 8.5, MySQL 8.4 and Valkey 9. It needs no vendor subscription. PHP-FPM is in universe on Ubuntu, so PHP runs as Apache's own module, and the separation between the four faces is kept by running four Apache instances, each under its own account and confined by its own AppArmor profile. Valkey is the Redis-compatible store that 26.04 carries in main, where Redis itself is in universe; LinTune speaks to it with a small client in its own code, because the compiled PHP extension is also in universe. The application is written in strictly typed PHP with a small set of audited Composer dependencies and no large framework: a router, a repository layer over PDO, a template layer that escapes by default, and middleware for authentication, authorisation, CSRF protection and rate limiting. All database access is through PDO with real prepared statements and emulation switched off. MySQL runs in strict mode with `utf8mb4`, stores every time in UTC, requires TLS from its clients and encrypts its tablespaces at rest. Valkey listens only on a local socket or a TLS port, with a separate ACL user for each consumer and its administrative commands disabled.

## Data model

The principal entities are set out below. Every table that holds tenant data carries the tenant identifier, and the repository layer applies it to every query so that omitting it is not possible in application code.

| Area | Entities | Purpose |
|:-------------|:-------------------------------|:----------------------------------------------|
| Tenancy | Tenants, administrators, roles, scopes, API tokens | Who operates LinTune and within what bounds |
| Directory | Users, user groups, memberships, SSH keys, sudo roles, grants | Managed people, and where they have access and privilege |
| Estate | Systems, certificates, facts, labels, system groups, group rules, enrolment tokens | Managed machines and how they are grouped |
| Catalogue | Applications, application versions, repositories, setting definitions | What can be deployed and configured |
| Policy | Profiles, profile revisions, settings, variables, secrets, assignments, exclusions | What is intended, for whom |
| Assurance | Approvals, compiled manifests, compliance policies, compliance state, exceptions | What was authorised, what was sent, and how systems stand |
| Security controls | Device policies, device exceptions, malware protection policies, Wazuh connections, group mappings, responder library, response permissions | How devices, malware protection and detection are governed |
| Reporting | Framework packs, control mappings, evidence snapshots, reports, manual evidence | What each standard asks, and the evidence held against it |
| Patching | Patching policies, snapshots, promotions, advisories, vulnerabilities, restart debt, mitigations, software bills of materials, lifecycle dates | What is exposed, what has been fixed, and how quickly |
| Encryption and certificates | Encryption policies, volumes, recovery keys in escrow, certificate profiles, issued certificates, revocations | How data at rest and identities are protected |
| Access | Elevation requests, time-limited grants, review campaigns, review decisions | Who was given privilege, for how long, and who confirmed it |
| Assets | Asset records, holders, lifecycle states, erase certificates, lost-device records | Whose each machine is and what became of it |
| Orchestration | Clusters, dependencies, health checks, permits, freezes, change sets, stages | In what order change is allowed to happen |
| Platform | Notification rules, deliveries, signing log, key records, restore drills, published library versions | How LinTune itself is run and recovered |
| Operations | Runs, resource results, actions, update rings, maintenance windows | What happened on each system |
| Record | Audit log, notifications | Who did what, and when |

Profiles are never edited in place. A change creates a new revision; a revision that has been approved is immutable; and an assignment points at a specific revision or at "the latest approved". The audit log is append-only at the database level, each entry carries the hash of the one before it so that removal or alteration is evident, and the signing service periodically signs the head of the chain. Entries are also streamed as they are written to syslog or to a SIEM, so that a copy exists beyond the reach of anyone who compromises the server.

## Programming interface

Everything is available through the administration API, which is described in OpenAPI and versioned. Tokens are scoped to a role and a scope like any administrator and may be restricted to source addresses. The API is what makes policy as code possible: profiles and assignments can be exported and imported as plain YAML, kept in a Git repository and promoted through review there, with LinTune's own approval rules still applying when they arrive. The agent API is separate, minimal and listed in Appendix A.

## Console

The console is built with Bootstrap 5 and Font Awesome, both served from the LinTune server itself with no third-party content delivery network, under a content security policy that allows no inline script. Its navigation follows the structure of this document: a dashboard; users, with user groups, grants, sudo roles and the SSH authority; systems, with system groups, enrolment and inventory; applications, with the catalogue, repositories and update rings; configuration, with OS profiles, application profiles, standard configurations, variables and secrets; security, with device control, malware protection, disk encryption, certificates and Wazuh; patching and vulnerabilities; assets; compliance and exceptions; access, with elevation requests and reviews; actions; approvals; changes, with simulation, staging and the calendar; assurance reports; notifications; the audit log; and administration.

Three screens deserve particular care because they carry the principles of the design. The effective policy view shows, for any system, every setting in force and where it came from. The approval view shows an approver exactly what will change and on how many systems before they touch their security key. And the rollout view shows a change moving through its rings, with the means to pause it in one action.

The console has three themes, selected per administrator and defaulting to the browser's preference. Light and dark use Bootstrap's own colour modes. The third is a terminal theme in the manner of a DEC VT100: a monospaced face throughout, phosphor green on black by default with amber and white variants, square corners, borders drawn in the style of box-drawing characters, a block cursor on the focused field, and an optional scan-line effect that is switched off for anyone whose system asks for reduced motion. It is implemented as a third value of Bootstrap's theme attribute with its own set of CSS variables, so every component inherits it without separate markup. All three themes meet the same contrast standard, and status is never conveyed by colour alone.

# Security architecture

The security of LinTune rests on containing three failures.

The first is the compromise of an administrator's account. Hardware-backed sign-in makes it harder. Role and scope limit what the account can reach. The separation of author from approver means the account cannot push its own change, and because approvals are verified by the signing service, neither can a session hijacked in the browser. Rate limits and delays bound what an approved destructive action can do. And every step is recorded somewhere the account cannot alter.

The second is the compromise of the server. An attacker with full control of the web application and the database can read the inventory and disrupt management, which is serious. But they cannot sign a manifest, because the key is not there; they cannot forge an approval, because approvals are verified against keys the web tier does not hold; and they cannot log in to any managed system, because the server holds no credential that would allow it and agents accept no inbound connection. Where the signing service runs on the same host as the web tier this protection depends on operating system separation between accounts; where it runs on a separate host or uses a hardware security module it does not, and that arrangement is recommended for any estate of consequence.

The third is the compromise of a managed system. Its certificate identifies that system alone and entitles it to its own manifest and nothing else. Secrets in that manifest are encrypted to that system and are no use elsewhere. A hostile agent can send false reports about itself, which is why compliance is a signal and not a proof, but it cannot affect any other system or read any other system's data.

Beneath these sit the ordinary disciplines, applied without exception. Transport is TLS 1.3. The web application sets strict transport security, a restrictive content security policy, and session cookies that are host-bound, secure and same-site. Administrator passwords, where they exist at all, are hashed with Argon2id. Apache runs with the minimum of modules, each instance within its own AppArmor profile. A web application firewall in front of the console is optional, because ModSecurity and its rule set are in universe on Ubuntu; an organisation that wants one can place the console behind a reverse proxy that already provides it. PHP runs with dangerous functions disabled and a restricted base directory. The host is built to the Level 2 configuration that LinTune supplies to others, with a default-deny firewall, mandatory access control, audit logging and unattended security updates, and every LinTune service runs confined under systemd with its secrets supplied as encrypted credentials and never in a file a web process can read. Backups are encrypted and restoration is tested.

The software supply chain is treated as part of the product. Releases are built reproducibly, signed, and published with a software bill of materials and build provenance. Dependencies are few, pinned and reviewed. The settings catalogue and application definitions are data that is validated against a schema, so that accepting a community contribution never means running a stranger's code on the server.

Finally, LinTune processes personal data, since users are people and workstations are used by them. Collection is limited to what management requires, retention periods are configurable per category, and a template data protection impact assessment is supplied with the documentation.

# Resilience and scale

A single server is expected to manage an estate of several thousand systems. Because agents enforce their last policy without the server, an outage of LinTune interrupts change and visibility and does not interrupt the estate, which sets the availability requirement lower than for a directory or an authentication service.

Where higher availability is wanted, the control plane scales horizontally: two or more application nodes behind a load balancer, MySQL in a replicated cluster, and Valkey under Sentinel. The signing service can run as an active and standby pair sharing a hardware-held key. Agents may be given more than one server address. For estates spread across sites, a read-only relay at each site can cache manifests and content so that a site keeps receiving already-signed policy during a loss of the link to the centre; the relay needs no trust, because it cannot sign.

# Operating LinTune

A platform that manages an estate has to be recoverable, observable and hard to remove quietly. This section covers LinTune's own care.

## Backup and restoration

What must be backed up is small: the MySQL database, with its binary log so that it can be restored to a point in time; in-house packages and files in the content repository, the mirrored remainder being re-creatable; the server's configuration; the certificate authority's records; and the signing boundary's keys, which are backed up separately in wrapped form under split custody. Valkey is not backed up, since everything in it can be rebuilt. Backups are encrypted, copied off the host, and one copy is kept immutable.

Restoration is rehearsed by the product and not left to intention. A restore drill builds a scratch instance from the latest backup, verifies the hash chain of the audit log and the signatures on a sample of manifests, and reports the result; a tenant schedules it, monthly by default. The server itself is built from a published unattended installation and LinTune's own standard configuration, so a replacement can be produced reproducibly before the data is restored onto it. Because agents continue to enforce their last policy, the estate is unaffected while this happens; a recovery point of a day and a recovery time of some hours are adequate targets, and the binary log allows a much tighter recovery point where wanted.

## Key custody

Figure 8 shows the keys and what depends on each.

![Figure 8. The key hierarchy. Everything online is signed by an offline root, and a successor root is held in reserve by different custodians.](figures/fig7-keys.svg){width=16.5cm}

The root key is generated in a recorded ceremony on a machine that has never been connected to a network, or in a hardware security module, and is divided among custodians who are members of the sysadmin group, so that a quorum of them is needed to use it. The quorum is set by the size of the group, three of five where there are five members, and never fewer than two shares needed. Each custodian holds their share on a YubiKey protected by its PIN, kept separately from the YubiKeys they use every day. It signs the online keys for a limited period, ninety days by default, so a quorum meets quarterly as a matter of routine and the ceremony stays practised.

Agents are given two roots at enrolment and not one: the active root and a successor, generated at the same ceremony, divided among members of the sysadmin group in the same way, and held in cold storage at a different site from the active root's shares, so that no single site holds enough to use or to lose both. The successor signs nothing in normal operation. It exists so that the loss or disclosure of the active root can be recovered from without touching every machine.

The signing service keeps its own append-only log of everything it has signed. The control plane's record of what it asked to be signed is compared with that log continuously, and a signature the control plane did not ask for is an alarm.

## Loss and disclosure of keys

Each failure has a designed answer. If the online signing key is destroyed, a quorum signs a new one and agents accept it at once, because their trust is in the root. If the online signing key is disclosed, the root signs a revocation naming it; the revocation is distributed through the ordinary channel and by every relay; agents refuse anything signed by that key after the stated time; and the signing log is reviewed for everything issued in the period of exposure. If the active root is lost, because a quorum can no longer be assembled, or is disclosed, the successor root signs a statement retiring it and takes its place, and a new successor is generated and delivered through signed policy.

The authority that issues agent certificates and the root that signs policy are independent, so that each can repair the other. If the certificate authority is compromised, the new authority's certificate is delivered to agents inside signed policy and they renew against it. If policy signing had to be re-rooted, agents would be told over their authenticated connection to re-enrol. Mass re-enrolment, with a token for each group and a single command, exists as the last resort and is rehearsed in the restore drill.

## Agent protection and silent agents

Someone with root on a machine can always remove an agent, and the design does not pretend otherwise. Its aim is that removal is never quiet. The agent's package is held against casual removal, its two services restart each other, and a timer reinstates them if they are stopped. The package's removal script sends a signed final event naming the account that invoked it. The agent's program is covered by attestation where a TPM is present.

Silence is then the signal. Each class of system has an expectation: a server is expected to be present continuously and is reported after five minutes without a heartbeat; a workstation is expected to come and go and is reported after a set number of days. The more telling case is disagreement. Where the Wazuh agent on a system is still reporting and the LinTune agent is not, or the reverse, something has been stopped on a machine that is plainly running, and that is raised at once.

## Notifications and integrations

Events are routed by rules. A rule names the events it covers by type, severity and scope, the people or systems to tell, and whether to tell them at once or in a digest. Channels are email, chat by way of Matrix or a webhook, signed webhooks for anything else, and a ticketing adaptor that opens a ticket when a condition arises and updates or closes it when the condition clears. An unacknowledged alert escalates. Duplicate events are merged and rates are limited, so that a fault on a thousand machines produces one message that says a thousand. Every user of the console also has an inbox within it.

## Monitoring LinTune

The server exposes its own health: check-in rates, queue depths, signing latency, compilation backlog, repository synchronisation age, backup age, the expiry of its own certificates and of the online signing key. These are published as metrics in the Prometheus format and as checks that Nagios and compatible systems can run. The expiry of the online key is alerted well ahead, since letting it lapse would stop all change.

# Service providers

A managed service provider runs LinTune for many clients, and tenancy alone does not make that workable.

Tenants form a hierarchy: a provider tenant with client tenants beneath it. The provider's staff act in a client tenant through delegated roles. Every such access is recorded where the client can see it, and a client may require that each access is approved by the client first.

The provider keeps a library of profiles, variants of the standard configurations, application definitions, framework packs and responders, and publishes versions of them to the client tenants that subscribe. A client tenant receives a published version as an offered update, or accepts it automatically if its policy says so, and varies it only through variables. A divergence report shows where each client differs from the published standard.

Each client has a read-only portal for its own people, showing its estate, compliance, patch position and reports. The portal is also where the client does the things only the client can do: signing off exceptions as the owner of the risk, and completing access reviews for its own systems. Reports and the portal carry the client's or the provider's branding, as the provider chooses.

The provider has a view across clients of health, patch position and compliance, which summarises without mixing one client's data with another's, and an export of system counts per tenant for billing.

Separation is cryptographic as well as logical. Each tenant has its own data encryption key and its own online signing key under the common root, so that an approval in one tenant can never authorise change in another. A client may instead hold its own root. The provider then operates the platform but cannot change that client's estate without the client's signature, which is the arrangement a client with a sovereignty requirement will ask for.

# Policy tooling

Audit mode shows what a change would do by asking the agents. Three further tools answer the question sooner and make mistakes cheaper.

Simulation compiles a proposed change on the server against the last known state of every system it would reach, and shows the result before anything is sent: the settings that would change on each system, the packages that would be installed or removed, the services that would restart, the systems that would need a restart, the conflicts, and the totals. It involves no agent and takes seconds.

Reversion returns a profile to an earlier revision in one action. It creates a new revision identical to the old one, so that history is preserved, and because that content has been approved before it needs a single approval and travels by the expedited lane.

Staging gives a change somewhere to prove itself. A tenant defines stages, typically development, staging and production, as groups or as separate tenants, with a minimum time a change must spend in each and the health it must show there. What is promoted is the identical revision, identified by its hash, so what reaches production is exactly what was tested. Related revisions can be gathered into one change with a description, an external reference and a scheduled activation time in UTC, and the console checks every draft for errors as it is saved.

# Test and release discipline

LinTune asks to be trusted with root on every machine, so how it is built matters as much as what it does.

Every setting in the catalogue has tests that apply it, verify it, disturb it to confirm that drift is detected and corrected, and remove it, on every supported distribution release and architecture, in disposable machines. A setting without tests is not accepted. The suite runs on every change to LinTune and nightly against the distributions' own updates, so that an upstream change that breaks a setting is found by the project before it is found by a user. The results are published as a matrix.

Compatibility between versions is a stated rule. The server supports agents up to two minor versions behind it. The server is upgraded first and agents follow by ring. An agent declares the resource types it understands, the server never sends it one it has not declared, and an agent that meets something unknown reports it as unsupported and carries on. Database migrations are tested forwards and backwards.

Releases are built reproducibly and signed, on a stable channel and a long-term support channel to which security fixes are carried back. The parsers that face hostile input, in the agent and in the agent API, are fuzzed continuously. The threat model is maintained with the code. An independent penetration test and code review is commissioned before the first stable release and yearly after it, and the findings are published.

Vulnerabilities in LinTune are handled by a published process: a private reporting address and a `security.txt` file, an acknowledgement within two working days, coordinated disclosure, a CVE identifier for each, and signed advisories. A fix for LinTune reaches an estate through the same expedited lane as any other urgent update.

# Existing tools and where LinTune sits

LinTune does not enter an empty field, and the design has taken account of what already exists.

Microsoft Intune itself enrols Linux desktops, and according to Microsoft's own platform guide what it offers them is device compliance policies, custom compliance checks and Conditional Access enforced through the Edge browser. The guide does not describe application deployment, general configuration management or user lifecycle for Linux of the kind this document sets out.

Among open-source tools, Fleet manages Linux alongside macOS and Windows, is built around osquery and can run scripts and enforce policies, with some features reserved for a paid tier. Uyuni, the open-source upstream of SUSE's management product, covers patching, repositories, inventory and configuration through Salt. Foreman with Katello covers provisioning and content lifecycle. Canonical's Landscape manages Ubuntu estates and is available as a service or self-hosted. Ansible, Salt and Puppet are configuration engines that an engineer drives. FreeIPA provides central identity.

Each does part of what the brief describes, and several do their part very well. None of those reviewed brings users, systems, applications, operating system configuration and application configuration together behind one console with the single-system, group or global assignment model the brief asks for. And most of the configuration engines are built around the ability to run commands remotely as root, which is the capability this design goes furthest to avoid.

An alternative to the native agent proposed here would be to make LinTune a console over one of those engines. It would be quicker to a first release. It is not recommended, because the security model in this document depends on the agent accepting only signed, typed, declarative policy, and that property cannot be added on top of an engine whose foundation is remote execution. The engines remain useful alongside LinTune for orchestration and deployment work that is not endpoint management.

# Licensing, naming and governance

The recommended licensing is the GNU Affero General Public License, version 3 or later, for the server, and the Apache License 2.0 for the agent, the protocol specification and the catalogue of settings and application definitions. The AGPL ensures that anyone who offers LinTune as a hosted service must publish their changes, which protects the project from being absorbed into a closed product. The permissive licence on the agent removes any hesitation an organisation might have about installing it on every machine it owns, and allows other tools to implement the protocol. Contributions would be accepted under a Developer Certificate of Origin and not a contributor licence agreement.

The name needs a check before anything is published. "Intune" is a Microsoft trade mark, "LinTune" differs from it by little in sound and appearance, and the two would be used for the same kind of product, so an objection is a foreseeable risk. This is an observation and not legal advice; a clearance search and a short list of alternative names would settle it. Independently of the name, public material should describe the project as an open-source endpoint management platform for Linux and avoid the word "clone".

Governance at the outset can be simple: a public repository, a published security policy with a private reporting address, a changelog, signed releases, and a written statement of what is and is not accepted into the settings catalogue.

# What remains outside this design

The seventeen gaps recorded in version 0.2 are now designed, each in the section where it belongs. What remains outside is deliberate. LinTune does not manage Windows, macOS or mobile devices. It does not back up the data on the systems it manages, manage network devices, inspect what runs inside containers, or provide data loss prevention or mail security. It reports to monitoring systems and to a SIEM and does not replace either. Each of these is the business of another tool, and LinTune's part is to deploy, configure and verify that tool's agent where it has one.

# Delivery phases

The work divides into phases that each leave something usable. No durations are given, since they depend on who is building it.

| Phase | Name | Delivers |
|:------|:----------------|:-------------------------------------------------------------|
| 0 | Foundations | Repository, protocol specification, threat model, build and signing pipeline, root key ceremony with successor root, conformance suite, vulnerability handling process |
| 1 | Enrol and see | Zero-touch and one-command builds with build status and build records, server skeleton, administrator sign-in, tenants and roles, enrolment, observe mode for existing systems, certificates, heartbeat, inventory, asset records, static groups, silent-agent detection, notification rules, health metrics, backup and restore drill, audit log, all three themes |
| 2 | Users | Two-factor sign-in on workstations and servers, YubiKey issuing and lifecycle with attestation and firmware tracking, self-service portal, SSH authority, sysadmin group and administrative accounts, closing of root, polkit and root-equivalent group control, directory, ID allocation, account materialisation and adoption, SSH keys, sudo roles, grants, disable and delete, unmanaged-account census, unused-account detection |
| 3 | Applications and patching | Repositories, catalogue, the assignment model, required, available and prohibited intents, update rings and maintenance windows, daily patching with health gate and expedited lane, restart policy, advisory data, vulnerability view, end-of-support detection, component policy, firmware updates |
| 4 | OS configuration and encryption | Settings catalogue, drop-in providers, validation and rollback, connectivity guard, enforce and audit modes, effective policy view, simulation and reversion, the three standard configurations, exceptions, managed disk encryption with recovery keys in escrow |
| 5 | Application configuration and workstations | Support relay, attended remote support and SSH support sessions, standard desktop and office tooling, structured, drop-in and template items, variables, per-system encrypted secrets, first application definitions, desktop companion, printers and shares, desktop settings, browser, mail and office suite policy |
| 6 | Security controls | Toolkit pipeline, penetration testing and SOC toolkits, capabilities for security teams, engagement and case workspaces, scope guard, analysis virtual machines, removable device control, malware protection providers, Wazuh agent deployment and reconciliation, responder library and guard rails, certificate profiles, software bill of materials |
| 7 | Assurance | Dynamic groups, compliance, framework packs and assurance reports, dual approval verified by the signing service, consequential actions with rate limits, pre-authorised responses, lost-device workflow, erase certificates, elevation on request, access review, break-glass escrow, SIEM streaming |
| 8 | Servers and sites | Clusters, permits, health checks and draining, maintenance mode, change calendar, managed release upgrades, staging and promotion, high availability, site relays, offline bundles, low-bandwidth operation |
| 9 | Providers and reach | Tenant hierarchy, published library, client portal, branding, client-held roots, Debian and Red Hat family support, short-lived and image-based systems, SCIM and OpenID Connect, policy as code, gated scripts |
| 10 | Verified trust | TPM attestation and evidence grading, attestation-gated secrets, independent penetration test, first stable release |

Daily patching and managed disk encryption sit in phases 3 and 4 because Peter identified them as firm requirements. The signing service and signed manifests are present from phase 1 and are not added later; only the binding of approvals to security keys waits until phase 7. Building unsigned first and adding signatures afterwards would mean changing the protocol under an installed base.

# Decisions required

Fifteen decisions have been taken since the first draft and are recorded so that they are not reopened: every gap identified at review is to be filled; no vendor subscription is to be assumed; the estate is Ubuntu throughout, with workstations on 26.04 LTS and servers moving from 24.04 LTS to 26.04 LTS; the desktop is the standard Ubuntu GNOME desktop on Mutter; only the sysadmin group may run commands as root; every machine is built from a virgin installation by the agent; passwords are kept in the company's own Nextcloud; the Nextcloud desktop client is installed on every workstation; the engagement virtual machine is Ubuntu 26.04 with the penetration testing toolkit; the universe packages listed for the penetration testing and SOC roles are approved; restarts may be deferred for three days on a workstation and seven on a server; the custodians of the root keys are members of the sysadmin group; remote support is required, for the sysadmin group, on workstations and servers; two-factor authentication is enforced on every workstation, every server and LinTune itself; and staff reset their own passwords in a self-service portal that needs a two-factor code.

Sixteen matters in this draft remain as recommendations that need a decision before detailed design continues.

The first is the language of the agent. Go is recommended for the reasons given; the alternative is to keep the whole project in PHP and accept a runtime on every endpoint.

The second is the identity model. Local accounts materialised by the agent are recommended as the default, with directory mode later. If the estates in view already run a directory, the order could be reversed.

The third is tenancy. Multi-tenancy from the first release is assumed. It costs little at the outset and a great deal to add afterwards, but if LinTune is only ever to serve one organisation per installation it can be left out.

The fourth is the licence, AGPL for the server and Apache for the agent being the recommendation.

The fifth is the name, pending a trade mark check.

The sixth is whether gated scripts should exist at all. They are included, off by default and heavily controlled, because their absence tends to drive administrators back to logging in by hand. Leaving them out entirely would be the purer position.

The seventh is the order of the phases. Users come before applications here because the brief lists them first. If the first estate to adopt LinTune has a more pressing need for configuration and hardening, phases 4 and 2 can exchange places without disturbing the rest.

The eighth is the naming and licensing of the hardening levels. The recommendation is to publish them as Level 1 and Level 2, written independently, and to approach CIS about membership and certification before its name is used.

The ninth is the default malware protection provider. ClamAV is proposed because it is open source, with application allow-listing as the alternative for fixed-purpose servers. If a commercial engine is preferred as the default, the provider interface accommodates it.

The tenth is the boundary with Wazuh. The recommendation is that Wazuh keeps the decision of what to detect and LinTune owns the presence and integrity of the agent and its responders, and that the Wazuh managers themselves become managed systems. The alternative is for LinTune to manage agents only and leave the managers as they are.

The eleventh is whether client-held roots are offered from the first release that supports service providers, or later. They add complexity, and they are what a client with a sovereignty requirement will ask for first.

The twelfth is the contact lease on disk unlocking, which removes automatic unlocking from a portable machine that has been out of contact for too long. It is proposed as available and off by default.

The thirteenth is whether secrets and certificates are withheld from systems that fail or cannot perform attestation. The proposal is that this is off by default and switched on for groups that warrant it.

The fourteenth is whether the network unlock tooling, which is in universe, is admitted for 24.04 servers that must be fully encrypted before they can be upgraded. The proposal is that it is not, and that such servers are upgraded first.

The fifteenth is the length of an administrative SSH certificate. The proposal is one working day, so that leaving the sysadmin group withdraws access by the next morning even without revocation.

The sixteenth is whether every member of staff holds two YubiKeys, one carried and one kept safely. The proposal is that they do, and that the minimum firmware accepted at issue is 5.7, so that no key affected by EUCLEAK is issued.

# Appendix A: Agent API {.unnumbered}

All requests are made by the agent over TLS 1.3 with its client certificate, to a host name used for nothing else. Bodies are JSON. Manifests are returned as a signed envelope whose payload is delivered byte for byte as it was signed.

| Method and path | Purpose |
|:-----------------------------------|:----------------------------------------------------|
| `POST /agent/v1/enrol` | Present a token, a certificate request and first facts; receive a certificate and the root of trust. The only call accepted without a client certificate. |
| `GET /agent/v1/heartbeat` | Receive the target policy generation and whether an action is waiting. |
| `GET /agent/v1/manifest` | Fetch the current signed manifest for this system. |
| `GET /agent/v1/content/{sha256}` | Fetch a file named in the manifest, by hash. |
| `POST /agent/v1/report` | Submit the result of a run, resource by resource. |
| `POST /agent/v1/inventory` | Submit facts, in full or as changes. |
| `POST /agent/v1/events` | Submit an out-of-cycle event, such as a managed file changed by hand. |
| `GET /agent/v1/actions` | Fetch signed actions waiting for this system. |
| `POST /agent/v1/actions/{id}/result` | Submit the outcome of an action. |
| `POST /agent/v1/certificate/renew` | Exchange a certificate nearing expiry for a new one. |
| `POST /agent/v1/escrow` | Deposit an encrypted break-glass credential or archive key. |
| `POST /agent/v1/build` | Report the progress of a build stage, and on completion submit the signed build record. |
| `POST /agent/v1/support/{id}` | Accept a signed support request and receive the relay address and session token for the outbound tunnel. |
| `POST /agent/v1/requests` | Submit a user's request, such as a temporary device exception or an available application. |
| `POST /agent/v1/responses` | Report a pre-authorised response that was triggered locally, with what triggered it. |
| `POST /agent/v1/certificates` | Submit a signing request under a certificate profile; receive the certificate. |
| `POST /agent/v1/sbom` | Submit the software bill of materials, in full or as changes. |
| `GET /agent/v1/permits` | Ask whether a disruptive change may proceed on this system now. |
| `POST /agent/v1/attest` | Answer an attestation challenge with a signed statement of boot measurements. |
| `GET /agent/v1/lost` | The only call accepted from a system marked lost; returns its signed instruction. |

# Appendix B: Settings catalogue domains at first release {.unnumbered}

| Domain | Examples of what is set | Mechanism on the system |
|:----------------------|:-------------------------------------|:-------------------------------------|
| Accounts and authentication | Password quality, lockout, login definitions, two-factor sign-in with security keys, `passwd` referred to the portal | PAM configuration, `pwquality`, `faillock`, `pam_u2f` with a central credential file, `login.defs` |
| SSH server | Certificate authority trust, no passwords or interactive prompts, no authorised-keys files, revocation list, listening address | Drop-in under `sshd_config.d`, checked before use |
| Privilege | Sudo for the sysadmin group only, `su` limited to it, polkit administrators, root-equivalent groups kept empty, administrative accounts kept off the internet | `sudoers.d`, `pam_wheel`, polkit rules, group census, nftables rule on the administrative ID range |
| Security team capabilities | Named capabilities on named tools, executable only by the team's group | File capabilities, re-applied after every update |
| Kernel | Network and memory parameters, disabled modules | `sysctl.d`, `modprobe.d` |
| Filesystems | Mount options for temporary and removable locations | systemd mount drop-ins, `fstab` block |
| Time | Time sources, time zone | chrony or timesyncd configuration |
| Name resolution | Resolvers, DNSSEC, DNS over TLS | `resolved.conf.d` |
| Host firewall | Default policy, permitted services, isolation profile | nftables rule set, checked and applied provisionally |
| Logging and audit | Journal retention, log forwarding, audit rules | `journald.conf.d`, rsyslog drop-in, `audit/rules.d` |
| Mandatory access control | AppArmor or SELinux mode and profiles | Native tooling |
| Updates | Automatic security updates, restart behaviour | `apt.conf.d`, update rings |
| Storage and boot | Disk encryption required, Secure Boot required, bootloader password | Checked for compliance; bootloader drop-in |
| Removable devices | Device classes allowed, blocked or read-only; permitted devices; encryption required; Thunderbolt | Kernel USB authorisation, udev rules, storage service options, `modprobe.d` |
| Malware protection | On-access and scheduled scanning, exclusions, signature source, action on detection; or application allow-listing | ClamAV configuration, or the allow-listing provider |
| Detection and response | Wazuh manager address, agent group, local options, permitted responders, protected addresses | Wazuh agent configuration and response directory |
| Disk encryption | Volumes required, unlock method, recovery key handling, contact lease | LUKS2 key slots, TPM enrolment through systemd, keys sealed by the agent |
| Patching | Daily window, classes of update, restart limits, direct restart into a new kernel, permitted archive components | Package manager, restart detection, kexec |
| Certificates | Purpose, subject, key storage, lifetime, issuing authority | Keys in the TPM or on disk, network connection profiles |
| Printers and shares | Print queues, default printer, network mounts | CUPS, systemd automount units |
| Browser, mail and office suite | Extensions, home page, secure DNS, remote content, macro security, trusted locations | Application policy files and system-level configuration |
| Desktop session | Screen lock, idle time, login banner, media auto-run disabled, approved extensions only, restricted settings | dconf system database with locks |
| Certificate trust | Organisation certificate authorities | System trust store |
| Network profiles | Wi-Fi, wired 802.1X, WireGuard | NetworkManager connection files |
| Services | Enabled, disabled or masked units; scheduled tasks | systemd units and timers |
| Banners | Pre-login and post-login notices | `issue`, `issue.net`, `motd` |
| Files | Any file not covered above | Managed file with owner, mode and content hash |

# References {.unnumbered}

Microsoft Learn, "Platform guide: manage Linux devices in Microsoft Intune", https://learn.microsoft.com/en-us/intune/fundamentals/platform-guide-linux

TechRadar Pro, "Stryker hackers allegedly wiped tens of thousands of devices without using any malware", https://www.techradar.com/pro/security/stryker-hackers-allegedly-wiped-tens-of-thousands-of-devices-without-using-any-malware

Cybersecurity Dive, coverage of the Stryker incident and device management, https://www.cybersecuritydive.com/news/stryker-attack-device-management-microsoft-iran/814816

Cynet, "When your IT tools become the weapon" (on the approval control), https://www.cynet.com/blog/when-your-it-tools-become-the-weapon-wiper-attacks-in-the-era-of-the-identity-perimeter/

NCSC, "Cyber Essentials: Requirements for IT Infrastructure v3.3", https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf

IASME, "Important update: changes to Cyber Essentials for April 2026", https://iasme.co.uk/articles/important-update-changes-to-cyber-essentials-for-april-2026/

CIS, "CIS SecureSuite Product Vendor membership", https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor/

CIS, "Terms of Use for Non-Member CIS Products", https://www.cisecurity.org/terms-of-use-for-non-member-cis-products

CIS, "CIS Benchmarks October 2026 update" (Ubuntu Linux 26.04 LTS Benchmark v1.0.0), https://www.cisecurity.org/insights/blog/cis-benchmarks-october-2026-update

Ministry of Defence, "Cyber Security Model" (Defence Cyber Certification and Def Stan 05-138 Issue 4), https://www.gov.uk/guidance/cyber-security-model

Canonical, "Ubuntu Pro pricing", https://ubuntu.com/pricing/pro

Canonical, "Ubuntu Pro FAQ" (on free maintenance of main and best-effort coverage of universe), https://discourse.ubuntu.com/t/ubuntu-pro-faq/34042

Debian LTS team, "Learning about Debian LTS", https://people.debian.org/~roberto/lts-team.pages.debian.net/user/learning-about.html

Ubuntu archive, package indexes for 24.04 LTS (noble) and 26.04 LTS (resolute), main and universe, read on 11 December 2026, http://archive.ubuntu.com/ubuntu/dists/

Ubuntu Discourse, "Ubuntu 25.10 drops support for GNOME on Xorg", https://discourse.ubuntu.com/t/ubuntu-25-10-drops-support-for-gnome-on-xorg/62538

The Register, "Ubuntu 26.04 Resolute Raccoon" (GNOME 50, no Xorg session), https://www.theregister.com/2026/04/24/ubuntu_resolute_raccoon/

Canonical, "Introduction to autoinstall", https://ubuntu.com/server/docs/install/autoinstall

OSV, the open source vulnerability database, https://osv.dev

CISA, "Known Exploited Vulnerabilities Catalog", https://www.cisa.gov/known-exploited-vulnerabilities-catalog

FIRST, "Exploit Prediction Scoring System", https://www.first.org/epss/

Fleet, "Linux device management", https://fleetdm.com/linux

SUSE, "SUSE Manager 4: the smart choice for managing Linux" (on Uyuni as the open-source upstream), https://www.suse.com/c/suse-manager-4-the-smart-choice-for-managing-linux

Canonical, "Linux server management" (on Landscape editions), https://ubuntu.com/blog/linux-server-management-in-2022
