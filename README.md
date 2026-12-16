# LinTune

LinTune manages Linux workstations and servers in the way that Microsoft Intune manages Windows: people, devices, applications, configuration, patching and assurance from one console. It is built for Ubuntu (workstations on 26.04 LTS, servers on 24.04 LTS moving to 26.04) and needs no vendor subscription.

![The LinTune console: people, their groups and administrative accounts](docs/images/console-people.png)

The design is set out in full in the [LinTune Design Specification, version 0.9](docs/design/LinTune-Design-Specification-v0.9.md), which is also available as an [OpenDocument file](docs/design/LinTune%20Design%20Specification%20v0.9.odt). This repository is building that design phase by phase, in the order the specification gives. [docs/STATUS.md](docs/STATUS.md) states exactly what is built today and what is not, and should be read before relying on any part of it.

## What it does today

Version 0.21.0 covers the specification's foundations, the adoption and operation of an estate, its identity phase with security keys throughout, applications, daily patching and vulnerability management, operating system configuration, standard configurations for Cyber Essentials and two levels of hardening, managed disk encryption with recovery keys in escrow, application configuration with variables and secrets, remote support at the command line through a relay, desktop settings with typed policy for the browsers, mail client and office suite, roles with the standard tooling for office, penetration testing and SOC workstations, printers, the desktop companion, remote support at a person's desktop with their agreement, recording of sessions, and mail, shares and scripts at sign-in, which complete phase 5. [docs/STATUS.md](docs/STATUS.md) gives the detail and the limits.

**Building and enrolling systems.** A zero-touch build turns a bare machine into an enrolled one with an Ubuntu autoinstall file; `lintune-bootstrap` enrols an installed one with a single command, after checking the server against the root key named in its token. Systems carry an inventory, labels, an asset record and group memberships, and existing systems can be adopted in observe mode, with a discovery report of what would change.

**People and access.** A directory of people, each with a username and numeric ID that are never reused. Access is given by granting user groups the system groups whose machines their members may log in to, and each system's accounts arrive in its signed manifest. Disabling, deleting and withdrawing access take effect at each system's next check-in; deleted accounts are removed after a retention period, and unused ones are disabled after ninety days.

**Root for the sysadmin group alone.** Only administrative accounts (`alice-adm`, separate from `alice`) can join `sysadmin`, and only `sysadmin` can use sudo, through sudo roles that always ask for a password. Once a system has someone who can administer it, LinTune locks root, limits `su` to `sysadmin` and empties the groups that amount to root. Giving someone root needs a second administrator's approval.

**SSH by security key.** Servers accept only short-lived certificates for keys held on a security key such as a YubiKey, for `sysadmin`, with the key's PIN and a touch at every login. Administrators collect a certificate each working day from the self-service portal, and servers refuse by name any key that has been withdrawn.

**YubiKeys, issued and tracked.** Keys are issued at an issuing station in the console once they prove, by their attestation, that Yubico made them. LinTune records each key's serial number, model, firmware and holder, refuses firmware too old to trust, and names the keys affected by Yubico's advisories. A lost key is reported in the portal, and everything it held is withdrawn from every system at once.

**A security key at every sign-in.** Workstations ask for a touch of the person's key after their password at the login screen, the screen lock, `su`, sudo and polkit, through `pam_u2f`. Console administrators and portal users sign in with their keys by WebAuthn; for an administrator the key replaces the authenticator app entirely. A YubiKey's one-time password also works in the portal. Someone who has left their key at home can be given a day without it on one workstation, with a second administrator's approval.

**A break-glass account on every system.** Its password is made on the system and sealed to an escrow key that only the signing service holds. An administrator can see it once, with a reason and a second administrator's approval; every retrieval is a critical alert, and the password is changed soon afterwards.

**Fixed terms and leases.** Contractors' accounts stop on their end date, and a lease makes accounts on a laptop stop working once it has been out of contact too long.

**Applications.** A catalogue of Debian packages and snaps, assigned to one system, a group or every system as required, available or prohibited, with exclusions, group priorities and an audit mode, and an effective view for each system that shows which assignment won and why. Software comes only from the Ubuntu archive, the Snap Store and repositories LinTune configures, each with its own key, and a strict component policy keeps the estate to Ubuntu's main component. People install available applications themselves from the portal.

**Daily patching.** Each day LinTune takes a snapshot of the Ubuntu archive, from Ubuntu's own snapshot service and without a subscription. Pilot systems install it in their maintenance window; a health gate promotes it once they come through healthy, and the rest of the estate follows in its own windows. Services running replaced code are restarted, restarts are brought about within days, and a fix that cannot wait goes out at once by the expedited lane, with a second administrator's approval.

**Vulnerability management.** Every system is matched continuously against Ubuntu's own advisories, CISA's catalogue of vulnerabilities known to be exploited and EPSS, held on the LinTune server so that nothing about the estate leaves it. Flaws are shown in order of attention, with known exploitation first and then severe flaws in software listening on the network; any CVE can be looked up to see which systems it affects; and the time from a fix's publication to its running is measured against the time each severity allows. End of support, firmware and software installed outside the package manager are tracked alongside.

**Operating system configuration.** Settings come from a catalogue that the console, the signing service and every agent share, so a value outside a setting's range is never applied. Profiles are versioned and assigned in audit mode first; the agent writes drop-ins and leaves the distribution's files as shipped, checks each change with the subsystem's own validator and reverses it if it fails, and keeps a firewall, SSH or name-resolution change only once the system has checked in afterwards. Changes made by hand are found within a minute, reported, and put right. Before anything is saved, a simulation shows what would change on every system.

**Standard configurations.** Cyber Essentials, Level 1 hardening and Level 2 hardening are supplied ready to assign, in workstation and server variants, with every setting tied to the requirement it serves. A standard is assigned in audit mode; its readiness view shows what is already met, what would change and what each change would affect, and enforcement is a deliberate second step. Where a machine cannot meet a setting, an exception records the reason, the owner of the risk and an expiry, and takes effect only once a second administrator approves it.

**Disk encryption.** LinTune manages LUKS2 volumes. It keeps a recovery key for each in escrow, sealed so that the server cannot read it, replaces it after it has been read with a second administrator's approval, and proves it still works without using it. It binds volumes to the TPM where policy asks, withdraws that from a machine out of contact too long, and reports every key slot it did not make and every filesystem left unencrypted.

**Application configuration.** A profile sets the configuration of one application: keys in its INI, JSON, YAML, TOML or XML file, leaving the rest of the file as it was; whole files; and files from logic-less templates that take their values from variables, the system's facts and secrets. Secrets are sealed as they are entered and sealed again for each system, so that nothing on the server can read one. Which files each application allows, how a change is checked and how the application takes it up are fixed in definitions built into LinTune, never in a profile. A change the application's own check refuses is put back.

**Desktops, browsers and documents.** Typed settings shape the desktop: the dock, wallpaper, fonts, keyboard layouts, power, default applications, applications that start at login, and the login screen. Security settings are always locked; preferences are where each desktop starts, or are locked too, as you choose.

The same catalogue governs where most hostile content arrives:
- **Browsers.** Firefox, Chromium and Chrome get one home page, approved extensions only, secure DNS and no browser password store.
- **Mail.** Thunderbird loads no remote content.
- **Documents.** LibreOffice runs no macros and fetches no links unasked.

Each is written to the application's own system-wide policy, which nobody can change from within the application, and is in place before the application is first installed.

**Roles and standard tooling.** LinTune supplies the office, penetration testing and SOC workstations, the key issuing station and the cracking server as roles. Each names every tool its people need and where it comes from, with its configuration, its standards and who may log in. Adopting a role makes its group, adds its applications and profile, and assigns its standards, showing first exactly what it would do. A machine then takes the role by joining the group.

**Printers.** A printer is defined once, by its address, and offered to every system, a group or one system, where it can also be the default. Most printers need no driver at all. The agent keeps the print queues in CUPS, never shares them on, and leaves alone any printer someone added by hand; a printer that cannot be reached is reported in CUPS's own words. A setting stops printers found on the network appearing by themselves, so people see the printers their organisation offers.

**The desktop companion.** On a workstation, a small application in the system tray shows people that their computer is managed and healthy. When security updates need a restart it says by when, and lets them choose a moment that suits them within the limit, rather than being interrupted. It also offers the applications their organisation makes available on that computer, to install with a click and no administrator; it is where they ask for help and read the answer, where they enrol a security key, which they then confirm in the portal, and where they are asked before anyone from IT may see their screen. It holds no privilege: it asks a service of the agent's, which learns from the kernel who is asking and answers each person only about themselves.

**Mail, shares and scripts at sign-in.** When someone signs in to a workstation, a helper running as them adds their mail account to Thunderbird, with their own address and name from the directory, and offers the organisation's network shares in Files, mounting each once their keyring holds their credentials for it, so that nobody's share password sits in a file on the system. Login and logout scripts run as the person too, and only once the organisation has switched scripts on and a second administrator has approved each revision. What each did is reported back to the console.

**Remote support.** No managed system listens on the network for support. An administrator opens a session for a system, with a reason and a time limit; the system connects out to LinTune's relay, and a sysadmin connects to it from the other side with a code shown once. What passes is the sysadmin's own SSH connection, made with their security key and encrypted from end to end; the relay holds nothing that could open a session and cannot read what passes. On a workstation, a session may instead be at a person's desktop: the companion asks them first, naming the sysadmin and the reason, and their screen is shared only if they allow it, view-only unless they also agree to control, until they end it or its time is up. Every session is in the audit record, and on the groups of systems chosen, everything done through sudo is sent to LinTune's recorder as it happens, beyond the reach of anyone on the system, to be played back in the console.

**The self-service portal.** People set up their sign-in with a one-time enrolment code, then change or reset their own password with their authenticator or a recovery code. They enrol their YubiKeys for sign-in, and report one lost, there too. Administrators keep their SSH keys and certificates there.

**Operating LinTune.** Alerts by email, Matrix or signed webhook; Prometheus metrics and a Nagios check; encrypted daily backups and a monthly restore drill that proves they can be used; an audit record whose hash chain anyone can verify.

The console and the portal each offer light, dark and VT100 terminal themes.

## Screenshots

The screenshots show invented demonstration data.

| | |
|:-:|:-:|
| ![Overview of the estate](docs/images/console-overview.png) | ![Systems with their presence](docs/images/console-systems.png) |
| The overview | Systems, with presence and class |
| ![A person's page](docs/images/console-person.png) | ![User groups and grants](docs/images/console-access.png) |
| A person, their groups and administrative account | User groups and every grant |
| ![The sysadmin group](docs/images/console-sysadmin.png) | ![Sudo roles](docs/images/console-sudo-roles.png) |
| `sysadmin`, the only group that may become root | Sudo roles, always with a password |
| ![Approvals](docs/images/console-approvals.png) | ![Alerts](docs/images/console-alerts.png) |
| Approvals: root needs two administrators | Alerts, including privilege LinTune did not grant |
| ![The security key register](docs/images/console-security-keys.png) | ![A person's keys and sign-in bypass](docs/images/console-person-keys.png) |
| Security keys: issuing station, register and advisories | A person's keys, sign-in credentials and a bypass |
| ![A system's break-glass account](docs/images/console-breakglass.png) | ![Security keys in the portal](docs/images/portal-security-keys.png) |
| A system's sealed break-glass account and its retrievals | Keys in the portal: sign-in, computer sign-in, report lost |
| ![The application catalogue](docs/images/console-applications.png) | ![A system's effective applications](docs/images/console-system-applications.png) |
| The catalogue, with its sources and the component policy | A system's applications: which assignment won, what it overrode, what the agent reported |
| ![Patching](docs/images/console-patching.png) | ![A system's patching runs](docs/images/console-system-patching.png) |
| Patching: snapshots and the health gate, the estate, the expedited lane | A system's runs: what was updated and restarted |
| ![Vulnerabilities](docs/images/console-vulnerabilities.png) | ![A system's vulnerabilities](docs/images/console-system-vulnerabilities.png) |
| Vulnerabilities in order of attention, with end of support and the time allowed | A system's flaws, support, listening services, firmware and other software |
| ![A configuration profile](docs/images/console-config-profile.png) | ![A system's effective configuration](docs/images/console-system-configuration.png) |
| A profile built from the settings catalogue, with its simulation, revisions and assignments | The effective configuration of a system: every setting, where it comes from, and its state |
| ![Standard configurations](docs/images/console-standards.png) | ![Exceptions](docs/images/console-exceptions.png) |
| The three standard configurations and where each is assigned | Exceptions: the reason, the owner of the risk, the expiry, and approval |
| ![Readiness for a standard](docs/images/console-standard-readiness.png) | ![Disk encryption](docs/images/console-disk-encryption.png) |
| Readiness: what is met, what would change and what it would affect, by requirement and by system | Disk encryption across the estate: policies, recovery keys in escrow, TPM binding |
| ![A system's disks](docs/images/console-system-disks.png) | ![An application configuration profile](docs/images/console-app-profile.png) |
| One system's volumes, key slots and who made each, its recovery key, and what the agent did | A profile for PHP: a key in php.ini, and a template with a variable, a fact and a secret |
| ![Variables and secrets](docs/images/console-variables.png) | ![A system's application configuration](docs/images/console-system-apps.png) |
| Variables for every system, a group or one system, and secrets that are never shown again | One system's applications: each item, where it comes from, and what the agent found |
| ![Remote support](docs/images/console-system-support.png) | ![A workstation profile](docs/images/console-workstation-profile.png) |
| Remote support for one system: opening a session, and the record of every session | A profile for the workstations' desktop, browsers, Thunderbird and LibreOffice |
| ![A workstation's configuration](docs/images/console-workstation-configuration.png) | ![Roles](docs/images/console-roles.png) |
| What one workstation reports: each typed setting, where it comes from and its state | The roles LinTune supplies, and how far each is in place |
| ![A role](docs/images/console-role.png) | ![Printers](docs/images/console-printers.png) |
| The SOC workstation's tooling, need by need, and what adopting it would do | Printers, where each is offered, and the drivers they need |
| ![A system's printers](docs/images/console-system-printers.png) | ![The desktop companion](docs/images/companion-computer.png) |
| One workstation's print queues, its default, and what its agent reported | The desktop companion: the computer's health, and the moment for its restart |
| ![The companion's applications](docs/images/companion-applications.png) | ![The companion in the VT100 style](docs/images/companion-computer-terminal.png) |
| Applications a person may install from the companion | The companion in the VT100 style |
| ![Help from the companion](docs/images/companion-help.png) | ![Asked before the screen is shared](docs/images/companion-support.png) |
| Asking for help from the companion, and reading the answer | Someone from IT asks to see the person's screen, which is shared only if they allow it |
| ![Support at a person's desktop](docs/images/console-desktop-support.png) | ![Session recording](docs/images/console-recordings.png) |
| A workstation's remote support: a session at a person's desktop under way, and how to connect | Session recording: the groups recorded, and the recordings taken in |
| ![A recording played back](docs/images/console-recording.png) | ![Sign-in, mail and shares](docs/images/console-session-profiles.png) |
| A recording played back, with its transcript and keystrokes | Sign-in, mail and shares: the profiles, whether scripts are on, and recent sign-ins |
| ![A session profile](docs/images/console-session-profile.png) | |
| A session profile's mail service and shares, and a script awaiting a second administrator's approval | |
| ![Applications in the portal](docs/images/portal-applications.png) | |
| Applications a person may install for themselves | |
| ![The self-service portal](docs/images/portal-home.png) | ![Portal sign-in](docs/images/portal-sign-in.png) |
| The self-service portal for an administrator | Portal sign-in |
| ![Dark theme](docs/images/console-people-dark.png) | ![VT100 theme](docs/images/console-overview-vt100.png) |
| The dark theme | The VT100 terminal theme |

## How it works

Every managed system runs a small agent in two halves. The fetcher runs without privilege as the `lintune` account and is the only part that talks to the network; it calls the server, and the server never calls the system. The applier runs as root with no network access at all, and acts only on a manifest whose signature it has checked for itself against the LinTune root key.

Manifests are signed by a separate signing service, not by the web application. The web application can ask for a signature but holds no key, and the signing service checks every request on its own account and writes every signature to a hash-chained log. The root keys that stand behind it are kept offline, split among the members of the sysadmin group by Shamir's scheme, with a successor root held at a different site so that the loss of one root does not strand the estate.

The server is PHP on Apache with MySQL, and Valkey (the open-source continuation of Redis, packaged in Ubuntu's main component) for short-lived state. It runs as three Apache instances under separate accounts: the agent API, the console, and the self-service portal, which may face the internet and holds the least. The agent, the signing service and the key tools are Go, depending only on the standard library and the Go project's own `golang.org/x/crypto` for SSH.

Identity and software reach systems as signed resources of eleven kinds (groups, accounts, sudo roles, the root policy, the SSH policy, the sign-in policy, the break-glass account, the component policy, repositories, packages and snaps) whose rules are written once, in `core/resources`, and enforced both by the signing service before it signs and by the agent before it applies.

## Layout

| Path | Contents | Licence |
|:-----|:---------|:--------|
| `core/protocol` | Signed envelopes, manifests, key certificates, trust statements and their verification | Apache-2.0 |
| `core/resources` | The resource kinds and the rules that both signer and agent enforce | Apache-2.0 |
| `core/shamir` | Secret sharing over GF(2⁸) for the root key ceremony | Apache-2.0 |
| `core/pki` | The transport certificate authority, server and agent certificates | Apache-2.0 |
| `core/agent`, `core/cmd/lintune-agent`, `core/cmd/lintune` | The agent and its local command | Apache-2.0 |
| `desktop/companion` | The desktop companion for workstations, in Python with GTK 4 and libadwaita | Apache-2.0 |
| `core/signer`, `core/cmd/lintune-signer` | The signing service, including the SSH user authority | AGPL-3.0-or-later |
| `core/cmd/lintune-rootkey` | The offline key ceremony tool | AGPL-3.0-or-later |
| `server` | The control plane: console, self-service portal, agent API, administrative API and worker | AGPL-3.0-or-later |
| `packaging` | Apache, MySQL and systemd configuration | AGPL-3.0-or-later |
| `docs` | Specification, protocol, threat model, installation, status and screenshots | Apache-2.0 |
| `tests/e2e`, `tools/screenshots` | The end-to-end test, and the scripts that make the screenshots from it | AGPL-3.0-or-later |
| `website` | www.lintune.com: the project's page and its release mailing list | AGPL-3.0-or-later; typefaces under the SIL Open Font Licence |

The agent and protocol are under the Apache licence so that anyone may build compatible agents and tools; the server and signing service are under the AGPL so that improvements to a hosted LinTune are shared. See [LICENSE](LICENSE).

## Building and testing

```sh
cd core && go vet ./... && go test ./... && go build -trimpath -o ../bin/ ./cmd/...
cd server && composer install && vendor/bin/phpunit
```

`packaging/deb/build.sh` builds reproducible Debian packages and `packaging/deb/publish-repo.sh` publishes them as a signed apt repository. [docs/install.md](docs/install.md) describes a complete installation, including the key ceremony and zero-touch builds, and [tests/e2e](tests/e2e) holds the end-to-end test that builds the packages, installs the server from them, installs and enrols a real agent from the repository, gives the machine managed accounts, sudo and SSH through the console and the portal, and then attacks what it has built. It needs root and changes the machine it runs on, so run it only on a throwaway machine or container. After it, `tools/screenshots/seed.php` and `capture.py` remake the screenshots.

## Compatibility

The protocol's rules are pinned by published conformance vectors ([docs/conformance.md](docs/conformance.md)), against which both the Go reference and an independent PHP verifier are tested, so that anyone can build a compatible agent or tool.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md); [docs/vulnerability-handling.md](docs/vulnerability-handling.md) sets out what happens next. The design's security reasoning is in [docs/threat-model.md](docs/threat-model.md).
