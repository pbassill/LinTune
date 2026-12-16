# Changes

All notable changes to LinTune are recorded here. Dates are UTC.

## 0.21.0 (2026-12-16): mail, shares and scripts at sign-in

The last two parts of phase 5 of the specification: the helper that applies per-person settings at sign-in, with Thunderbird accounts and login and logout scripts, and network shares. With them, phase 5 is complete.

### Added

- **Session profiles:** under **Systems**, **Sign-in, mail and shares**, a profile names the organisation's mail service and the network shares people should find, and may hold login and logout scripts; it applies to every workstation or to system groups, a group's coming first.
- **The per-person helper,** `lintune-agent session start|stop`, run as each person by the user unit `lintune-session.service`, which the companion's package enables for every graphical session. At sign-in it adds the person's mail account to Thunderbird once, from their address and name in the directory, with no password; offers each share in the Files sidebar and mounts it where the person's keyring holds their credentials, so that a share's password never sits in a file the system holds; and runs the login scripts. At sign-out it runs the logout scripts.
- **Gated scripts:** off for an organisation until a global administrator switches them on; every revision stored with its digest and sent only once a global administrator other than its author approves it, each with a fresh second factor; withdrawn at once. A script runs as the person, in a transient unit with `NoNewPrivileges` and a time limit of five seconds to ten minutes. The new permission is `scripts.approve`, for global administrators.
- **Reports:** what the helper did, with each script's exit status and the start of its output, reaches the console through the companion's service, on the workstation's new **Sign-ins** page and the sign-in page, and each script run is in the audit record as `session_script.ran`. Proposing, approving, rejecting and withdrawing a script and the switch are audited too.
- **The new resource kind `session_policy`,** which the signing service and the agent check, from which the applier writes each person's settings, readable by root and that person alone.
- **Migration 0018**, with tables `session_profiles`, `session_profile_assignments`, `session_scripts` and `session_runs`, the column `tenants.session_scripts_enabled`, and grants for them.
- **Tests:** Go tests of the resource, of each person's file and its ownership, of the helper adding the mail account once, the shares and their removal, the scripts, which leave nothing behind, a profile Thunderbird holds open and a file meant for someone else, and of the companion's report and its bounds; PHP tests of the checks, which match the agent's, and of how profiles combine. The end-to-end test makes a profile with mail, a share and two scripts, finds that their author cannot approve them and that a second administrator can, signs bob in and out with the helper, checks Thunderbird's settings, the bookmark and both scripts' effects and reports in the console, and withdraws it all.

### Changed

- The companion's service takes requests of up to 32 KiB, and the companion call to the agent API up to 2 MiB, to carry session reports.

## 0.20.0 (2026-12-16): recording of sessions

The ninth part of phase 5 of the specification: recording of sessions on chosen groups of systems.

### Added

- **Session recording:** global administrators choose, under **Systems**, **Session recording**, the system groups whose sessions are recorded, with keystrokes or without, and whether privilege is refused while the recorder cannot be reached, confirmed with a fresh second factor. On those systems sudo sends the output of every command, and the keystrokes where chosen, to LinTune's recorder as it happens, with the system's own certificate. The record leaves the system as it is made.
- **The recorder** (`lintune-recorder`, a new package): sudo's own log server, on the loopback address, leaving out what is typed at password prompts and writing each command to the system log for the SIEM; and in front of it LinTune's gate, which takes the systems' TLS connections and admits only a client whose certificate from LinTune's authority names a system, logging which system connected and never what it sent. Each runs as its own account in a sandbox.
- **The new resource kind `session_recording`**, which the signing service and the agent check. The agent writes LinTune's sudoers file for it once visudo accepts it, and where sudo-rs provides sudo, switches to the original sudo for as long as recording is in force and back afterwards.
- **Recordings in the console:** the worker takes each finished session in without its environment and removes the recorder's copy; global administrators and auditors see the recordings by system, play each back in a terminal in the page, read its transcript and keystrokes, and download it for `sudoreplay`. Viewing and downloading are recorded in the audit log, as `recording.viewed` and `recording.downloaded`; choosing groups as `recording.enabled` and `recording.disabled`. The new permissions are `recordings.view` and `recordings.manage`.
- **Settings:** `recorder` and `recording_retention_days` in `common.php`, and `recordings_dir` in `worker.php`.
- **Migration 0017**, with tables `recording_groups` and `session_recordings`, and grants for them.
- **Tests:** Go tests of the gate, which carries a system's connection and turns away a client with no certificate, one naming no system and one from another authority; of the resource and of the sudoers file, the switch from sudo-rs and back, visudo's refusal and withdrawal; PHP tests of the policy, the archive, the player's data, the transcript and taking sessions in, including names two systems share. The end-to-end test runs the recorder, records a group, runs a command through sudo and finds it played back in the console without its environment, checks that strict recording refuses privilege while the recorder is down, and withdraws it.

## 0.19.0 (2026-12-15): attended support at a person's desktop

The eighth part of phase 5 of the specification: attended remote support at a workstation's desktop, which the person allows through the desktop companion.

### Added

- **Desktop sessions:** on a workstation's remote support page an administrator may open a session for one person's screen, choosing them from those who may sign in there, for up to two hours, with a fresh second factor. The grant names the person's account; the signing service and the agent accept the new kind `desktop` only with an account and within two hours.
- **The person's consent:** the agent's tunnel leaves the ask with the person's companion and goes to the relay only once they allow it. The companion asks, naming the administrator and the reason, and on their word switches GNOME Remote Desktop on for their own session, view-only, with a certificate and credentials made for that session alone. A banner in the companion's window shows with whom the screen is shared and until when; from it the person may let the administrator take control, which they agree to separately, or end the session. However the session ends, the companion switches sharing off and clears the credentials.
- **Connecting:** once the person allows it, the console shows the administrator who opened the session the user name, password and certificate fingerprint to use, and only them. `lintune support forward` listens on a loopback address for one connection from any remote desktop client and carries it through the relay.
- **At the terminal:** `lintune-companion --support`, `--refuse-support` and `--end-support`.
- **Migration 0016**, which adds to `support_sessions` the kind `desktop`, the person's account, their answer (`asking`, `view`, `control` or `refused`) and the session's connection details. The password is held sealed to a key only the console can derive, and forgotten when the session closes. New audit actions: `support.allowed`, `support.control_allowed` and `support.refused`.
- **Tests:** Go tests of the service's handling of asks and answers and of the tunnel's wait for consent; PHP tests of the version gate and the sealing of credentials; Python tests of sharing through stand-ins for grdctl and openssl, and of the companion's watch over sessions. The end-to-end test opens desktop sessions for bob, answers them as his companion does, carries a client's connection through the relay to a stand-in for the remote desktop service, and checks control, ending by the person, refusal, and that the password is forgotten.

### Changed

- The companion recommends `gnome-remote-desktop` and `openssl`.

## 0.18.0 (2026-12-15): help and security keys from the desktop companion

The seventh part of phase 5 of the specification: the companion's requests for help, and its enrolment of security keys.

### Added

- **Requests for help:** people ask from the companion's new Help tab, choosing a topic and saying what they need, and read the answer there; the companion tells them when it comes. The console's new **Help requests** page lists them, with the person and the computer, and administrators answer or close them; global, systems and user administrators hold the new `help.answer` permission. An open request raises the alert `help.requested`, cleared once it is answered or closed.
- **Security keys enrolled from the companion:** the companion runs `pamu2fcfg` with the person's key and shows a code, which the person types in the portal within two hours to confirm the key; only then is it added to their sign-in credentials. Five wrong codes, or the person setting it aside, raise the alert `security_key.enrolment_rejected`.
- **At the terminal:** `lintune-companion --ask-help TOPIC`, `--requests` and `--enrol-key`.
- **Migration 0015**, with tables `help_requests` and `u2f_enrolments`, and grants for them. The setting `portal_url` gives the portal's address for the companion to show.
- **Tests:** Go tests of the service's checks of requests for help and credentials; PHP tests of the server's checks, the console's answers and what each person is sent; Python tests of the app's new parts. The end-to-end test asks for help on the computer, answers in the console and reads the answer on the computer, enrols a key and confirms it in the portal with the code until it reaches the computer's sign-in, refuses a wrong code and a credential made for someone else, and sets aside a key not enrolled by its person.

### Changed

- The companion's service takes requests of up to 16 KiB, so that a message and a credential fit, and the fetcher syncs every five minutes while someone waits for an answer or a key's confirmation.
- The companion redraws a page only when what it shows has changed, so that a restart time half chosen is not lost when the computer checks in.

## 0.17.0 (2026-12-14): the desktop companion

The sixth part of phase 5 of the specification: the first part of the desktop companion.

### Added

- **The desktop companion** (`lintune-companion`, a package of its own for workstations): an application in the system tray, in Python with GTK 4 and libadwaita, that shows that the computer is managed and healthy, says when a restart is needed and lets the person choose the moment within the limit, and lists the applications offered to them on that computer to install or remove without an administrator. It tells the person when a restart becomes needed and shortly before the time they chose, and has light, dark and VT100 styles. The same answers are available in a terminal with `lintune-companion --status`, `--apps`, `--install`, `--remove` and `--restart`.
- **The companion's service** (`lintune-agent companion`), started on demand by `lintune-companion.socket`, running as its own account with no network. It learns who asks from the kernel, answers people only about themselves, and keeps the requests for the fetcher and the chosen restart time for the applier.
- **Restart choices:** the applier publishes the restart a computer needs to `/var/lib/lintune/status/restart.json`, and restarts a workstation at the time a person chose if it falls before the restart is due. `lintune status` shows a pending restart.
- **`POST /agent/v1/companion`:** the server honours people's requests only for a person with an account on that computer who is offered the application there, audits them as `companion.app_installed` and `companion.app_removed`, and returns what each person on the computer is offered.
- **Tests:** Go tests of the service, over a real socket, and of restarts at the chosen time; PHP tests of the server's refusals and offers; Python tests of the application's parts that need no display, in a CI job of their own that also loads it with GTK. The end-to-end test installs the package, asks the service as a person and as root, has the fetcher bring the offers, installs and removes an application at the person's request, checks that a request the person could not have made is refused, and chooses a restart time within and beyond the limit.

### Changed

- The catalogue and the package rules accept `lintune-companion`, alone of LinTune's packages, so that the companion is deployed by policy like any application; it comes from LinTune's own repository, is updated with the agent, and takes no repository, version or hold of its own.
- `Applications::choose` records which route a choice came by, so the portal's are still audited as `portal.app_installed` and `portal.app_removed`.
- The fetcher's unit may write `/var/lib/lintune/companion-in` and read `/var/lib/lintune/companion` where the companion is installed.

## 0.16.0 (2026-12-14): printers

The fifth part of phase 5 of the specification.

### Added

- **Print queues** (the `printers` resource): up to fifty queues and a default, checked by the signing service and the agent. The agent keeps them in CUPS with `lpadmin` over the scheduler's local socket, never shared, changing and removing only the queues it made, taking away a half-made queue when CUPS refuses one, and checking them every five minutes between manifests.
- **Printers in the console:** a printer is defined once and offered to every system, a group or one system, with the nearest default winning. Each system has a page of its queues and what its agent last reported of each. Changes are in the audit record as `printer.created`, `printer.changed`, `printer.deleted`, `printer.assigned` and `printer.unassigned`.
- **Two settings:** `printing.discovered_printers`, which stops cups-browsed adding printers it finds on the network, and `desktop.nextcloud_server`, which starts the Nextcloud sync client at login with the organisation's server.
- **Tests:** Go tests of the resource's rules and of the agent against a stand-in for CUPS; a PHP test of the console's rules and of how the default is chosen. The end-to-end test makes a queue in a real CUPS, has CUPS refuse a driverless printer it cannot reach, leaves a queue added by hand alone, moves a printer and deletes them, and applies and withdraws the two settings.

### Changed

- The status page now places the toolkit pipeline in phase 6, as the specification does, and says that network shares arrive with the desktop companion.

## 0.15.0 (2026-12-14): roles and standard tooling

The fourth part of phase 5 of the specification.

### Added

- **The role catalogue** (`core/catalogue/roles.json`): the office workstation, the penetration testing and SOC workstations that build on it, the key issuing station and the cracking server. Each names its tooling need by need, with the source of every tool (Ubuntu main, universe or restricted, the Snap Store, a publisher's repository, the toolkit pipeline, a licensed product, the browser, or a later part of LinTune). Each also names the office profile for the desktop, browsers, mail and office suite, its standards and the user groups that may log in. Every archive package is checked against Ubuntu 26.04's indexes.
- **Roles in the console:** each role and what adopting it would do here, tool by tool. Adoption is confirmed with a fresh second factor, and makes the group, admits universe packages by name, adds and requires applications, makes and assigns the profile, assigns standards in audit mode and grants login. It adds only what is missing, so it can be repeated once a publisher's repository is added. It is recorded in the audit record as `role.adopted`.
- **Tests:** a Go test and a PHP test hold the role catalogue to the settings and standards catalogues and to the console's rules. The end-to-end test adopts the office and penetration testing roles.

## 0.14.0 (2026-12-13): desktop settings, and typed policy for the browsers, mail client and office suite

The third part of phase 5 of the specification.

### Added

- **Desktop settings** in the catalogue: the favourite applications, wallpaper, fonts, keyboard layouts, suspend on mains and battery, the power button, extensions people install, the login screen's list of people and its logo, the default applications, the applications that start at login, and the system's locale and keyboard. Security settings are always locked in dconf. Preferences are locked only when `desktop.lock_preferences` is on. The login screen's settings go to GDM's own database.
- **Typed policy for Firefox, Chromium and Google Chrome:** the home page, the password manager, telemetry, secure DNS, certificate authorities for Firefox, and allowed and required extensions, with all others refused.
- **Typed policy for Thunderbird:** remote content, telemetry, the password manager and add-ons.
- **Typed policy for LibreOffice:** macros, macro security, trusted locations, the updating of links, remote content, the removal of personal information and the default file format. It is written as a configuration layer with every value final.
- **Ownership records for JSON and XML files.** The agent records what it wrote to files whose format has no room for its header, and removes or replaces them only while they are as it wrote them. A file that was there first is kept and put back. A file that did not exist is remembered as absent.
- **Application configuration defers to typed settings.** It refuses items for a file that typed settings manage, saying why.

### Changed

- The catalogue grows from 107 settings to 147, in four new domains: language and keyboard, web browsers, mail client and office suite.
- A catalogue entry may name `since`, the first agent version that knows it; the server holds such settings back from older agents.
- Folders the agent creates for configuration are readable by everyone, whatever the applier's umask. The compiled dconf databases are made readable after each update.

## 0.13.0 (2026-12-13): remote support at the command line, through the relay

The second part of phase 5 of the specification.

### Added

- **The support relay** (`lintune-relay`, its own package and account). It joins a system's outbound connection to a sysadmin's for a session the signing service has granted, once, and copies bytes between them. It holds the roots, the transport authority's certificate and its TLS key, and nothing that can open a session.
- **Support grants** (`lintune.support.v1`), signed by the signing service on `POST /v1/support-grant` and logged. A grant names the system, the session, the relay and the SHA-256 of a token for each side, and lasts at most eight hours.
- **In the agent:** the fetcher takes up granted sessions, verifies each grant and starts `lintune-agent support-tunnel`. The tunnel connects to the relay with the system's certificate and, once joined, to the SSH server on the loopback address.
- **On workstations:** the SSH server listens on the loopback address alone. The applier starts it while a grant is in force and stops it afterwards, if it was not running.
- **`lintune support connect`**, for ssh's `ProxyCommand`.
- **In the server:** sessions opened from a system's page with a reason, whom they are for, a length of up to four hours and a fresh second factor. The code is shown once. Sessions can be ended in the console, every session is recorded on the system's page, on the remote support page and in the audit record, and the heartbeat lists sessions waiting.

### Changed

- Migration 0013 adds the support sessions.
- `common.php` takes `support_relay`.
- The packages are now five.

## 0.12.0 (2026-12-13): application configuration, with variables and secrets

The first part of phase 5 of the specification.

### Added

Application definitions, built into the signing service and the agent as `core/catalogue/applications.json`. The first cover Firefox, Chromium, Google Chrome, Apache, nginx, PHP, the MySQL server, the OpenSSH client, Docker Engine, containerd and the Wazuh agent. Each definition names how LinTune tells the application is installed, the files a profile may manage and in what form, the command that checks a change, and the units reloaded or restarted to take it up.

A signed resource, `app_config`, with three kinds of item:
- a key set in an INI, JSON, YAML, TOML or XML file, leaving the rest of the file as it was;
- a whole file;
- a file rendered from a logic-less template.

Variables for every system, a group or one system, with the system's facts. Secrets, sealed to a new tenant key held by the signing service (`lintune-rootkey secrets-init`) as they are entered, and sealed again by it, through `POST /v1/secrets/seal`, to each system's own key, which the agent makes and reports.

In the agent:
- configuration after software, so that an application is installed before it is configured;
- the definition's check after every change, and one reload or restart of the units whose files changed;
- every file put back if either fails;
- each key's previous value recorded and put back when it is withdrawn, and whole files removed;
- a check every minute that puts changes made by hand right;
- `lintune status` lists configured applications.

In the server:
- profiles with revisions and assignments;
- variables and secrets;
- each system's application configuration as resolved and as reported, with the variables a template needs and the system lacks;
- alerts for configuration that could not be applied and for changes made by hand.

### Changed

- Migration 0012 adds the application configuration tables, and `secrets_key` to systems.
- The signing service's configuration takes `secrets_key` for each tenant, and its trust response publishes `secrets_keys`.
- A manifest the signing service refuses no longer holds up the other systems' manifests: it is reported as an alert for that system, and tried again.

## 0.11.0 (2026-12-13): managed disk encryption, with recovery keys in escrow

The third part of phase 4 of the specification.

### Added

A signed resource, `disk_encryption`, and disk encryption policies assigned one to a target: TPM binding sealed to chosen PCRs, or each volume's own methods kept; which filesystems must be encrypted; and withdrawal of TPM unlocking after a number of days out of contact.

In the agent, management of LUKS2 volumes through a key slot of LinTune's own, whose key is sealed on the system with systemd-creds and is given once by `lintune disk handover` or a build's one-time passphrase. A recovery key per volume, made by systemd-cryptenroll, sealed to the tenant's escrow key and deposited; the key it replaces removed only once the server holds the new one; proof without use that it still opens the volume; a new key when it does not, or when one has been read. TPM binding with `tpm2-device=auto` in crypttab, the root volume only where dracut builds the initial filesystem. Every key slot reported with who made it, and every mounted filesystem not on encrypted storage. `lintune disk status` and `lintune disk handover`.

In the server, the volumes, key slots, recovery keys and events of every system; retrieval of a recovery key with a reason, a second administrator's approval and a one-time key, shown once and replaced afterwards; alerts for unencrypted filesystems, missing or broken recovery keys, TPM unlocking withdrawn, failures and every key released.

### Changed

- Migration 0011 adds the disk encryption tables, and `disk_rotation` to systems.
- CI installs `cryptsetup-bin` for the end-to-end test.

## 0.10.0 (2026-12-13): standard configurations and exceptions

The second part of phase 4 of the specification.

### Added

Three standard configurations, supplied ready to assign: Cyber Essentials (following the NCSC's Requirements for IT Infrastructure v3.3), Level 1 hardening and Level 2 hardening, which contains Level 1. Each is data, `core/catalogue/standards.json`, built only from the settings catalogue, in a workstation and a server variant, with the requirement each setting serves, what applying it would affect where that is known, and the requirements assessed elsewhere or by hand. The Go and PHP tests hold every value to the catalogue, and Level 2 to being no laxer than Level 1. Level 1 and Level 2 are written independently and carry no benchmark's recommendation numbers.

Assignment to a system, a group or every system, always in audit mode first, each system receiving the variant for its class. Between two standards the stricter value stands whatever their scope; a standard and a profile meet in the ordinary resolution. Variables within each standard's ranges. Versions pinned to the assignment, with a newer version offered beside the old and its differences shown.

The readiness view: by requirement and by system, what is met, what would change, what each change would affect, what waits for an agent, what is excepted and what does not apply, and for Cyber Essentials the fixes rated critical or high outstanding beyond fourteen days. Enforcement from there as a second step.

Exceptions to one setting of a standard for one system or group, with a reason, an owner of the risk and an expiry within a year, in force only once a second administrator approves them; notice to the owner by mail and alert a week before the end, and the setting enforced again when it ends. Exceptions in force are shown in the readiness view and in each system's effective configuration.

### Changed

- Migration 0010 adds `standard_assignments` and `config_exceptions`; the worker may now queue mail.

## 0.9.0 (2026-12-13): operating system configuration

The first part of phase 4 of the specification.

### Added

The settings catalogue: 107 settings across the kernel and its modules, the SSH server, accounts and authentication, sudo, time, name resolution, the host firewall, logging and audit rules, core dumps, filesystems, automatic updates, services, banners and the desktop session, with AppArmor and Secure Boot checked. It is data, `core/catalogue/settings.json`, from which the console builds its forms and against which the signing service and each agent check every value.

Profiles, in revisions that are never changed; reverting to an earlier revision as a new one. Assignment to a system, a group or every system in enforce or audit mode, resolved by precedence and, between equals, by the stricter value.

A new signed resource, `os_settings`, and twenty providers in the agent that write drop-ins or delimited blocks and leave the distribution's files as shipped, check each change with the subsystem's own validator, and reverse it if it fails. The connectivity guard: firewall, SSH and name-resolution changes are provisional until the system checks in again, and reversed if it cannot. Drift: LinTune's files are checked every thirty seconds and everything else every fifteen minutes; in enforce mode changes made by hand are put right, and in either mode reported.

LinTune's own nftables table, loaded at start by `lintune-firewall.service`, in which every rule that opens a port carries its reason.

Simulation of a proposed revision or assignment against what every agent last reported; the effective configuration of each system; alerts for settings that could not be applied, changes made by hand, and changes reversed by the guard.

### Changed

- The agent package recommends `nftables`, `needrestart` and `fwupd`.
- A new permission, `config.manage`, held by the global and systems administrators.

## 0.8.0 (2026-12-12): advisory data, vulnerabilities, end of support, firmware and staged rollout

The third and last part of phase 3 of the specification.

### Added

Advisory data held on the server: Ubuntu's advisories in OSV form, with Ubuntu's severity, the first fixed version in each release, whether that fix is free or only under subscription, and the security notice that published it; CISA's catalogue of vulnerabilities known to be exploited; EPSS; and end-of-support dates. `lintune-advisories`, on a timer four times a day, imports only what changed, and accepts local files for an installation without internet access.

Vulnerability management: every system matched continuously against the advisory data, by source package, and for the kernel by the running kernel, so that a fix counts once the fixed code runs. A vulnerability page in order of attention (known exploitation, then severe flaws in software listening on the network, then the rest), any CVE looked up to see which systems it affects, each system's flaws, the time allowed for each severity, and the time from a fix's publication to its running.

Alerts for fixes outstanding beyond the time allowed, for a new advisory of high severity or newly known to be exploited (with the number of systems it affects), for support ending within ninety days or ended, and for a halted rollout.

End-of-support tracking for Ubuntu releases and for Node.js, PHP, Python, PostgreSQL, MySQL, MariaDB and Ruby from outside the archive; packages from universe and multiverse counted apart.

Firmware updates through fwupd in the patching window, the Secure Boot revocation list included, and the firmware inventory. A restart brought forward when the running kernel has a critical or exploited flaw that the installed kernel fixes.

The inventory of what the package database does not show: source packages, the services listening on the network and the packages behind them, and software installed by other means (language packages, snaps, Flatpaks, container images, programs under `/opt` and `/usr/local`).

Staged rollout of required applications: pilot systems first, then the rest in their maintenance windows once the pilots have it; halted when a pilot fails; released or halted by hand.

### Changed

- The patch policy gains `firmware` and `reboot_urgent`, sent only to agents of 0.8.0 or later.
- The server package depends on `xz-utils` and installs `lintune-advisories.timer`.

## 0.7.0 (2026-12-12): daily patching, rings, the health gate and restarts

The second part of phase 3 of the specification.

### Added

Patching policies, assigned to a system, a group or every system: the ring (pilot or broad), the maintenance window in UTC, the day for other updates, whether to restart services, and the restart limits for workstations and servers.

Daily snapshots of the Ubuntu archive, from Ubuntu's own snapshot service, carried to each system in its signed manifest as a new resource, `patch_policy`. Pilot systems install the newest snapshot; the health gate promotes it once they have run it healthily, or halts it, with an alert, when too many did not report, failed, or had a service fail; broad systems install only promoted snapshots. A person can promote or halt any snapshot, confirming with their second factor.

The agent's patching: in the window, or shortly after a missed window on a workstation, it completes interrupted transactions, refuses a nearly full disk, installs the security updates (and the LinTune repository's) from the snapshot, and other updates on their day; it sets snaps to refresh in the window; it restarts services still running replaced code, never LinTune's own or the session's; and it reports every run.

Restart debt: a restart is due a set number of days after it was first needed. A server restarts in its window; a workstation's users are told each day, and it restarts at once if nobody is signed in, or after a warning.

The expedited lane: named packages, a scope and a reason, approved by a second administrator, applied at the next check-in from a snapshot taken at approval.

Alerts for a halted snapshot, a system failing to patch two days running, and an overdue restart. A patching page for the estate, and one for each system's runs.

### Changed

- The agent's one-shot fetcher also sends patching reports.
- Patching is sent only to agents of 0.7.0 or later.

## 0.6.0 (2026-12-12): applications, repositories and the assignment model

The first part of phase 3 of the specification.

### Added

The application catalogue: each application's name, publisher, and the Debian package or snap that provides it, with its repository, a version to pin, a hold, or a channel and confinement.

The assignment model, which later phases use for configuration too: an application is assigned to one system, a system group or every system, as required, available or prohibited, optionally excluding groups and optionally in audit mode. One to a system outranks one to a group, which outranks one to every system; between groups the higher priority wins; an exclusion always wins; between equals the more restrictive intent wins. Each system's effective applications show the winning assignment, what it overrode and what the agent reported.

Repositories, each with a signing key trusted for it alone and a priority, given to a system only while an application it receives comes from it, and withdrawn afterwards.

Self-service installation of available applications from the portal, without administrative rights.

The component policy: in strict mode only packages from main and restricted, with named exceptions and packages from LinTune's repositories. Inventory records each installed package's component, and the console shows the estate by component.

Four resource kinds, `component_policy`, `apt_repository`, `package` and `snap`, with strict rules: plain HTTPS repositories that cannot take over the Ubuntu archive or force downgrades, keys that are version 4 OpenPGP public keys and nothing else, protected packages that are never removed, and no policy over LinTune's own packages.

The agent applies software through a short-lived systemd unit with network access, since the applier has none, checking every resource again; it simulates every removal and refuses one that would take a protected, Essential or required package with it.

The signing service's allow-lists, `repository_keys` and `classic_snaps`, set by its operator and published in its trust response.

### Changed

- The server sends software only to agents of 0.6.0 or later, which understand it.
- Groups carry a priority.
- The portal may name the systems it asks to update.

## 0.5.0 (2026-12-12): security keys, workstation sign-in and the break-glass account

The second part of phase 2 of the specification, with the break-glass escrow that the specification places in phase 7 brought forward.

### Added

YubiKeys, issued and tracked:
- an issuing station in the console, at which each key proves it is genuine by a WebAuthn attestation that must chain to a root the operator pins;
- a register of keys with serial number, model, firmware, holder and state, and the tenant's lowest acceptable firmware (5.7.0 unless changed);
- the Yubico advisories YSA-2024-03 (EUCLEAK) and YSA-2024-02, checked against each key's model and firmware, with an alert naming the keys to replace;
- the one-time password slot programmed at issue, its secret sealed to the portal so that only the portal can check the codes;
- a lost key withdraws, at once, everything it held: workstation sign-in credentials, WebAuthn registrations and the SSH keys it held.

Security keys at sign-in:
- on workstations, a touch of the person's key after the password at the login screen, the screen lock, `su`, sudo and polkit, by `pam_u2f` through one shared PAM stack, with credentials people enrol in the portal;
- a tenant-wide switch that makes a key required for everyone, once keys are issued;
- a bypass for one person on one workstation, for at most a day, approved by a second global administrator and ended by itself;
- administrative accounts refused at the graphical login, and `passwd` referring people to the portal;
- WebAuthn sign-in to the console and the portal; for a console administrator a key replaces the authenticator app, which is then refused, and confirms sensitive actions with a touch;
- YubiKey one-time passwords as a second factor in the portal, each accepted once and in order.

The break-glass account, `breakglass`, ID 19999, on every system: its password is made on the system and sealed to the tenant's escrow key, held only by the signing service (`lintune-rootkey escrow-init`). Retrieval needs a reason and a second global administrator; the signing service re-seals the password for the administrator who asked, who sees it once. Each retrieval is a critical alert, and the password is changed some hours afterwards and whenever the account is used.

Fixed terms and leases: an end date for a person, which ends their administrative account too, and a lease per system group, which makes accounts stop working on a system out of contact for longer than the lease, renewed at every check-in.

SSH keys withdrawn centrally are listed on every system as revoked, so that an unexpired certificate for one is refused.

Second approvals for clearing an administrative account's forgotten password and for re-enrolling a person who has already enrolled.

`lintune-admin otp-keypair` makes the key pair that the console and the portal share for one-time passwords.

### Changed

- The signing service and the agent accept two further resource kinds, `login_policy` and `breakglass`, and two further fields, an account's `lease_days` and the SSH policy's `revoked_keys`, each under strict rules.
- The signing service publishes each tenant's escrow public key and re-seals deposits on request from the worker, writing each to its log.
- Changing an administrative account's password in the portal needs its current password once one is set.
- `lintune-admin reset-mfa` also withdraws an administrator's security keys.
- Changing a system's class signs a new manifest for it.
- Workstations need `libpam-u2f` and `pamu2fcfg`; the agent refuses the sign-in policy, and says why, where `pam_u2f` is missing.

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
