# Status

LinTune is under construction and is not ready for production use. This page says exactly what exists, so that nobody relies on something that has not been built. It is updated with every change that alters what LinTune can do. It describes version 0.21.0 as of 16 December 2026 (UTC), measured against the delivery phases in the design specification, version 0.9.

## What works today

**Installation.** LinTune is built as five Debian packages: `lintune-agent`, `lintune-server`, `lintune-signer`, `lintune-relay` and `lintune-keytools`. The build is reproducible: the same commit gives byte-identical packages wherever it is built, and the end-to-end test checks this every time. The packages are published as an apt repository signed with an OpenPGP key, which the LinTune server serves to agents.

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

**Security keys.** YubiKeys are issued at an issuing station in the console. The key itself proves it is genuine: its WebAuthn attestation must chain to an attestation root the operator has pinned (Yubico's, in practice), and a key that cannot prove this is not issued. LinTune records each key's serial number, model and firmware, refuses firmware below the tenant's minimum (5.7.0 unless changed), and shows the key's exposure to the Yubico advisories it knows of, since firmware cannot be updated. Optionally the key's one-time password slot is programmed at issue; the secret is sealed to the portal and kept nowhere the console can read it. A key's register shows each key's holder and state (in stock, issued, lost, returned or destroyed). When a key is reported lost, by its holder in the portal or by an administrator, everything it held is withdrawn at once: its sign-in credentials for workstations, its WebAuthn registrations and the SSH keys it held, which servers then refuse by name.

**Second factors at sign-in.** On workstations, every sign-in asks for a touch of the person's security key after their password: at the login screen, at the screen lock, for `su`, for sudo and for polkit. The agent configures `pam_u2f` through one shared PAM stack that leaves root, system accounts and the break-glass account alone. People enrol their key for this in the portal, and an administrative account uses its person's keys. During rollout, those with no key enrolled sign in with their password alone; the tenant turns on the requirement for everyone once keys are issued. A person who has left their key at home may be given up to twenty-four hours without it on one workstation, which a second global administrator approves and which ends by itself. Administrative accounts cannot start a graphical session, and `passwd` refers people to the portal. Servers keep SSH certificates for security keys, since a key cannot be touched across SSH.

Console administrators and portal users may register security keys by WebAuthn and sign in with them. For an administrator, a key replaces the authenticator app entirely: once a key is registered, authenticator codes are no longer accepted, so a phished code is of no use, and sensitive actions in the console are confirmed with a touch of the key. People may also sign in to the portal with the one-time password their YubiKey types.

**The break-glass account.** Built ahead of phase 7, where the specification places break-glass escrow. Every managed system has an account, `breakglass`, ID 19999, outside the ranges people use, with sudo of its own, for repairs when nothing else works. Its password is made on the system, never leaves it unsealed, and is sealed to the tenant's escrow key, which only the signing service holds. An administrator asks for it with a reason; a second global administrator approves; the signing service re-seals it to a key made for that one request; and the console shows it once, to the administrator who asked. Each retrieval is a critical alert. The password is changed a few hours after it is collected, four unless changed, and as soon as the account is used.

**Fixed terms and leases.** A person may be given an end date, after which their accounts, the administrative one included, stop working on every system, even one that has lost contact. A system group may carry a lease: its systems' accounts stop working that many days after the system last checked in, so that a lost laptop does not keep working accounts for ever. The agent renews the lease at each check-in.

**Applications.** A catalogue describes each application: its name and publisher, and the Debian package or snap that provides it, with the repository it comes from, a version to pin and whether to hold it. An assignment gives an application to one system, a system group or every system, as required (installed and kept installed), available (offered to people in the self-service portal) or prohibited (removed and kept away), and may exclude groups. Where assignments disagree, one to the system outranks one to a group, which outranks one to every system; between groups the higher priority wins; an exclusion always wins; and between equals the more restrictive intent wins. Any assignment can be made in audit mode first, in which systems report what they would change and change nothing. Each system's page shows its effective applications: what each one asks for, which assignment decided it, what it overrode, and what the agent last reported.

**Repositories.** Besides the Ubuntu archive and the Snap Store, systems take software only from repositories LinTune configures, each with a signing key trusted for it alone and a priority. A system is given a repository only while an application it receives comes from it, and LinTune removes the repositories it configured once they are no longer needed. The signing service signs a repository only if its operator has named the repository's key, so the set of places software comes from is decided where the web application cannot change it.

**Self-service installation.** People see in the portal the applications available to them on each workstation where they have an account, and install or remove them there without administrative rights. A choice reaches the workstation at its next check-in.

**The component policy.** Each installed package is recorded with where it came from: main, restricted, universe or multiverse of the Ubuntu archive, another repository, or nowhere a repository still offers. In strict mode LinTune installs packages from main and restricted only, besides those approved by name and those from repositories it configures, and the console shows how much of the estate comes from each component.

**Daily patching.** Every managed system under a patching policy looks for and applies security updates every day, in its maintenance window, without a fresh approval for each fix. Each day LinTune takes a snapshot of the Ubuntu archive, using Ubuntu's own snapshot service, which needs no subscription. Systems under a pilot policy install it first; a health gate then promotes it if they came through it healthy (they reported the run, it succeeded, and no service failed during it), and systems under a broad policy install only promoted snapshots. A snapshot that fails the gate is halted and raises an alert, and a person can promote or halt any snapshot. The snapshot is carried in each system's signed manifest. Other updates are taken weekly, on a chosen day, or daily; packages from the LinTune repository, the agent included, go with the security updates; snaps refresh in the same window. A workstation that was off during its window patches shortly after it next starts. Before each run the agent completes an interrupted package transaction and refuses to run on a nearly full disk, and it records held packages. A system that fails to patch on two consecutive days raises an alert.

**Restarts and restart debt.** After each run the agent restarts the services still running replaced code, where the policy says so, and reports those it left and whether a restart is needed. A restart is due a set number of days after it was first needed, three for workstations and seven for servers unless changed. A server then restarts in its next window; a workstation's users are told each day until then, and it restarts at once if nobody is signed in, or after a quarter of an hour's warning. An overdue restart raises an alert. Each system's patching page shows every run: what was updated, what was restarted, what is still waiting.

**The expedited lane.** A fix that cannot wait is named, with its scope (a system, a group or every system) and a reason, approved by a second administrator, and applied at each system's next check-in, outside the rings and the window, from a snapshot taken at approval.

**Firmware.** Under a patching policy that allows it, which new policies do, the agent applies the firmware updates fwupd offers in the same window as the software updates, the Secure Boot revocation list included. Updates that take effect at the next start leave a restart pending, which the restart policy then brings about. Each system's firmware, and any update on offer, appears on its vulnerabilities page.

**Advisory data.** The server keeps its own copy of the advisories it matches against, so that matching reveals nothing about the estate to anyone. It holds Ubuntu's own advisories in OSV form, which Canonical publishes daily: the CVE tracker, with Ubuntu's severity rating, the first fixed version in each release, and whether that fix is free or only under a subscription, and the security notices, which date each fix. It joins CISA's catalogue of vulnerabilities known to be exploited, the EPSS estimate of how likely each is to be exploited, and published end-of-support dates. `lintune-advisories` fetches and imports them four times a day, taking from the Ubuntu archive only what changed since the last import; the first import of the full archive takes a few minutes. An installation without internet access is given the same files by hand.

**Vulnerability management.** Every system's inventory is matched against the advisory data continuously, on the server, a few systems a minute, whenever a system's inventory or the data changes. A flaw is matched against the source package of what is installed and, for the kernel, of what is running, so that a kernel fix counts only once the fixed kernel runs. Each flaw is shown with its severity in the reports' colours, whether it is known to be exploited, its EPSS estimate, whether a fix exists and whether it is free, how long the fix has been outstanding, and whether the affected software is merely installed or is listening on the network. The order of attention follows: known exploitation first, then severe flaws in software that listens, then the rest. Any CVE can be looked up to see at once which systems it affects. A flaw whose fix exists only under a subscription has a status of its own, so that it is neither hidden nor mistaken for one with no fix. Each tenant sets the time allowed to apply a fix for each severity, at most fourteen days for critical and high, which Cyber Essentials requires; a system with fixes outstanding beyond it raises an alert. The time from a fix's publication to the fixed code running is measured for every resolved flaw. A new advisory of high or critical severity, or one newly known to be exploited, is announced with the number of systems it affects.

**Restarts brought forward.** When a restart is pending and the running kernel has a critical flaw, or one known to be exploited, that the installed kernel fixes, the restart is due at once: a server takes it in its next window, a workstation as soon as it can.

**End of support.** LinTune tracks the end of support of each Ubuntu release, and of widely used software from other repositories or installed by hand (Node.js, PHP, Python, PostgreSQL, MySQL, MariaDB and Ruby), and raises an alert ninety days ahead, and again when support has ended. Software from the archive's main and restricted components is supported for the life of its release; packages from universe and multiverse are counted apart, as maintained by the community.

**Software outside the package manager.** The agent finds what the package database does not record: Python, Node.js, Ruby and PHP packages installed system-wide, snaps, Flatpaks, container images held by Docker or Podman, and programs placed by hand under `/opt` and `/usr/local`, which are listed as unidentified. It traces each service listening on the network to the program and package behind it. All of it appears on each system's vulnerabilities page.

**Staged rollout of applications.** A required application may be assigned with a staged rollout. Systems patching under a pilot policy receive it at once; once every pilot system it reaches has it installed, it is released, and the rest install it in their maintenance windows. A pilot that fails to install it halts the rollout and raises an alert; after a day the share of pilots that have it decides. A new version goes through the rollout again. An administrator can release or halt a rollout by hand.

**Operating system configuration.** Settings are chosen from a catalogue of 147, across the kernel and its modules, the SSH server, accounts and authentication (password age and quality, lockout after failed sign-ins), sudo, time and the time zone, name resolution, the host firewall, the journal and audit rules, core dumps, filesystems, automatic updates, services, banners, the desktop session, the system's language and keyboard, the web browsers, the mail client, the office suite, and two settings checked but not set (AppArmor and Secure Boot). The catalogue is data: the console builds its forms from it, and the signing service and each agent check every value against it, so that a value outside a setting's type and range is never signed or applied, and no setting can carry a second line into a configuration file.

Settings are gathered into profiles, kept in revisions that are never changed. Saving makes a new revision, which reaches the systems the profile is assigned to at their next check-in; reverting makes a new revision with an earlier one's settings, so that history is kept. Profiles are assigned to a system, a group or every system, in enforce or audit mode, and resolved like everything else: system before group before tenant, a group's priority, an exclusion always winning, and between equals the stricter value, as the catalogue defines it.

On each system the agent writes a drop-in with a LinTune name in the directory the subsystem reads (`sysctl.d`, `modprobe.d`, `sshd_config.d`, `journald.conf.d`, `resolved.conf.d`, `pwquality.conf.d`, `sudoers.d`, `apt.conf.d`, `limits.d`, the dconf database), or a delimited block where there is no such directory (`login.defs`, `faillock.conf`, `fstab`), and leaves the distribution's own files as shipped. Each change is checked with the subsystem's own validator where there is one (`sshd -t`, `visudo`, `nft -c`, `findmnt --verify`) and reversed if the check or the activation fails, without stopping the other settings. A change to the firewall, the SSH server or name resolution is provisional: it is kept once the system has checked in with the server again, and reversed after ten minutes if it cannot. Settings withdrawn are taken out, and a distribution file LinTune had replaced, such as a banner, is put back.

In audit mode the agent reads each setting and reports how it differs, and changes nothing. In enforce mode it checks the files it wrote every thirty seconds and everything else every fifteen minutes, so that a change made by hand is found, put right, and reported, and alerts are raised for it, for a change reversed by the guard, and for a setting that could not be applied.

**Standard configurations.** Three are supplied ready to assign: Cyber Essentials, following the NCSC's Requirements for IT Infrastructure version 3.3; Level 1 hardening, a practical baseline; and Level 2 hardening, which contains Level 1 and adds settings that remove function some estates rely on. Each is data (`core/catalogue/standards.json`), built only from the settings catalogue, in a workstation and a server variant, and every setting carries the requirement it serves and, where it is known, what applying it would affect. Requirements that no setting can meet, such as boundary firewalls or a supported operating system, are listed with how they are evidenced or that they are assessed by hand. Level 1 and Level 2 are written independently: they carry no benchmark's recommendation numbers and claim no certification.

A standard is assigned to a system, a group or every system, always in audit mode first, and each system receives the variant for its class. Its readiness view shows, by requirement and by system, what is already met, what would change and what each change would affect, with what is waiting for an agent's report, what is excepted and what does not apply; for Cyber Essentials it also counts, on each system, the fixes rated critical or high outstanding for more than fourteen days. Enforcement is a deliberate second step taken from that view. Values an organisation may reasonably vary, such as the idle time before a screen locks, are variables, with the standard's value as the default and its range enforced. An assignment keeps the version it was made with; a newer version is offered beside it with the differences shown, and never applied silently.

A standard and a profile meet in the ordinary resolution: system before group before tenant, and between equals the stricter value. Between two standards the stricter value stands whatever their scope, so that assigning Cyber Essentials to a group cannot weaken Level 1 assigned to every system. A profile can still set a less strict value at a narrower scope; the readiness view then marks the setting as overridden, and not met.

**Disk encryption.** LinTune manages LUKS2 volumes. For each volume it manages it holds a key slot of its own, marked with a token, whose key is sealed on the system with systemd-creds (to the TPM where there is one) and never leaves it. It is given that way in once: by `sudo lintune disk handover`, at the machine, with a passphrase or key that opens the volume now, or by a one-time passphrase that a build leaves for it. The passphrase is not kept, and its key slot is left in place.

With its own key, the agent keeps a recovery key for every managed volume in a key slot of its own, generated on the system by systemd-cryptenroll, sealed to the tenant's escrow key and deposited with the server, which cannot open it. When the server confirms the deposit, any recovery key it replaces is removed, so a volume is never left without a key in escrow. The agent proves the escrowed key still opens the volume without using it, by finding its key slot unchanged, and makes a new one if the slot has been removed or replaced. Reading a recovery key works as reading a break-glass password does: a reason, a second global administrator's approval with a fresh second factor, the signing service sealing it again to a one-time key, and the key shown once to the administrator who asked. The system replaces it a few hours later.

A disk encryption policy, assigned one to a target like a patching policy, says how volumes unlock at boot: bound to the TPM and sealed to the PCRs given (7, the Secure Boot state, by default), or left as each volume is set up now. A volume bound to the TPM has `tpm2-device=auto` added to its line in `/etc/crypttab`. The root volume is bound only where the initial filesystem is built by dracut, as on Ubuntu 26.04, which is then rebuilt; on 24.04, whose initramfs-tools cannot use the TPM, the root volume is reported as not unlockable by the TPM at boot and is not bound. The policy can withdraw TPM unlocking from a system that has not checked in for a set number of days, so that a machine kept offline needs its recovery key to start; it is bound again when the system checks in. The policy also says which mounted filesystems must be encrypted: all, the root, or none.

Each system's disks page shows every volume, its key slots and who made each one, its recovery key and when it was last proved, its TPM binding, the filesystems not on encrypted storage, and what the agent did. Alerts are raised for filesystems that policy says must be encrypted and are not, for volumes awaiting handover or without a recovery key in escrow, for a recovery key that stopped working, for TPM unlocking withdrawn, for a volume that could not be managed, and for every recovery key released.

**Roles and standard tooling.** LinTune supplies five roles, from the specification's standard builds, as examples a tenant can adopt:
- the office workstation;
- the penetration testing workstation and the SOC workstation, each of which builds on the office workstation;
- the key issuing station;
- the cracking server.

A role names everything a kind of machine needs:
- its tooling, need by need, with where each tool comes from;
- the configuration profile for the desktop, browsers, mail client and office suite, where it has one;
- its standard configurations;
- the user groups that may log in.

The role catalogue is data (`core/catalogue/roles.json`), shipped read-only with the server and checked by the tests of every build: every package against the patterns the console accepts, every setting against the settings catalogue, and every standard against those supplied. Every package from the archive was checked against Ubuntu 26.04's own indexes for the component it comes from.

The console shows each role and what adopting it would do here, tool by tool. Adoption is confirmed with a fresh second factor. It does the following:
- makes the role's system group;
- admits its universe packages by name to the component policy;
- adds its applications to the catalogue, and requires them for the group;
- makes its profile and assigns it;
- assigns its standards, in audit mode, as every standard starts;
- lets its user groups log in, where the administrator manages access.

Adoption adds only what is missing, and changes nothing an administrator has already made: an application already in the catalogue, a profile of the same name, an assignment in place. It can therefore be repeated once a publisher's repository has been added.

A tool from a publisher's own repository (Element, Metasploit, Zeek, osquery) waits until that repository is added. The role page gives its address and the location of its key, to be checked against the publisher's instructions and named by the signing service's operator, as for any repository.

Some tools are listed and not deployed, each with a note saying why:
- tools the toolkit pipeline is to build;
- products that are licensed and installed by their own installers, such as Burp Suite Professional and Nessus;
- services used in the browser;
- parts of LinTune still to come.

**Desktop settings.** The catalogue holds the settings that shape a workstation's desktop session:
- the favourite applications in the dock, the wallpaper, and the interface, document and monospace fonts;
- the keyboard layouts offered;
- suspend on mains and on battery, and the power button;
- whether shell extensions people install for themselves may run;
- whether the login screen lists the people who use the machine, and its logo;
- the default application for each type of file;
- the applications that start at login;
- the system's locale and its keyboard layout for the login screen and the console.

GNOME's settings go into the dconf system databases, the login screen's into GDM's own. Settings that protect the machine, such as the screen lock, are always locked. The desktop preferences (wallpaper, fonts, keyboard layouts, favourites and power) are where every desktop starts, and each person may change them, unless the policy locks them too.

The default applications are written to `/etc/xdg/mimeapps.list`, ahead of the distribution's list; GNOME offers no way to fix them, so a person may still choose otherwise. An application set to start at login is added from its own desktop file once it is installed. A locale must be installed before it is set, and LinTune says so rather than generate one.

**Typed policy for the browsers, mail client and office suite.** The applications through which most hostile content arrives are governed through typed settings, chosen like any other setting from the catalogue and checked against it by the signing service and the agent.

For Firefox, Chromium and Google Chrome alike, the settings cover:
- the home page;
- the browser's own password manager;
- telemetry;
- secure DNS, either off so that the system's resolver is used, or to a named resolver with no fall back;
- extensions, either only those listed or any, with lists of those people may add and those always installed.

Firefox can also be given certificate authorities to trust, taken from `/usr/local/share/ca-certificates`.

For Thunderbird the settings cover remote content in messages, telemetry, its password manager and its add-ons.

For LibreOffice they cover:
- whether macros run at all, the macro security level and the trusted locations;
- whether Writer and Calc update links when a document opens;
- content from untrusted remote locations;
- the removal of personal information when saving;
- the default file format.

Each is written to the application's own system-wide policy: `policies.json` for Firefox and Thunderbird, a managed policy file for Chromium and Chrome, and a configuration layer for LibreOffice in which every value is marked final. A person cannot change any of them from within the application. The files are written whether or not the application is installed yet, so a browser installed later is governed from its first start.

A policies file that was there before LinTune is kept aside and put back when the settings are withdrawn. LinTune removes only a file that is still as it wrote it. While typed settings manage Firefox's policies on a system, an application configuration profile for the same file reports that it must defer to them rather than undo their work.

**Application configuration.** A profile sets the configuration of one application, named by its definition in a catalogue built into LinTune. The first definitions cover Firefox, Chromium, Google Chrome, Apache, nginx, PHP, the MySQL server, the OpenSSH client, Docker Engine, containerd and the Wazuh agent. A definition says how LinTune tells the application is installed, which files a profile may manage and in what form, how a change is checked, and which units are reloaded or restarted to take it up. It is part of LinTune's code, approved as code is: a profile names a definition and its targets, never a path or a command of its own, and a file LinTune places in a directory always carries LinTune's name.

A profile is made of items of three kinds:
- a key set in a configuration file in INI, JSON, YAML, TOML or XML, leaving the rest of the file, its comments and its layout as they were;
- a whole file, as given;
- a whole file rendered from a template.

Templates are logic-less. They put in values and repeat sections, and cannot run anything, read a file or reach the network. Their values come from:
- variables defined for every system, a group or one system, resolved with the same precedence as assignments;
- the system's facts, such as its host name and main address;
- secrets.

A secret is sealed to the signing service's secrets key the moment the console receives it, and is never stored or shown in the clear. When a system needs it, the signing service seals it again to that system's own key, which the agent makes and reports, so that a secret read from one system's manifest is of no use on another. Each sealing is written to the signing log by name. Only targets that a definition marks for secrets may hold one, and those files are never readable by everyone.

Profiles are kept in revisions, and assigned to a system, a group or every system, in enforce or audit mode. Where two profiles set the same file or key, the system's own assignment wins over a group's, a group of higher priority over a lower, and a group's over every system's.

The agent configures an application only once it is installed, after software has been applied. It writes every file a change touches, runs the definition's check (`apache2ctl -t`, `nginx -t`, `mysqld --validate-config` and so on), and reloads or restarts the running units whose files changed, once. If the check or the reload fails, every file is put back and the units are told again. A key LinTune sets is recorded with the value it had, which is put back when no profile sets it any longer, and a whole file LinTune wrote is removed. The files are checked every minute, so that a change made by hand is reported and, in enforce mode, put right.

Each system's application configuration page shows every item in force, where it comes from, what it overrides and what the agent found, with the variables in force and any that a template needs and the system lacks. Alerts are raised for configuration that could not be applied and for changes made by hand.

**Printers.** A printer is defined once in the console, with its name, a description and location for the print dialogue, its address and its driver, and is offered to every system, to a group or to one system. Where it is offered, it can be made the default; the nearest default wins, so a system's own comes before its groups', and its groups' before every system's. The address is an `ipps://`, `ipp://`, `socket://` or `lpd://` address. The driver is `everywhere` for a printer that speaks IPP Everywhere, as most printers made in the last ten years do, and otherwise the model's name as `lpinfo -m` gives it, whose driver package is deployed like any other.

The agent keeps the queues in CUPS with `lpadmin`, which talks to the scheduler over its local socket, so the applier still needs no network: for a driverless printer it is the scheduler that asks the printer for its description. Queues are never shared on to the network. The agent changes and removes only the queues it made, so a printer someone added by hand, or one the desktop found, is left alone. When CUPS refuses a queue, for instance because a driverless printer cannot be reached, the refusal is reported with CUPS's own words, any half-made queue is taken away, and the queue is tried again at the next check. The agent checks its queues every five minutes between manifests and puts back one that was removed or changed. Each system has a page of the queues it is given and what its agent last reported of each.

Two settings go with printers. **Add printers found on the network** (`printing.discovered_printers`) stops cups-browsed making queues for printers it finds, so that people see only the printers their organisation offers; the distribution's configuration comes back when the setting is withdrawn. **Nextcloud server** (`desktop.nextcloud_server`) starts the Nextcloud sync client at login, told the address of the organisation's Nextcloud, so that a person signing in for the first time is taken straight to the right server.

**The desktop companion.** Workstations have a small application, `lintune-companion`, that sits in the system tray and opens a window on demand. It shows that the computer is managed and healthy, and when it last reached LinTune. When security updates need a restart, it says by when, and lets the person choose the moment that suits them: now, in an hour, at lunchtime, at the end of the day or on the next mornings, and never later than the restart is due. It tells the person once when a restart becomes needed, and again a quarter of an hour before the time they chose. It lists the applications the organisation offers that person on that computer, as the portal does, and installs or removes them on request with no administrator's rights. It has light, dark and VT100 styles, and the same questions can be asked in a terminal with `lintune-companion --status`, `--apps`, `--install`, `--remove` and `--restart`.

The application holds no privilege and never speaks to the server. It asks a service of the agent's, `lintune-agent companion`, over a local socket. The service runs as its own account with no network, started on demand by systemd and ending when idle. It learns who is asking from the kernel, not from the request, answers only people (accounts numbered from 1000) and answers each person only about themselves. It reads what the fetcher and applier publish, and writes only its own directory: the queue of requests, which the fetcher relays to the server, and the restart time chosen, which the applier reads. The server honours a request only for an active person with an account on that computer who is offered that application there, and records it in the audit as `companion.app_installed` or `companion.app_removed`. The applier restarts a workstation at the chosen time if it falls before the restart is due, and a server's restarts keep to its window whatever is chosen. The `lintune` command shows a pending restart too.

People ask for help from the companion's Help tab, choosing what it is about (something not working, software, access or passwords, a device or accessory, or something else) and saying what they need. The request reaches the console's **Help requests** page at the computer's next check-in, with the person and the computer named, and raises an alert, `help.requested`, while it waits. An administrator answers it there, and may close it; the answer reaches the person's computer at its next check-in, which comes every five minutes while anyone there waits, and the companion tells them it has come. Global, systems and user administrators may answer.

People also enrol their security key for signing in to computers from the companion: it runs `pamu2fcfg` with their key plugged in and they touch it once. The key does not count anywhere yet. The companion shows a six-character code, and the person types it in the portal, where the enrolment waits for two hours under **Signing in to your computer**; only then is the credential added and sent to every computer they use. So a key cannot be added for someone from a computer alone, even by whoever controls that computer. Five wrong codes, or the person saying they did not enrol it, set the enrolment aside and raise the alert `security_key.enrolment_rejected`. The service checks the credential's form and that it was made for the person asking; the server checks it again, and that the person has an account on that computer.

The companion is in its own package, `lintune-companion`, for workstations only; it needs Python and GTK 4 with libadwaita from Ubuntu's main archive, and shows its tray icon through the AppIndicator extension that Ubuntu's desktop enables by default.

**What people find set up when they sign in.** A session profile, on the console's **Sign-in, mail and shares** page, names the organisation's mail service and the network shares people should find, and may hold login and logout scripts. It is applied to every workstation or to system groups. For each person with an active account on a workstation it applies to, the applier writes a file of that person's settings under `/var/lib/lintune/session`, readable by root and that person alone, carrying their name and address from the directory. At sign-in, a helper running as the person, `lintune-agent session start`, started by the user unit `lintune-session.service` that the companion's package enables for every graphical session, reads that file and:
- adds the mail account to Thunderbird once, with the person's own address, name and sign-in, encrypted connections to the incoming and outgoing servers, and no password: Thunderbird asks for it the first time and keeps it, and an account the person has since changed is left as it is. Where the person has no Thunderbird profile yet, the helper makes one;
- offers each share in the Files sidebar, and mounts it at once where the person's keyring already holds their credentials for it. The first time, Files asks for them and offers to remember them, so a person's password for a share stays in their own keyring and never in a file the system holds. A share withdrawn from the profile is taken off the sidebar, and the person's own bookmarks are left alone;
- runs the login scripts, and at sign-out, `lintune-agent session stop` runs the logout scripts.

Scripts pass through the gated mechanism the specification asks for. They are off for each organisation until a global administrator switches them on, confirmed with a fresh second factor. Every revision of a script is stored, with its SHA-256, and is sent to no workstation until a global administrator other than its author approves it, also with a fresh second factor; the latest approved revision is the one in force, and a script may be withdrawn at once. The manifest, signed as ever, carries each script with its digest, which the agent checks before writing it, and again the helper before running it. A script runs as the person, in a transient unit of its own in their service manager with `NoNewPrivileges` and its time limit, from five seconds to ten minutes. What the helper did, each script's exit status and the first thousand characters of its output, the shares offered and the mail account added, goes back through the companion's service to the console, on the workstation's **Sign-ins** page and the sign-in page, and each script run is written to the audit record as `session_script.ran`. Proposing, approving, rejecting, withdrawing and the switch are audited too. Reports are kept for ninety days.

**Remote support at the command line.** No managed system listens on the network for support. An administrator opens a session from the system's page, with the reason, whom it is for, and a length of up to four hours, confirmed with a fresh second factor. The worker has the signing service sign a grant for it, naming the system, the session, the relay and the SHA-256 of two tokens. The system's agent takes the grant up at its next check-in, verifies it, and connects out to the support relay with its own certificate.

The console shows the sysadmin a code once, made of the session and the other token. The sysadmin connects with ssh, using `lintune support connect` as its proxy command. The relay checks the agent's grant against the roots and the agent's certificate against the system the grant names, checks each side's token against the grant, and joins the two connections, once. What passes is the sysadmin's own SSH connection to the system's SSH server, made with their security key and LinTune certificate and encrypted from end to end; the relay cannot read it.

The relay holds the roots, the transport authority's certificate and its own TLS key, and nothing that can open a session. It runs as its own account, in its own package, `lintune-relay`.

A session ends when either side closes, when it is ended in the console, or when its time is up. On a workstation the SSH server listens on the loopback address alone. Where it is not running, the agent starts it while a grant is in force and stops it again afterwards.

Every session is recorded on the system's page, on the remote support page and in the audit record: who opened it, on which system, for whom, why, when it was joined and ended, and how much passed.

**Attended support at a person's desktop.** On a workstation, an administrator may instead open a session for one person's screen, choosing them from those who may sign in there, for up to two hours. The workstation takes the session up as before, but its tunnel waits: the person's desktop companion shows the ask, with the administrator's name and the reason, and nothing is shared unless they allow it. If they do, the companion switches on GNOME Remote Desktop for their own session, view-only, with a certificate and credentials made for that session alone; the person may then let the administrator take control, which they agree to separately, and may end the session at any moment from the banner in the companion's window. GNOME shows its own indicator while the screen is shared.

Once the person allows it, the console shows the administrator who opened the session the user name, password and certificate fingerprint to connect with, and only them; the password is held sealed so that only the console can read it, and is forgotten when the session ends. The administrator carries any remote desktop client to the screen with `lintune support forward`, which listens on a loopback address for one connection and takes it through the relay. However the session ends, by the person, in the console, or when its time is up, the companion switches sharing off and clears the credentials. The person's answer, any control they gave and how the session ended are recorded with the session and in the audit record.


**Recording of sessions.** A global administrator chooses the system groups whose sessions are recorded, confirming each change with a fresh second factor. On every system in those groups, sudo sends what is done through it to LinTune's recorder as it happens: the output of every command, and the keystrokes too where chosen, over TLS with the system's own certificate, to a recorder whose certificate LinTune's authority issued. The record leaves the system as it is made, so that nobody on the system, root included, can alter what has been sent. In the default, strict, mode sudo refuses privilege while the recorder cannot be reached; a group may instead let commands run unrecorded. Where a system is in more than one recorded group, the stricter of each choice applies. The break-glass account does not use sudo and is unaffected.

The recorder, in the new package `lintune-recorder`, is sudo's own log server, which listens on the loopback address alone and leaves out what is typed at a password prompt, behind a gate of LinTune's that takes the systems' TLS connections and admits only a client whose certificate from LinTune's authority names a system. The gate logs which system connected and how much it sent, and never what; the two run as separate accounts, so that the gate, which faces the network, cannot read the recordings. Each command is also written to the server's system log, for the SIEM. The worker takes each finished session in, without the environment of the person or the command, and removes the recorder's copy; a session the recorder never finished is taken in after a day. In the console, global administrators and auditors find the recordings by system, play each back in a terminal in the page with its transcript and keystrokes, and download it for `sudoreplay`; each viewing and download is recorded in the audit log. Recordings are kept for 365 days unless `recording_retention_days` says otherwise.

Recording needs the original sudo. Where sudo-rs provides `sudo`, as it does by default from Ubuntu 25.10, the agent switches the sudo alternative to the original while recording is in force and puts back the previous choice when it is withdrawn.
**Exceptions.** An exception disapplies one setting of a standard for one system or a group, with its reason, the administrator who owns the risk and an expiry no more than a year away. It takes effect only once a second administrator approves it, on the same approvals page and with the same fresh second factor as every other change that needs two people. Exceptions in force appear in the readiness view and on each system's effective configuration. A week before one ends its owner is told by mail and an alert is raised; when it ends the setting is enforced again at the next check-in. An exception can be ended early, or a request withdrawn, without approval.

The console shows each profile with its revisions and assignments, simulates a proposed revision or assignment against the state every agent last reported before anything is saved, and shows the effective configuration of each system: every setting in force, where it comes from, what it overrides, and what the agent found.

**Approvals for what cannot be undone quietly.** Besides administrative accounts and sudo grants, these now need a second administrator: clearing an administrative account's forgotten password, issuing a new enrolment code to a person who has already enrolled, a sign-in bypass, and a break-glass retrieval. Changing an administrative password in the portal needs the current one.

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
- a failed restore drill, or none in thirty-five days;
- a snapshot halted by the health gate, a system failing to patch two days running, and an overdue restart;
- fixes outstanding beyond the time allowed, and a new advisory of high severity or newly known to be exploited;
- support ending within ninety days, or ended;
- a staged application rollout halted;
- a setting that could not be applied, a change made by hand, and a change reversed because the system could not check in;
- an exception to a standard configuration ending within a week;
- a filesystem that must be encrypted and is not, a volume without a recovery key in escrow, a recovery key that stopped working, TPM unlocking withdrawn, and a recovery key released.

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

**Manifests carry identity, software and operating system settings, and nothing else.** The signing service signs accounts, groups, sudo roles, the root, SSH and sign-in policies, the break-glass account, repositories, packages, snaps, the component policy, the patch policy, the operating system settings in force, the disk encryption policy, application configuration and print queues, once each passes strict rules that the agent enforces again, and refuses every other kind of resource. A standard configuration reaches a system as those settings: the agent neither knows nor needs to know which standard a setting came from beyond its name in the report. Before phase 7, the signing service does not itself demand an administrator's signature on these changes; it bounds software instead by its operator's lists of repository keys and classic snaps. [threat-model.md](threat-model.md) sets out what a compromised server could and could not do meanwhile.

**The rings are two: pilot and broad.** The specification allows a longer series of groups with delays between them. Pilot systems receive a staged application at once rather than in their window. An assignment made without a staged rollout still takes effect at each system's next check-in. A workstation's users are warned of a coming restart by `wall`, which reaches terminals and not the graphical desktop, and cannot yet put a restart off themselves.

**Vulnerabilities are matched for the Ubuntu archive only.** Software outside the package manager is found and listed, but is not yet matched against OSV's data for language ecosystems; that comes with the software bill of materials in phase 6. Programs in other repositories are matched only where Ubuntu's advisories name the same source package. A flaw counts as resolved when the fixed package is installed, or for the kernel when the fixed kernel runs; a service still running a replaced library is shown as restart debt on the patching page, not as an open flaw. The clock for a fix starts at the security notice that published it, or where none is recorded at the moment LinTune first saw the fix. Mitigations attached to a flaw with no fix, and exceptions recording an accepted vulnerability, are not yet built; exceptions so far cover the settings of standard configurations.

**Advisory data is trusted through its transport.** Canonical does not sign its OSV archive, CISA its catalogue, or the EPSS publishers their scores, so each is fetched over HTTPS with the certificate checked and nothing more. [threat-model.md](threat-model.md) sets out what a tampered feed could and could not do. The content repository does not yet mirror the feeds or the firmware service.

**An older agent is sent no firmware or urgent restart.** A 0.7 agent would refuse a patch policy carrying them, so the server sends those fields only to agents of 0.8.0 or later. The inventory of source packages, listeners, other software and firmware also needs a 0.8 agent.

**An older agent is sent no software.** An agent before 0.6.0 would refuse a manifest carrying software, its identity resources included, so the server sends software only to agents that report 0.6.0 or later, and each system's applications page says when an agent is too old.

**Second factors at the screen are only as strong as PAM.** The security-key prompt on workstations is enforced by PAM on the machine. Someone with root on a workstation, or with an unencrypted disk in hand, can remove it. LinTune does not yet test that `pam_u2f` is present on a workstation before it is enrolled: the agent refuses to apply the policy where it is missing, and reports why, so that nobody is locked out.

**People enrol their keys for workstation sign-in from the desktop companion,** and confirm them in the portal with the code it shows; without the companion, they run `pamu2fcfg` themselves and paste its one line into the portal.

**Break-glass use is detected at the next inventory.** The worker notices that the break-glass account was used from the system's record of last logins, which the agent sends with its inventory, every four hours. The password is changed then. A retrieval is known at once.

**Builds stop short of the specification's eight stages.** A zero-touch build installs Ubuntu, installs and enrols the agent, and reaches its role. The specification's other stages arrive with the phases that build them, together with the signed build record:
- the baseline;
- identity and privilege;
- security;
- tooling;
- patching;
- verification.

Until then the build file installs to an unencrypted LVM layout: encryption at build is the part of disk encryption still to come (see below). The installer's only account is a build account whose password nobody knows. An administrator may instead name an interim administrator with an SSH key or a password, so that the machine can be reached before its first manifest gives it LinTune's accounts.

**Attestation roots are the operator's to pin.** LinTune ships no attestation roots. Until the operator pins Yubico's, no key can be issued. The advisories LinTune checks are those it knew of at release; new ones arrive with LinTune's updates.

**Portal password resets do not take a security key.** A forgotten password is reset with an authenticator code, a YubiKey one-time password or a recovery code. WebAuthn is not offered there, because naming a person's keys before they have signed in would tell a stranger which usernames exist.

**The repository key is trusted through the transport authority.** `lintune-bootstrap` fetches it only over a connection pinned to the authority that the root-signed trust statement names. The repository key itself is not yet named in the trust statement; [protocol.md](protocol.md) explains this.

**Trust statements are not yet redelivered.** An agent fetches the trust statement when it enrols and keeps it. Delivering a newer statement to agents already enrolled is not yet built. Until it is, rotating the transport authority or retiring a root means enrolling the affected agents again.

**A restore drill records its result only where it can reach the live database.** Where the drill host cannot reach it, the result is printed but not recorded.

**One addition to the agent API.** `GET /agent/v1/trust` is not listed in the specification's Appendix A. It is recorded in [protocol.md](protocol.md).

## What remains of phases 0 and 1

The delivery items of phases 0 and 1 are in place. These pieces are left over:
- Tenants are still created from the shell, and their keys endorsed at the key ceremony; the console does not create them.
- The ticketing adaptor for alerts is not built.
- Escalation offers one further step, not a chain.

**Configuration in this release.** Profile changes, and the assignment and enforcement of standard configurations, take effect without a second administrator's approval; exceptions already need one. A standard contains settings only: the specification's application assignments and compliance checks within a standard arrive with compliance policies, and Cyber Essentials does not yet constrain the update rings of the groups it is assigned to, though the vulnerability policy already refuses more than fourteen days for critical and high fixes and the readiness view counts those outstanding. Exceptions are owned by console administrators; a client's sign-off in the client portal arrives with phase 9. Assurance reports, which will list exceptions in force, are phase 7. Some requirements of Level 1 and Level 2 are not yet settings in the catalogue (separate partitions, the bootloader password, permissions on system files, file integrity) and are listed in each standard as assessed by hand. Approval of the other configuration changes arrives with the dual approval of phase 7. Network profiles, managed files, the bootloader password and the SELinux mode, listed in the specification's catalogue, are not yet in it, nor are removable devices, malware protection and the Wazuh agent, which phase 6 brings. Changes made by hand are found by checking every thirty seconds, not the instant they happen. A setting withdrawn from a kernel parameter keeps its value until the next start. Lockout after failed sign-ins changes the PAM stack through pam-auth-update and should be tried on a pilot group first.

## What remains of phase 4

The delivery items of phase 4 are in place, with these pieces left over:
- encryption at build: the build templates still install an unencrypted layout. The agent already takes a build's one-time passphrase from `/etc/lintune/disk-handover`, but an encrypting build must first be proved on real hardware, as the specification requires, so that its first start unlocks without a person at the console;
- unlocking by TPM and PIN, and by a YubiKey through FIDO2: the person must choose the PIN, which waits for the desktop companion of phase 5;
- unlocking over the network, whose tooling is in universe and is to be admitted by exception;
- converting an unencrypted volume in place, which needs a maintenance boot;
- creating encrypted data volumes from policy.

**Session recording in this release.** What is recorded is what passes through sudo; what an administrative account does without privilege, which reaches no further than that account's own files, is not. A recording is matched to its system by the host name it carries, which a system with a valid certificate could misstate; where two systems share a name, the session goes to the one that is recorded, and where that does not settle it, the recorder's copy is kept aside for the server's administrator. The recorder must run beside the LinTune server, whose worker takes its sessions in. A recording larger than 32 MB compressed is left with the recorder, and the player shows the first 8 MB of output, without colour. Older agents, before 0.20.0, are not asked to record.

**Remote support in this release.** Sessions at the command line and attended sessions at a workstation's desktop are built. A desktop session needs the companion running in the person's session, and GNOME Remote Desktop, which Ubuntu's desktop includes and the companion recommends; where the person already shares their screen for their own use, the companion declines to begin, so as not to replace their settings. GNOME's remote desktop sharing has no prompt of its own for each connection, as the screen-sharing portal named in the design has for applications, so the companion's prompt is the consent, with GNOME's sharing indicator throughout. A session carries one connection: a client that disconnects needs a new session. Opening a session takes effect without a second administrator; the record is the control until the approvals of phase 7. The relay does not consult the list of revoked certificates; it trusts an agent's certificate for the system a grant names, and a grant is made only for an active system.

**Roles in this release.** A machine takes a role by joining its group; the asset record and the build do not yet name a role, so the build's stage that identifies the role, and its verification and build record, are still to come. Universe packages are admitted by name for the tenant, not for one role alone. The engagement and case workspaces, the scope guard, the analysis virtual machines and the role's Wazuh group arrive with the security controls of phase 6. The cracking server's job queue arrives with a later phase. The company's document templates are not delivered yet.

**The toolkit pipeline is not built yet.** It belongs to phase 6. It is to fetch, verify, package and sign the tools not in the archive (ProjectDiscovery's tools, Impacket and NetExec, Ghidra, Volatility, Velociraptor and CyberChef, among others), so for now those tools are listed and not deployed.

**Desktop settings and typed policy in this release.** These limits apply:
- **Older agents.** Settings new in 0.14.0 are held back from agents older than 0.14.0, which would refuse them, until those agents are updated.
- **Certificates in Chromium and Chrome.** Certificate authorities are given to Firefox alone: on Linux, Chromium and Chrome keep certificates in each person's own store, which typed settings do not reach.
- **Thunderbird accounts.** Account settings from each person's directory entry are set by the per-person helper described above, not by typed policy.
- **The office suite.** Only the LibreOffice package from the Ubuntu archive is covered. A LibreOffice snap or Flatpak keeps its configuration inside its own package.

**The desktop companion in this release.** It is installed like any application from LinTune's package repository, which every enrolled system already uses for its agent; the roles do not yet name it, so a tenant adds it to its application catalogue and assigns it to its workstations. The restart notice through `wall` remains for people in a terminal. A request for a blocked device is, for now, a request for help about a device: asking for a particular device to be allowed waits for the control of removable devices in phase 6. Asking for elevation from the companion waits for elevation on request in phase 7. Notification rules do not include requests for help unless a rule names `help.requested` with a minimum severity of information, as such a request is not a warning; the console shows how many wait. Enrolling a key needs the `pamu2fcfg` package, from universe, which the companion recommends; where it is missing, the companion says so.

**Printers in this release.** Print queues reach agents of 0.16.0 or later, and the two printing settings are held back from older agents, as other new settings are. A driver that is not driverless must already be installed on the system, through its package; LinTune does not fetch drivers. Queues are made for the whole system: a printer offered to some people on a shared machine and not to others is not yet possible. Printing to Windows or Samba print servers through `smb://` addresses is not offered, as it needs a credential held for each person; network shares now keep such credentials in each person's keyring, but print queues are still made for the whole system.

**Application configuration in this release.** Profile changes take effect without a second administrator's approval, which arrives with phase 7. The catalogue's structured editors refuse what they cannot edit safely rather than guess: a YAML file holding several documents, and keys inside YAML lists, flow mappings or arrays of TOML tables. A YAML or TOML value LinTune sets is written on one line. JSON files are written back with their keys in order and their indentation kept, since JSON has no comments to keep. A template's facts are those the server knows from inventory. A secret is sealed to a system's key only once the agent has reported it, with its first application configuration report, so the first manifest after an agent is updated configures everything but the items that need a secret; the next one, moments later, carries them. MySQL is restarted to take up a change, so its profiles are best assigned to groups whose maintenance allows it until the change calendar of phase 8 arrives. The PHP definition has no check of its own, as PHP reports a mistake in its settings only as a warning when it starts.

**Sign-in, mail and shares in this release.** Session profiles reach workstations whose agents are 0.21.0 or later; servers are not sent them. The helper runs in a graphical session through the companion's package, so a workstation needs the companion installed; it does not run for a sign-in over SSH. Shares are reached through GVfs, which Files uses: they are mounted in the person's session at `/run/user/<id>/gvfs` and available to every application that uses GIO, and to others through that path, not at a fixed mount point. An NFS share is mounted as the person, so the server must accept them without a Kerberos ticket. The file synchronisation client the specification mentions is configured by application configuration, which already covers the Nextcloud client. The mail account is added to Thunderbird from the Ubuntu archive or the snap; one person's Thunderbird with several profiles takes the account in its default profile. The helper's changes to Thunderbird and Files are checked by the end-to-end test against the files Thunderbird and Files read, not yet against the running applications on a desktop. A script that must reach the network at sign-in runs as soon as the session starts, so it should wait for the network itself where that matters. Approval of a script is a second administrator's, which the dual approval of phase 7 will generalise.

**Disk encryption in this release.** LUKS1 volumes are reported but not managed. The management key is sealed with `systemd-creds --with-key=auto`: to the TPM and the host key where there is a TPM, and to the host key alone where there is not, in which case it is protected at rest only by the encryption of the root filesystem. Key slots LinTune did not make are reported and never removed; removing a known passphrase is left to the administrator, once the recovery key is in escrow. The agent finds volumes with `lsblk`, and with `blkid` where udev is absent, as in a container.

## What remains of phase 3

The delivery items of phase 3 are in place. These pieces are left over:
- the content repository's own hosting of internal packages, and its mirrors of the advisory feeds and of the firmware service;
- rings longer than pilot and broad, and pilot systems taking staged applications in their window.

The desktop notice and deferral of restarts, once listed here, arrived with the desktop companion in 0.17.0.

## Phase 5

The delivery items of phase 5 are in place: application configuration, remote support at the command line and, with the person's agreement, at their desktop, the recording of sessions on chosen groups of systems, the desktop settings, typed policy for the browsers, mail client and office suite, the roles with their standard tooling, printers, the desktop companion with its health, restarts, applications, requests for help and enrolment of security keys, and, from 0.21.0, the per-person helper at sign-in with Thunderbird accounts, network shares and approved login and logout scripts. The companion's requests for a blocked device and for elevation follow the control of removable devices in phase 6 and elevation on request in phase 7, which they depend on, and are listed with those phases.

The toolkit pipeline for tools not in the archive, which earlier versions of this page listed here, belongs to phase 6 in the specification, with the security teams' toolkits it builds.

## Phases not yet started

Phases 6 to 10 of the specification:
- security controls, including USB control, malware protection and Wazuh;
- assurance reporting and approvals;
- servers and sites;
- service providers;
- verified trust.
