# The LinTune protocol

This document specifies the messages that pass between the LinTune signing service, the server and the agent, and the checks each party makes. It is normative for any agent or tool that claims compatibility with LinTune. The reference implementation is `core/protocol`, whose tests exercise each rule below.

## Keys

There are three kinds of signing key, all Ed25519.

Two **root keys**, the active and the successor, are generated offline by the key ceremony and never held whole on a networked machine. Each is split by Shamir's scheme over GF(2⁸) into shares held by members of the sysadmin group; a quorum of shares rebuilds the key for the length of one ceremony. A root is identified by its fingerprint, the lower-case hexadecimal SHA-256 of its 32-byte public key.

An **online key** for each tenant is held by the signing service. It signs manifests and nothing else. It is trusted only through a key certificate signed by a root.

The **transport certificate authority** is an ECDSA P-256 X.509 authority with a path length of zero. It issues the server's TLS certificate and each agent's client certificate. It is trusted only through the trust statement.

## Envelopes

Every signed message is carried in an envelope:

```json
{ "type": "lintune.manifest.v1", "key_id": "…", "payload": "<base64>", "signature": "<base64>" }
```

`payload` is the message's JSON, base64-encoded, and is delivered byte for byte as it was signed. `key_id` is the first sixteen bytes of the SHA-256 of the signing public key, in hexadecimal; it is a hint for finding the key and is never trusted on its own. The signature is Ed25519 over the bytes

```
"LinTune signed message v1" 0x00 type 0x00 payload
```

so that a signature over one type of message can never be presented as another. A verifier names the type it expects and rejects an envelope of any other type before checking anything else.

The message types are `lintune.keycert.v1`, `lintune.trust.v1` and `lintune.manifest.v1`.

## Key certificates

A key certificate is signed by a root and authorises one online key for one purpose and one tenant for a bounded time:

```json
{ "type": "lintune.keycert.v1", "serial": "…", "purpose": "policy", "tenant": "acme",
  "key_id": "…", "public_key": "<base64>", "not_before": "…", "not_after": "…" }
```

A verifier accepts a key certificate only if its envelope verifies under a root in the trust store, its purpose and tenant are those expected, the current time lies between its bounds, and its `key_id` matches its public key. Times are RFC 3339 in UTC. The ceremony tool issues key certificates for between one and 366 days.

## The trust statement

The trust statement is signed by a root and binds the rest of the trust together:

```json
{ "type": "lintune.trust.v1", "serial": "…", "ca_sha256": ["…"], "server_names": ["agent.example.org"],
  "root_fingerprints": ["…", "…"], "not_before": "…", "not_after": "…" }
```

`ca_sha256` lists the SHA-256 of the DER of each transport authority certificate the agent may trust. `server_names` lists the names the agent may connect to. `root_fingerprints` lists the roots the agent should keep, which is how the successor root is introduced and how a lost root is retired.

## Manifests

A manifest states the complete desired state of one system:

```json
{ "type": "lintune.manifest.v1", "tenant": "acme", "system_id": "<uuid>", "generation": 7,
  "issued_at": "…", "not_after": "…", "resources": [ { "kind": "…", "id": "…", "spec": { } } ] }
```

The server delivers it together with the key certificate that authorises its signer:

```json
{ "keycert": <envelope>, "manifest": <envelope> }
```

An agent accepts a manifest only if all of the following hold. The key certificate verifies as above for purpose `policy` and the agent's own tenant, at the current time. The manifest envelope verifies under the certified key, and not under a root: roots never sign manifests. The tenant and system identifier are the agent's own. The generation is strictly greater than the last generation the agent applied. The current time is before `not_after`, `not_after` is after `issued_at`, and the lifetime is no more than thirty days. Resource kinds and identifiers are present and no pair is repeated.

The signing service itself refuses a manifest whose `issued_at` is more than five minutes ahead of its clock or more than an hour behind it, and shortens `not_after` to that of its key certificate, so a signed manifest never outlives the authority under which it was signed.

The generation counter defeats replay of an older manifest. The expiry bounds how long a captured manifest remains usable, and obliges the server to keep re-signing: in this release the worker signs a fresh generation when the current one has less than two days to run.

A manifest may carry `"mode": "observe"`. An agent then changes nothing whatever the manifest holds, reports each resource as `observed` and the run as `observed`, and records the generation as applied. An absent mode, or `"enforce"`, means the agent applies the manifest. Because the mode is inside the signed payload, a server cannot switch a system between observing and enforcing without a signature. Any other mode is rejected.

An agent that does not support a resource kind applies nothing from that manifest and reports it as refused.

### Identity resources

This release defines thirteen resource kinds. The first seven concern who may log in and who may become root; the next four concern software; then patching and operating system settings. Their rules are written once, in `core/resources`, and enforced twice: by the signing service, which refuses to sign a manifest carrying a resource that breaks them, and by the agent, which refuses to apply one. An agent applies them in the order below, so that every group exists before an account names it.

| Kind | Identifier | Specification |
|:-----|:-----------|:--------------|
| `group` | the group's name | `{"gid": 20010}`: an ID from 20000 to 64998, or 64999 for `sysadmin` and only for it |
| `account` | the account's name | `{"uid", "full_name", "shell", "home", "state", "password_hash", "groups", "expires", "lease_days", "home_policy"}` |
| `sudo_role` | the role's name | `{"group": "sysadmin", "commands": ["ALL" or absolute paths]}` |
| `root_policy` | `root` | `{"allowed": {"<root-equivalent group>": ["<name>-adm", …]}}` |
| `ssh_policy` | `sshd` | `{"trusted_user_ca_keys": ["ssh-ed25519 …"], "revoked_keys": ["sk-ssh-ed25519@openssh.com …"]}`, one to four authorities and at most 5000 revoked keys |
| `login_policy` | `pam` | `{"credentials": {"<account>": ["<pam_u2f credential>", …]}, "bypass": ["<account>", …], "require": false}` |
| `breakglass` | `breakglass` | `{"escrow_key": "<X25519 public key, base64>", "rotation": 1}` |
| `component_policy` | `apt` | `{"mode": "strict" or "open", "allowed": ["<package>", …]}` |
| `apt_repository` | the repository's name | `{"uri": "https://…", "suites": […], "components": […], "architectures": […], "key": "<binary OpenPGP keyring, base64>", "priority": 500, "audit": false}` |
| `package` | the package's name | `{"state": "present" or "absent", "version": "1.2-3" or "1.2*", "hold": false, "audit": false}` |
| `snap` | the snap's name | `{"state": "present" or "absent", "channel": "latest/stable", "classic": false, "audit": false}` |
| `patch_policy` | `daily` | `{"snapshot": "20261212T000000Z", "window": {"days": [1, 2, 3, 4, 5], "start": "02:00", "hours": 4}, "other_updates": "weekly", "other_weekday": 6, "restart_services": true, "reboot_days": 7, "class": "server", "expedite": [{"id", "packages", "snapshot"}], "firmware": true, "reboot_urgent": false}` |
| `disk_encryption` | `disks` | `{"policy": "Laptops", "unlock": "tpm2", "pcrs": [7], "require": "all", "escrow_key": "<X25519 public key, base64>", "rotation": 1, "offline_days": 30}` |
| `os_settings` | `settings` | `{"settings": {"kernel.dmesg_restrict": {"value": true, "mode": "enforce", "profile": "Baseline"}, "firewall.rules": {"value": [{"proto": "tcp", "port": 22, "from": "10.20.0.0/16", "reason": "administration over SSH"}], "mode": "audit", "profile": "Servers"}}}` |

An account's `uid` lies from 20000 to 59999 for a person and from 60000 to 64998 for an administrative account, whose name ends in `-adm`. Its home is `/home/<name>`; its shell is one of the usual login shells; its `state` is `active`, `disabled` or `absent`. A disabled account is locked and expired, its processes ended and its scheduled jobs set aside, and enabling it restores them. An absent account is removed, and its home kept, owned by root with mode 0700, or deleted, as `home_policy` says. `password_hash` is a SHA-512, yescrypt, gost-yescrypt or scrypt crypt hash; without it the account has no password. Only an administrative account may be in `sysadmin`, and no account may be in a root-equivalent group (`sudo`, `admin`, `wheel`, `lxd`, `docker`, `libvirt`, `disk`, `kvm`). The agent never touches an account outside LinTune's ranges, and refuses to take over an existing account whose ID differs. It disables any account in LinTune's ranges that the manifest no longer lists.

A sudo role becomes `/etc/sudoers.d/lintune-<role>`, checked with `visudo` before it is installed, granting the commands to `%sysadmin` with a password always asked for, a five-minute timestamp and session logging. LinTune's sudoers files for roles no longer listed are removed. The root policy locks root's password, lets only `sysadmin` use `su` (by `pam_wheel`), gives `sysadmin` the administrator's role in polkit, and removes from the root-equivalent groups everyone not named in `allowed`. The SSH policy writes the authorities and each active administrative account's principal, and an `sshd` drop-in that accepts only certificates for security-key types (`sk-ssh-ed25519` and `sk-ecdsa-sha2-nistp256`), only for `sysadmin`, with no password, keyboard-interactive or root login and no forwarding. `sshd -t` checks it before it takes effect, and it is withdrawn if the check fails.

An account's `expires` is a date after which it stops working, for a person with a fixed term. Its `lease_days`, from 1 to 365, makes it stop working that many days after the system last checked in; the applier sets the account's expiry to the earlier of the two, and renews the lease each time the fetcher reports a successful check-in, at most once a minute. A system out of contact for longer than the lease refuses managed logins until it checks in again.

The SSH policy's `revoked_keys` are written to `/etc/ssh/lintune_revoked_keys`, which the drop-in names in `RevokedKeys`, so that a key withdrawn centrally (its security key lost, or its owner gone) is refused even with a certificate that has not yet expired. The file is written, empty if need be, whenever the policy is applied.

The login policy is sent only to workstations. The agent applies it only where `pam_u2f` is installed, and otherwise refuses it and reports why, so that nobody is locked out. It writes `credentials` to `/etc/lintune/u2f_keys`, one line per account in `pam_u2f`'s format (key handle, public key, algorithm, flags), with origin and application `pam://lintune` on every system so that one enrolment works at every desk. It keeps the group `lintune-u2f-bypass` to exactly the accounts in `bypass`. It writes a shared stack, `/etc/pam.d/lintune-u2f`, that skips accounts outside LinTune's ranges and those in the bypass group and otherwise requires `pam_u2f`, with `nouserok` unless `require` is true. It includes that stack after `common-auth` in `gdm-password`, `login`, `su`, `sudo` and `polkit-1`, refuses `sysadmin` at `gdm-password`, and makes `passwd` refuse managed accounts with a pointer to the portal. Every line it adds is marked `# LinTune`, and all are taken out again when a manifest no longer carries the policy.

The break-glass resource makes the group and the account `breakglass`, ID 19999 for both, with a sudoers file of its own (`/etc/sudoers.d/lintune-breakglass`) granting it `ALL` with a password. When the account is first made, and whenever `rotation` rises, the applier makes a password of twenty-four random characters, sets it, and seals it to `escrow_key` as a libsodium sealed box (X25519, XSalsa20-Poly1305). It leaves the sealed password, the rotation and the time for the fetcher, which deposits it with `POST /agent/v1/escrow`. The password itself is never written down. The name `breakglass` is reserved: no account, group or sudo role may take it.

### Software resources

Software is applied after identity, in the order component policy, repositories, packages, snaps, by the system's own package managers. Those need the network and the applier has none, so the applier writes the software resources of a manifest it has verified to a plan in its own directory, readable by root alone, and starts a short-lived systemd unit (`systemd-run --wait`) that runs `lintune-agent software-apply`. That checks the plan's ownership and every resource against the same rules again, applies them, and leaves the results for the applier to report. Where systemd is not running, the applier applies them itself. Under a test root (`LINTUNE_ROOT`) software resources are reported as `skipped`.

A repository is written as a deb822 source in `/etc/apt/sources.list.d/lintune-<name>.sources` whose `Signed-By` names its own keyring, `/etc/apt/keyrings/lintune-<name>.gpg`, so that its key is trusted for it alone, with an apt pin at its priority by origin. Its address must be plain `https`, it may not be the Ubuntu archive, and its priority is 1 to 990, so that it can never outrank the distribution so far as to force downgrades. Its key must be a binary OpenPGP keyring of version 4 public keys and nothing else. Repositories LinTune configured and no longer lists are removed, and the package lists are refreshed whenever repositories change or something is to be installed.

A present package is installed with `apt-get install` unattended, keeping existing configuration files. A version, exact or a prefix ending in `*`, is pinned by a preference file for that package alone. A hold is applied with `apt-mark hold`; LinTune records the holds it made and releases those that policy no longer asks for, leaving others' holds alone. An absent package is removed with `apt-get remove --purge` only after a simulation shows that nothing protected, Essential or required, and no more than twenty packages, would go with it. The protected packages, which no manifest may make absent, include apt, dpkg, sudo, systemd, the SSH server, the kernels and LinTune's own packages; LinTune's own packages cannot be named in a package resource at all.

The component policy, in strict mode, refuses to install a package whose candidate comes from neither main nor restricted, unless it is named as an exception or comes from a repository LinTune configures. Each resource marked `audit` is reported as `would_change` or `unchanged`, and nothing is done. A snap is installed, refreshed to its channel, or removed with `snap`.

The signing service adds two allow-lists of its own, set by its operator in `signer.json`: `repository_keys`, the fingerprints of the keys whose repositories may be signed, and `classic_snaps`, the snaps that may have classic confinement. It publishes both in the trust response so that the console can say in advance what would be refused. An agent older than 0.6.0 would refuse a manifest carrying software resources, identity and all, so the server sends software only to agents that report 0.6.0 or later.

### Patching

The patch policy is the standing rule a system patches under. Its `snapshot` is an identifier for Ubuntu's own snapshot service (snapshot.ubuntu.com, which needs no subscription), and is the signed pointer of the specification: an agent installs updates only as the archive stood at the snapshot its manifest names. A repository without snapshots, such as LinTune's own, is read as it stands. The window is in UTC and may run past midnight.

The applier checks the policy every few seconds. When the window is open and today's run has not happened, or when a workstation has missed its window for more than a day, it hands a plan to a short-lived systemd unit running `lintune-agent patch-apply`, as it does for software. The run first completes any interrupted package transaction and refuses to start with less than 1 GiB free on `/` or `/var`; it records held packages. It fetches the package lists from the snapshot, simulates a full upgrade, and installs with `apt-get install --only-upgrade` the security updates (those from a `-security` suite, and those from the LinTune repository), and on their day, or daily if the policy says so, all others. It sets snapd's refresh timer to the window. It then finds, with `needrestart` where installed, the services still running replaced files, restarts them if the policy says so (never LinTune's own, D-Bus, the display manager, logind or the journal), and notes whether the kernel or libraries need a restart. It reports the packages updated, those left waiting, held packages, the services restarted and still pending, units that failed during the run, and whether a restart is needed, by `POST /agent/v1/patching`.

An expedited update in the policy names packages and its own snapshot, taken when it was approved; it is applied at once, whatever the window, and only to the packages named.

With `firmware` (agents of 0.8.0 and later), the run then refreshes fwupd's metadata and applies the firmware updates it offers, the Secure Boot revocation list included. A firmware failure is reported among the run's checks and does not fail the run; a device left needing a restart marks a restart as pending. The report lists the devices updated under `firmware`.

Restarts follow the policy's `reboot_days` from when a restart was first needed; `reboot_urgent`, which the server sets when the running kernel has a critical flaw or one known to be exploited and a restart is pending, makes the restart due at once. Until then a workstation's users are told once a day, by `wall`. Once it is due, a server restarts in its next window with five minutes' notice, and a workstation restarts at once if nobody is signed in and otherwise after a quarter of an hour's warning.

The server keeps one snapshot a day per tenant. Systems under a pilot policy are given the newest; those under a broad policy the newest the health gate has promoted. The gate decides once every pilot system has reported a daily run of the snapshot, or a day after it was taken: it promotes the snapshot unless the share of pilots that did not report, failed, or had a unit fail exceeds the tenant's threshold (10 per cent unless changed), in which case it halts it and raises an alert for a person to decide. With no pilot systems, a snapshot is promoted after a day. A 0.6 agent does not know the patch policy and would refuse the whole manifest, so the server sends it only to agents of 0.7.0 or later.

Inventory now records each installed package's `component`: `main`, `restricted`, `universe` or `multiverse` of the Ubuntu archive, `third-party` for another repository, or `local` where no configured repository offers it, found from apt's own package lists. Since 0.8.0 it also records each package's `source` and `source_version`, the source package it was built from, which is what security advisories name.

### Operating system settings

The `os_settings` resource carries every setting in force on the system, each with its value, its mode and the profile it comes from. Each setting must be in the settings catalogue, `core/catalogue/settings.json`, which is built into the signing service and the agent; its value must have the type the catalogue gives, lie within its range or list, and match its pattern, so that, for example, no string can carry a second line into a configuration file and every firewall rule has a reason. A setting the agent can only check is refused in enforce mode. The server sends the resource only to agents of 0.9.0 or later; an agent given a manifest without it takes out every setting LinTune had made. A catalogue entry may name, in `since`, the first agent version that knows it; the server leaves such a setting out of the resource for older agents, which would otherwise refuse the whole manifest, and sends it once they report that version.

Each catalogue entry names its provider, which the agent implements. Providers write a file with a LinTune name in the subsystem's drop-in directory (`/etc/sysctl.d/zz-lintune.conf`, `/etc/modprobe.d/lintune.conf`, `/etc/ssh/sshd_config.d/20-lintune-settings.conf`, `/etc/systemd/{journald,resolved,timesyncd,coredump}.conf.d/60-lintune.conf`, `/etc/chrony/sources.d/lintune.sources`, `/etc/security/pwquality.conf.d/60-lintune.conf`, `/etc/sudoers.d/zz-lintune-defaults`, `/etc/apt/apt.conf.d/61lintune-updates`, `/etc/security/limits.d/60-lintune.conf`, `/etc/audit/rules.d/60-lintune.rules`, `/etc/dconf/db/local.d/60-lintune`), or a block between `# BEGIN LinTune` and `# END LinTune` at the end of a file without one (`/etc/login.defs`, `/etc/security/faillock.conf`, `/etc/fstab`), or LinTune's own nftables table, `inet lintune`, from `/etc/lintune/firewall.nft`, loaded at start by `lintune-firewall.service`. Some act without a file: a service's state through `systemctl`, the time zone through `timedatectl`. Banners replace `/etc/issue`, `/etc/issue.net` and `/etc/motd`, whose shipped text is kept and put back. When a setting is withdrawn its file is removed only if it begins with LinTune's header, so that a file another tool placed at the same path is never touched.

The desktop and application providers added in 0.14.0 write further files:
- **The login screen.** `/etc/dconf/db/gdm.d/60-lintune`, with its locks, holds the login screen's settings, which the catalogue writes as keys beginning `gdm:`.
- **The desktop.** `/etc/xdg/mimeapps.list` holds the default applications. `/etc/xdg/autostart/lintune-<desktop file>` holds an entry for each application that starts at login, copied from the application's own desktop file.
- **Language and keyboard.** `/etc/default/locale` and `/etc/default/keyboard`, whose shipped text is kept and put back.
- **Browsers and mail.** `/etc/firefox/policies/policies.json` and the certificates beside it in `certificates/`; `/etc/chromium-browser/policies/managed/00-lintune.json` and `/etc/opt/chrome/policies/managed/00-lintune.json`; and `/etc/thunderbird/policies/policies.json`.
- **The office suite.** `/etc/libreoffice/registry/lintune.xcd`, a configuration layer in which every property carries `oor:finalized="true"`.

JSON and XML have no room for LinTune's header, so for these files the agent records a digest of what it wrote. It removes a file, or puts back the one that was there before, only while the file is still as it wrote it. While it manages Firefox's policies, the application configuration engine refuses items for the same file, and reports why.

Settings marked `preference` in the catalogue are written to the dconf system database without a lock unless `desktop.lock_preferences` is on; every other dconf setting is locked.

For each provider with something to change, the agent records the files as they stand, writes the new ones, checks them with the subsystem's validator (`sshd -t`, `visudo -c`, `nft -c`, `findmnt --verify`, and the kernel's knowledge of each parameter), and activates them (`sysctl -p`, a reload or restart of the service, `nft -f`, `augenrules --load`, `dconf update`, `pam-auth-update`); if any step fails it puts the files back and reports the settings as failed. Commands that touch the network (`nft`, `sysctl`, `mount`) run through a transient systemd unit, because the applier itself has a network namespace of its own. A change by a provider marked for the connectivity guard (the firewall, the SSH server, name resolution, and the network's kernel parameters) is recorded as provisional with the files it replaced; once the fetcher's last check-in is later than the change it is confirmed, and if ten minutes pass first, the files are put back and activated, and the change is reported as reversed.

The agent records the digest of every file it wrote. Every thirty seconds it compares them; every fifteen minutes it reads every setting back from the system (`sysctl`, `sshd -T`, `systemctl is-enabled`, the files themselves). In enforce mode anything found otherwise is put right; in audit mode it is only reported. The report, `results/settings.json`, gives for each setting its mode, profile, desired value, the value found, and its state: `compliant`, `changed`, `different`, `failed`, `not_applicable`, `provisional`, `reverted`, `pending_restart` or `unknown`. It also carries the last hundred events, each numbered: `drift`, `corrected`, `reverted`, `confirmed` and `failed`. The fetcher sends it by `POST /agent/v1/settings` when it changes, and at least hourly.

The `disk_encryption` resource is sent only to agents of 0.11.0 or later. `unlock` is `tpm2`, with one to eight distinct PCRs from 0 to 23, or `keep`, with none; `require` is `all`, `root` or `none`; `escrow_key` is the tenant's escrow key; `rotation` is positive and rises to order new recovery keys; `offline_days`, from 0 to 365, withdraws TPM unlocking after that long without a check-in. The agent manages only LUKS2 volumes in which it holds a key slot marked with a token of type `lintune-agent`, whose key is sealed with `systemd-creds` and kept in `/var/lib/lintune/applier/disk-keys`; it is given that slot by `lintune disk handover` or from `/etc/lintune/disk-handover/<uuid>`, a build's one-time passphrase, which it uses once and deletes. Keys are passed to `cryptsetup` and `systemd-cryptenroll` only in files on `/run`, readable by root, which are overwritten and removed after each command; never on a command line. A recovery key is sealed to `escrow_key` as a sealed box, like a break-glass password, and left in `results/escrow-disks.json`; the fetcher deposits each with `POST /agent/v1/escrow` and records it in its status, from which the applier learns that it may remove the recovery key it replaced. The report, `results/disks.json`, is sent with `POST /agent/v1/disks` when it changes and at least hourly.

### Application configuration

An `app_config` resource carries the configuration of one application on one system. Its `id` names a definition in `core/catalogue/applications.json`, which is built into the signing service and the agent and is the only place that names files and commands. The server sends it only to agents of 0.12.0 or later. Its spec is `{items, vars, facts, secrets, secrets_key}`:
- `items` holds 1 to 200 items, each `{target, kind, mode, profile}`. With `kind: "set"` an item also has `key`, a list of 1 to 16 parts, and either `value`, JSON, or `remove: true`. With `kind: "file"` or `"template"` it has `content`, at most 256 KiB of text, and `name` where the target is a directory.
- `vars` maps names to values: text, a number, true or false, a list of single lines, or a list of records whose fields hold single lines.
- `facts` maps the names `hostname`, `fqdn`, `system_id`, `tenant`, `class`, `os_release`, `address` and `address6` to single lines.
- `secrets` maps names to sealed boxes, in standard base64, sealed to `secrets_key`, the system's own X25519 public key.

Both the signing service and the agent refuse a resource unless every item satisfies these rules:
- Its target must exist in the definition.
- A key may be set only in a target with a format: `ini`, with a name or a section and a name, and single-line values; `json`; `yaml`; `toml`, which has no null; or `xml`, with element names and an optional last part `@attribute`.
- A whole file may go only to a target that allows one, and a file in a directory must have a name the definition's pattern allows. Every such pattern requires LinTune's name, so that a profile never takes over a file someone else put there.
- A file of a target whose syntax is `json` must be JSON.
- A template must parse, and may name only `var.`, `fact.` (with a known fact) and `secret.`.
- A secret may be named only in a target the definition marks for secrets.
- No file or key may be managed twice, nor a single file both whole and by keys.

The definition's targets, modes, owners, groups, check command and units are never in the manifest.

The agent's report, `results/appconfig.json`, is sent with `POST /agent/v1/app-config` when it changes and at least hourly. It carries `{generation, evaluated_at, secrets_key, apps: [{id, installed, state, detail, items: [{target, item, kind, mode, profile, files, state, detail}]}], events: [{seq, at, kind, settings, detail}]}`.
- An application's state is `compliant`, `changed`, `different`, `failed` or `not_installed`.
- An item's state is one of those, or `not_applicable` where no file of its target exists on the system.
- An event's kind is `drift`, `corrected` or `failed`.

`secrets_key` is the public half of the key the agent keeps in `/var/lib/lintune/applier/secrets.key` (readable by root alone). When it changes, the server records it and compiles the system again.

### Print queues

A `printers` resource, whose `id` is always `cups`, carries the print queues a system is given. The server sends it only to agents of 0.16.0 or later, and only where the tenant offers printers somewhere. Its spec is `{queues, default}`:
- `queues` holds up to 50 queues, each `{name, description, location, uri, driver}`. A name is 1 to 40 letters, digits, dots, dashes and underscores, beginning with a letter or digit, and no two names may differ only in case. A description or location is a single line of at most 127 characters.
- `uri` is an `ipps`, `ipp`, `socket` or `lpd` address: a host of letters, digits, dots and dashes, an optional port and an optional path, with no `..`. It is at most 500 characters.
- `driver` is `everywhere`, which requires an `ipp` or `ipps` address, or a model name of at most 200 characters of letters, digits and `:/._+,() -`, with no `..`.
- `default`, where present, must be the name of one of the queues.

Both the signing service and the agent refuse the resource unless it satisfies these rules. The agent makes or changes a queue with `lpadmin -p NAME -E -v URI -m DRIVER -o printer-is-shared=false`, adding `-D` and `-L` where the description and location are set, and only when the queue is new, its spec has changed or its address in CUPS differs. It removes with `lpadmin -x` only the queues it made, which it records in `/var/lib/lintune/applier/printers.json` with a digest of each, and removes a queue it was making when CUPS refused it. It sets the default with `lpadmin -d`. Between manifests it checks the queues every five minutes.

Each queue is reported as a resource result of kind `printer`, with the queue's name as its `id`: `unchanged`, with the address; `changed`, with `added`, `updated` or `removed`; or `failed`, with CUPS's words. Setting the default is reported under the id `(default)`. A queue is reported on every new manifest, and otherwise only when its outcome is not `unchanged`.

### Secrets

A tenant may have a secrets key, an X25519 key pair made with `lintune-rootkey secrets-init`, held by the signing service and different from its escrow key. The signing service publishes its public half in the trust response as `secrets_keys`. The worker passes it to the console through Valkey, and the console seals each secret to it with a sealed box the moment it is entered.

On `POST /v1/secrets/seal`, with `{tenant, system_id, recipient, secrets: {name: sealed}}`, the signing service opens each secret and seals it again to `recipient`, the system's key. It refuses anything not sealed to the tenant's secrets key, so that a deposit sealed to the escrow key cannot be opened this way. It writes each call to the signing log as `secrets-seal`, with the system, the names and the SHA-256 of the key, and never the contents. The worker keeps each copy it receives, for each version of a secret and key of a system, so that a secret is sealed again only when it or the system's key changes.

### Remote support

The signing service signs a support grant on `POST /v1/support-grant`, with `{grant}`. It signs with the tenant's online key and returns `{keycert, grant}`, like a manifest. The grant's payload, type `lintune.support.v1`, is:

`{type, tenant, system_id, session_id, kind, admin, person, user?, reason, relay, agent_token_sha256, client_token_sha256, not_before, not_after}`

- `kind` is `ssh`, or `desktop` (from 0.19.0) for a session at a person's desktop, which names their account in `user` and lasts at most two hours.
- `relay` is a host name and port.
- The two token hashes are SHA-256 in lower-case hexadecimal, and must differ.
- The session starts now and lasts at most eight hours.

Each grant is written to the signing log as `support-grant`.

A system's heartbeat lists in `support` the granted sessions it has not yet taken up. For each, the fetcher calls `POST /agent/v1/support/{id}` with `{event: "accept"}` and receives `{grant, token}` once. It verifies the grant itself, for its own tenant and system, and checks that `token` hashes to `agent_token_sha256`. It then starts `lintune-agent support-tunnel {id}` as the lintune account and, for an `ssh` grant, leaves the grant alone in the spool for the applier. The tunnel reports `connected`, `ended` (with `bytes_to_system` and `bytes_from_system`) and `failed`, and asks `status` every thirty seconds, closing when the session is no longer open.

The relay listens with TLS 1.3. Each side's first line is a JSON greeting:
- The agent sends `{side: "agent", grant, token}` and presents its client certificate. The relay verifies the grant against the roots, checks that the certificate names the system the grant names, and checks the token against `agent_token_sha256`.
- The client sends `{side: "client", session, token}`. Its token is checked against the agent's grant's `client_token_sha256` when both are present.

The relay answers `OK` to both and copies bytes between them until either closes or the grant expires. It answers `ERR` and a reason, and closes, otherwise. A grant joins two sides once. A client waits a minute for the agent, and the agent until the grant expires. The relay logs each arrival, refusal, joining and closing, with the bytes copied, and never a token.

The administrator's code is `{session}.{token}`. `lintune support connect RELAY CODE` sends the client's greeting and then carries standard input and output, as ssh's `ProxyCommand`.

For a `desktop` grant, the tunnel goes to the relay only once the person has allowed it. It writes `/var/lib/lintune/companion-in/support-{id}.json`, `{session, admin, reason, user, asked_at, not_after, connected?}`, reports `asking`, and reads the person's answer every two seconds from `/var/lib/lintune/companion/support-{id}.json`, `{session, user, answer, at, port?, fingerprint?, username?, password?, control_at?, ended_at?}`, which counts only if `user` is the grant's. On `refused`, or an answer ended before it was given, it reports `refused` and stops. On `view` it reports `consent` with `{port, fingerprint, username, password}`: the port from 3389 to 3399, the SHA-256 fingerprint of the session's certificate as 32 lower-case hexadecimal pairs separated by colons, and credentials of the forms `[A-Za-z0-9._-]{1,32}` and `[A-Za-z0-9_-]{16,64}`. It then joins the relay and carries the connection to that port on `127.0.0.1`, reporting `control` when the person gives control and closing, with `ended` and `by: "person"`, when they end it. Whenever the tunnel stops, it removes the ask. The server stores the password sealed with `crypto_box_seal` to a public key the console derives from its `secret_box_key` and stores on the session as it opens it, so that only the console can open it; it shows the credentials only to the administrator who opened the session, while it is open, and forgets the password when it closes.

`lintune support forward [--listen ADDRESS] RELAY CODE` listens on a loopback address, `127.0.0.1:3390` by default, for one connection from a remote desktop client, and carries it to the session.

A workstation's `ssh_policy` carries `loopback_only: true` for agents of 0.13.0 or later. Its SSH server then listens on `127.0.0.1` and `::1` alone. While a verified grant is in force the applier starts `ssh.service` if it is not running, and stops it once none is, if it started it.

### Session recording

A system whose groups include one the tenant records receives, from agents of 0.20.0, the resource `session_recording`, named `sudo`, with `{server, input, strict}`: the recorder's host name and port, whether keystrokes are recorded as well as output, and whether sudo refuses privilege while the recorder cannot be reached. A system in several recorded groups records keystrokes if any of them asks, and is strict if any is.

The applier writes `/etc/sudoers.d/zz-lintune-recording`, mode 0440, once `visudo` (`visudo.ws` where present) accepts it: `Defaults log_output`, `log_input` if asked, `log_servers = SERVER(tls)`, `log_server_cabundle` the agent's `ca.pem`, `log_server_peer_cert` and `log_server_peer_key` the agent's own certificate and key, `log_server_verify`, `log_server_keepalive`, `log_server_timeout = 30`, and `ignore_iolog_errors` unless strict. Where `update-alternatives --query sudo` shows another provider, it first sets the alternative to `/usr/bin/sudo.ws`, refusing if that is absent, and keeps the previous choice in `/var/lib/lintune/applier/recording.json`; when the resource is withdrawn it removes the file and then restores that choice. It checks every fifteen minutes that the file is in place.

Systems reach the recorder through its gate, `lintune-recorder`, on port 8447: TLS 1.3, requiring a client certificate from LinTune's authority with the client-authentication purpose and a `lintune://system/TENANT/SYSTEM` name, which the gate logs, with the client's address and the bytes each way. It carries each admitted connection to `sudo_logsrvd` on `127.0.0.1:30343`, which speaks sudo's log server protocol inside it. (`sudo_logsrvd`'s own peer check would compare the client's certificate with its host name, which a system's certificate does not carry.) The log server writes each session under `/var/lib/lintune-recorder/io/HOST/SEQ`, compressed, with what is typed at a password prompt left out. The worker takes in each session whose `timing` file the recorder has made read-only, and each left unfinished for a day: it finds the active system by the session's `submithost`, and where several share the name, the one whose groups are recorded; it stores the session's files, with `runenv` and `submitenv` removed from `log.json`, as a gzipped ustar archive under `session/`, with who, as whom, what, where, when, how long and the exit value, and removes the recorder's copy. A session no system or several systems claim is moved to `unmatched/`. Recordings older than `recording_retention_days` (365) are deleted hourly.

### Per-person sessions

A workstation to whose groups, or to whose whole tenant, a session profile applies receives, from agents of 0.21.0, the resource `session_policy`, named `session`, with `{mail?, shares?, login?, logout?, people}`:
- `mail`: `{label, imap_host, imap_port, imap_security, smtp_host, smtp_port, smtp_security, login}`, with each security `ssl` or `starttls` and `login` `email` or `username`; the label a line of at most 60 bytes and the hosts host names;
- `shares`: at most 30 `{name, url}`, the name of the form `[A-Za-z0-9][A-Za-z0-9 ._()-]{0,59}`, unique without regard to case, and the address `smb://`, `davs://` or `nfs://`, a host name, an optional port and a path of the characters `[A-Za-z0-9._~%!$&()*+,;=:-]`, with no `@` and no `..`, at most 300 bytes;
- `login` and `logout`: at most ten `{name, revision, interpreter, body, sha256, timeout}` each, the interpreter `/bin/sh` or `/bin/bash`, the body UTF-8 text of at most 16 KiB with no NUL, `sha256` its digest in lower-case hexadecimal, and the timeout from 5 to 600 seconds;
- `people`: at most 2,000 `{user, name, email?}`, the active people with accounts on the system, each name at most 100 bytes with no control characters, quotes or backslashes.

The server builds it from the profiles applying to the system, those of its groups first and then the tenant's, each by name: the first mail service wins, each share counts once by name, and scripts are the latest approved revision of each, only while the tenant has scripts switched on.

The applier writes, for each person in `people` with an account here whose UID is from 20000 to 59999, `/var/lib/lintune/session/USER.json`, `{user, name, email?, mail?, shares?, login?, logout?, generation}`, owned by root with the person's primary group, mode 0640, in a directory of mode 0711, and removes the files of anyone no longer listed, and all of them when the resource is withdrawn. The helper, `lintune-agent session start|stop`, run as the person by the user unit `lintune-session.service` (part of `graphical-session.target`), refuses to run as root, and reads only a file owned by root and by the person's own group with no write permission for the group or others, which it validates again. At `start` it adds the mail account to Thunderbird's default profile (under `~/snap/thunderbird/common/.thunderbird` where the snap is installed, otherwise `~/.thunderbird`, making `lintune.default` where there is none), once, as `account901`, `server901`, `id901` and `smtp901`, recording the address it was made for in `.lintune-mail`, and leaving a profile alone while Thunderbird holds its lock; it writes each share to `~/.config/gtk-3.0/bookmarks` as `URL NAME`, keeping its own list in `~/.local/state/lintune/session.json` so that it removes only what it added, and runs `gio mount URL` with a 20-second limit and no input, which succeeds only with credentials already in the person's keyring; and it runs the login scripts. At `stop` it runs the logout scripts. A script is written to the person's runtime directory, mode 0700, and run with `systemd-run --user --wait --pipe --collect`, `RuntimeMaxSec` its timeout and `NoNewPrivileges=yes`, or with the timeout alone where the person has no service manager.

The helper reports to the companion's service, as the operation `session-report`, up to twelve items, `{phase, kind, name, revision?, outcome, exit?, output?}`, `kind` `script`, `share` or `mail`, `outcome` `done`, `failed` or `skipped`, and the output cut to 1,000 characters. The service queues it as a request of kind `session` with `report`, keeping a person's last four waiting.

### Advisory data and matching

The server matches inventory against advisory data it holds itself, and sends nothing about the estate anywhere to do so. `lintune-advisories` brings four feeds up to date: Ubuntu's advisories in OSV form (`osv-all.tar.xz` from security-metadata.canonical.com, read as a stream through `xz`, taking only entries modified since the last import and only the releases kept, which are 22.04, 24.04, 26.04 and any the estate runs); CISA's catalogue of known exploited vulnerabilities; EPSS; and end-of-support dates from endoflife.date, with a bundled copy as a fallback. For each CVE it keeps Ubuntu's priority, a CVSS v3 base score computed from the vector, the publication date, and for each release and source package the first free fixed version (ecosystem `Ubuntu:24.04:LTS`) and the first fixed version under subscription (`Ubuntu:Pro:24.04:LTS`); from the security notices, when each fix was published.

A system is matched when its inventory or the data changes. For each source package installed (only the running kernel's, for kernel packages), at the oldest version present, each advisory for the system's release applies if the version is at or after the introduced version and before the fixed one. A flaw is `available` (a free fix exists), `subscription` (only a fix under subscription exists) or `none` (no fix published). It is `exposed` when a package built from the affected source provides a program listening beyond the system itself. A flaw no longer found is kept, resolved, with the time it was resolved; `fix_since` is when the fix was published, or when LinTune first saw it available, so that the time from publication to a running fix can be measured.

The server sends `root_policy` and `ssh_policy` to a system only once someone can still administer it there: an active administrative account in `sysadmin` with a sudo role granted on that system. Until then LinTune manages the system's accounts and leaves root and SSH as it found them, and the console raises an `identity.no_admin` alert for the system.

### SSH user certificates

The signing service holds an Ed25519 SSH certificate authority for each tenant that has one, made with `lintune-rootkey ssh-ca-init`, and publishes its public key in the trust response as `ssh_user_cas`. On `POST /v1/ssh-certificate` it issues a user certificate for a security-key public key only, naming one principal that must end in `-adm`, valid from five minutes ago for between one minute and one day, with the critical option `verify-required` and the extension `permit-pty` alone. Each certificate is written to the signing log. The LinTune server asks for sixteen hours, on behalf of an administrator who has signed in to the self-service portal with two factors; only the worker can reach the signing service.

### Escrow

A tenant may have an escrow key, an X25519 key pair made with `lintune-rootkey escrow-init` and held by the signing service, which publishes the public half in the trust response as `escrow_keys`. On `POST /v1/escrow/open`, with `{tenant, sealed, recipient, reference}`, the signing service opens a deposit sealed to that key and seals its contents again to `recipient`, a public key made for the one retrieval. It never returns the contents in the clear, and it writes each opening to the signing log as `escrow-open`. Only the worker asks, and only for a retrieval that a second global administrator has approved. The console keeps the recipient's secret half, encrypted, until the administrator who asked collects the password; then it is wiped.

The protocol's acceptance and rejection rules are pinned by the conformance vectors described in [conformance.md](conformance.md).

## Enrolment

An enrolment token has the form `lt1.` followed by the unpadded base64url encoding of

```json
{ "u": "https://agent.example.org", "f": "<root fingerprint>", "s": "<secret>" }
```

The address must be HTTPS. The agent then proceeds in this order, and stops at the first failure.

It fetches `GET /agent/v1/trust` without verifying the server's certificate, since it does not yet know which authority to trust. The response contains the roots, the trust statement and the authority certificate. Nothing in it is used unless it verifies.

It finds among the roots the one whose fingerprint is `f`, verifies the trust statement under it, and from then on trusts only the roots the statement lists. It checks that the host in `u` is among `server_names` and that the SHA-256 of the authority certificate is among `ca_sha256`.

Only then does it connect again, pinning that authority and requiring TLS 1.3, and send `POST /agent/v1/enrol` with the secret, a system identifier it has generated, a P-256 certificate request whose common name is that identifier, and its first facts. The server returns the system's certificate, which carries the URI `lintune://system/<tenant>/<id>`, and whether the system is approved or waiting.

`GET /agent/v1/trust` is the one call, besides enrolment, that the server accepts without a client certificate. It is not in Appendix A of the specification, version 0.9, and is added here because without it the agent would have to send the token's secret before knowing whom it was talking to.

## Installing the agent

`lintune-bootstrap` installs the agent on a fresh system, before any LinTune code is present to verify anything. It runs with only what every Ubuntu installation has: Python's standard library, the `openssl` command and apt. It follows the same order of trust as enrolment.

First it fetches the trust bundle and finds the root whose fingerprint the token names. It verifies the trust statement's Ed25519 signature under that root with `openssl pkeyutl -verify -rawin`. It then checks the statement's validity period, the server name and the authority's SHA-256.

Next it fetches `/repo/lintune-archive-keyring.gpg` over TLS 1.3, pinned to that authority, with host name verification. It installs the keyring as the `Signed-By` key of an apt source for `/repo`, and tells apt to verify the repository's TLS against the same authority.

Finally it lets apt install `lintune-agent`. Apt checks the package against the repository's signed `InRelease`. The agent then enrols as above, verifying the trust statement again for itself.

The repository key is therefore trusted because it arrived over a connection authenticated by the root-signed trust statement. A later version of the trust statement may name the repository key's fingerprint directly, so that trust in the repository no longer passes through the transport authority. Adding that field is compatible with existing agents, which ignore fields they do not know.

## Calls after enrolment

All other calls present the agent's client certificate. The server accepts it only if it chains to the transport authority and its SHA-256 is one the server issued to a system that is not retired, and has not been revoked or expired.

| Call | Request | Response |
|:-----|:--------|:---------|
| `GET /agent/v1/heartbeat` | none | `{status, generation, inventory_due, server_time, support}` |
| `GET /agent/v1/manifest` | none | the signed manifest, as above |
| `POST /agent/v1/inventory` | `{facts, packages: [{name, version, arch}]}` | `{ok}` |
| `POST /agent/v1/report` | `{generation, status, detail, at, resources: [{kind, id, outcome, detail}]}` | `{ok}` |
| `POST /agent/v1/certificate/renew` | `{csr_pem}` | `{certificate_pem}` |
| `POST /agent/v1/escrow` | `{kind: "breakglass", rotation, sealed, created_at}`, or `{kind: "disk_recovery", uuid, rotation, slot, sealed, created_at}` | `{ok}` |
| `POST /agent/v1/disks` | the disks report: `{generated, policy, tpm, initrd, volumes: [{uuid, device, mounts, root, luks, cipher, state, slots: [{id, type, owner}], detail, recovery_slot, recovery_in_escrow, recovery_proved, recovery_rotation, tpm, tpm_detail, pcrs}], unencrypted: [{device, mount, fstype}], events: [{seq, at, kind, uuid, detail}]}` | `{ok}` |
| `POST /agent/v1/patching` | a patching report: `{kind, id, snapshot, started, finished, status, detail, upgraded: [{name, from, to, security}], pending, held, checks, services_restarted, services_pending, failed_units, reboot_required, reboot_due}` | `{ok}` |
| `POST /agent/v1/app-config` | the application configuration report, as above | `{ok}` |
| `POST /agent/v1/support/{id}` | `{event}`: `accept`, `connected`, `ended` with the bytes each way, `failed` with `detail`, or `status` | for `accept`, `{grant, token}`, once; otherwise `{state}` |
| `POST /agent/v1/settings` | the settings report: `{generation, evaluated_at, settings: [{id, mode, profile, desired, current, state, detail}], events: [{seq, at, kind, settings, detail}]}` | `{ok}` |
| `POST /agent/v1/companion` | the desktop companion's waiting requests: `{requests: [{id, user, kind, application_id?, topic?, message?, credential?, code?, report?, at}]}`, at most 2 MiB | `{results: {id: {outcome, detail, at}}, offers: {username: [{id, name, publisher, description, kind, state}]}, help: {username: [{id, topic, message, status, reply?, replied_by?, created_at, replied_at?}]}, keys: {username: [{id, code, state, created_at, expires_at}]}, portal}` |

A report's `status` is `applied`, `observed`, `failed` or `refused`.

Inventory facts may include `privileged`: what the agent's privileged half collected and left for the fetcher to send. It carries:
- the sudo policy's non-comment lines;
- authorised SSH keys as type, fingerprint and comment;
- each account's password status (`set`, `empty`, `locked` or `none`);
- the SSH server's effective settings for a fixed list of options;
- members of `sysadmin` and of the groups that amount to root, and last logins;
- `listening`: each TCP port listening, its scope (`all`, `address` or `local`), and the process, program and package behind it, read from the host's network namespace through process 1, since the applier has a namespace of its own;
- `software`: what the package database does not record: `pip`, `npm`, `gem` and `composer` packages installed system-wide, `snap`, `flatpak`, `container` images held by Docker or Podman, and `unknown` programs under `/usr/local/bin`, `/usr/local/sbin` and `/opt` that no package owns, at most 2,000 items;
- `firmware`: whether fwupd answered, and each device with its version and any update on offer.

It never carries a password hash or a key's full text.

`status` in a heartbeat is `pending`, `active` or `retired`; `generation` is the newest generation for which a signed, unexpired manifest is waiting, and is zero for a system that is not active. Errors are returned as `{"error": "…"}` with an appropriate HTTP status.

## The desktop companion

The desktop companion asks the agent's service, `lintune-agent companion`, over the Unix socket `/run/lintune-companion.sock`. Each request is one line of JSON of at most 32 KiB, `{op, application_id?, at?, topic?, message?, credential?, session?, answer?, port?, fingerprint?, username?, password?, report?}`, and each answer one line, `{ok, error?, status?, applications?, fetched_at?, queued?}`; unknown fields are refused. The service takes the caller's UID from `SO_PEERCRED` and answers only UIDs of 1000 and above, each about themselves. Its operations:
- `status`: `{user, managed, hostname, tenant, server_status, last_checkin, healthy, note, agent_version, restart}`, where `healthy` means active and in touch within fifteen minutes, and `restart` is `{needed, since, due, urgent, class, chosen, planned}`;
- `applications`: the person's offers, each with `pending` (`install` or `remove`) while a request waits and `refused` with the server's reason;
- `install` and `remove`, with `application_id`, which must be offered to the person; a newer request replaces an older one for the same application, a person may have ten waiting and the computer fifty, and a request waits at most seven days;
- `restart`, with `at` as `now` or an RFC 3339 time, which must not be after `due`; a time already past means now;
- `help`, with `topic` (`working`, `software`, `access`, `device` or `other`) and `message`, of at most 2,000 characters with no control characters but newline and tab;
- `requests`: the person's requests for help (`status` `sending`, `open`, `answered`, `closed` or `refused`, with `reply`, `replied_by` and `replied_at` once answered) and keys' enrolments (`state` `sending`, `pending`, `confirmed`, `rejected`, `expired` or `refused`), and the portal's address;
- `enrol-key`, with `credential` as `pamu2fcfg -o pam://lintune -i pam://lintune` prints it, with or without the leading username, which must then be the person's own; at most two credentials, each of the form the portal accepts. The service answers with a code of six characters from `ACDEFHJKMNPQRTUVWXY34679`; a newer enrolment replaces one still waiting to be sent.
- `support`: the support sessions asking for, or under way on, the person's own screen, each `{session, admin, reason, user, asked_at, not_after, connected, answer, control, ended, remaining_seconds}`;
- `support-answer`, with `session` and `answer` `view` (with `port`, `fingerprint`, `username` and `password`, checked as the tunnel checks them) or `refused`; a session is answered once, and only by the person it names;
- `session-report`, with `report`, from the person's session helper, as described under per-person sessions;
- `support-control` and `support-end`, with `session`; ending a session not yet answered refuses it, and ending one under way clears its password from the answer. The service removes the answer once the tunnel has removed the ask.

The companion is deployed as the package `lintune-companion`, which the package rules, alone of LinTune's own packages, allow in policy, present or absent, with no version or hold.

The service writes `/var/lib/lintune/companion/outbox.json` and `restart-choice.json` (`{at, user, uid, chosen_at}`), in a directory owned by its account and group `lintune`, mode 2750. The fetcher reads the outbox, sends the waiting requests by `POST /agent/v1/companion` whenever there are any, whenever the system's generation has moved on and otherwise every fifteen minutes, and writes `offers.json` and `results.json` (kept thirty days) to `/var/lib/lintune/companion-in`, owned by `lintune` with group `lintune-companion`, mode 2750. A server without the call answers 404, which the fetcher takes as nothing to do.

The fetcher keeps each person's requests and enrolments, and the portal's address if it is HTTPS, in `people.json` in the same directory, and syncs every five minutes while any request for help is open or any enrolment pending.

The server answers each request with `accepted` or `refused`. A session report is stored in `session_runs`, once for each request's identifier, each script run audited as `session_script.ran` with its exit value and the first 500 characters of its output. A request for help, a session report or a key's enrolment is taken only for an active person who has an account on that system, through a user group granted one of its system groups; it is recorded once however often it is sent, keyed by the system and the request's identifier. A request for help is stored with its topic and message, and audited as `help.requested`. A key's credential is checked as the portal checks a pasted one, refused if already enrolled, and kept as pending for two hours with its code, three at most for a person, audited as `u2f.enrolment_started`; it is added to the person's sign-in credentials only when they type the code in the portal. Install and remove requests are honoured only from an active system, for an active person of the system's tenant whose username matches, who is offered the application on that system; it then records the choice as the portal does, raises the system's generation and audits `companion.app_installed` or `companion.app_removed`. It answers at most fifty requests in a call, and only those with an identifier of 24 hexadecimal characters.

The applier publishes the restart state to `/var/lib/lintune/status/restart.json`, readable by everyone, when it changes. It reads `restart-choice.json` without following a link, and honours it only on a workstation, for the restart pending when it was made, and only if `at` is not after the restart is due: at that moment it restarts with a minute's warning.

## The signing log

The signing service appends one JSON line for every key certificate it serves, manifest it signs and certificate it issues. Each line carries the SHA-256 of the line before it, so that removing or changing a line is evident, and the service refuses to start if the chain does not verify. `GET /v1/log/head` on the service's socket returns the count and the latest hash, which monitoring can record elsewhere.
