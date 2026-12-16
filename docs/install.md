# Installing LinTune

This guide covers four things:

- building the LinTune packages;
- publishing them to a signed repository;
- installing a LinTune server on Ubuntu 24.04 or 26.04 LTS;
- building and enrolling the first systems.

It uses only packages from Ubuntu's main component. Read [STATUS.md](STATUS.md) first: LinTune is not yet ready for production. All times are UTC.

Throughout, two placeholder names are used. Replace both with your own:

- `lintune.example.org` is the console;
- `agent.lintune.example.org` is the name agents use.

The agent name should be used for nothing else.

## 1. Build and publish the packages

On a build machine with Go, `apt-utils` and `gnupg`:

```sh
packaging/deb/build.sh dist
```

This produces `lintune-agent`, `lintune-companion`, `lintune-server`, `lintune-signer`, `lintune-relay` and `lintune-keytools`. Builds are reproducible: anyone building the same commit gets the same `SHA256SUMS`.

Create the repository signing key once, on the build machine, and keep it there:

```sh
gpg --quick-gen-key "LinTune Archive Signing Key <you@example.org>" ed25519 sign 2y
packaging/deb/publish-repo.sh dist repo <key fingerprint>
```

Copy the `repo` directory to `/var/lib/lintune/repo` on the server. It is published at `https://agent.lintune.example.org/repo`. Republish whenever you release.

## 2. The key ceremony

Carry out the ceremony on a machine that has never been, and never will be, connected to a network, with the custodians present. Install `lintune-keytools` there; it has no dependencies.

Each custodian should be a member of the sysadmin group. The quorum should be at least two, and it should leave enough custodians that losing some does not strand the estate. Three of five is a sensible starting point.

```sh
lintune-rootkey init -out ceremony -custodians 5 -threshold 3 \
    -name alice -name bob -name carol -name dave -name erin
lintune-rootkey online-key -out online-acme.key          # prints the public key
lintune-rootkey endorse -roots ceremony/roots.json -root active -tenant acme -days 90 \
    -online-pub '<public key>' -share … -share … -share … -out keycert-acme.json
lintune-rootkey ca-init -out ca
lintune-rootkey ssh-ca-init -out ssh-user-ca-acme.key  # the tenant's SSH user authority
lintune-rootkey escrow-init -out escrow-acme.key       # the tenant's break-glass escrow key
lintune-rootkey secrets-init -out secrets-acme.key     # the tenant's key for secrets in application configuration
lintune-rootkey server-cert -ca-cert ca/ca.pem -ca-key ca/ca.key -name agent.lintune.example.org -out tls
lintune-rootkey trust-statement -roots ceremony/roots.json -ca-cert ca/ca.pem \
    -name agent.lintune.example.org -share … -share … -share … -out trust.json
```

After the ceremony:

- Give each custodian their active and successor shares on separate media.
- Store the successor shares at a different site from the active shares.
- Destroy the `shares` directory.
- Note the active root's fingerprint from `roots.json`. It goes in the server's configuration and in every enrolment token.
- Repeat the endorsement before its ninety days run out, because key certificates expire.
- Keep `escrow-acme.key` for the signing service, which alone holds it, and put a copy under the same split custody as the root shares. Every system's break-glass password is sealed to it, so losing it loses them all; they would then have to be rotated, which happens at each system's next manifest once a new key is in place.
- Keep `secrets-acme.key` for the signing service, which alone holds it, and put a copy under split custody too. Every secret entered in the console is sealed to it; losing it means entering the secrets again.
- Keep `ssh-user-ca-acme.key` for the signing service, which alone holds it. Systems trust the public half, which the signing service publishes and LinTune delivers to them in their manifests.

## 3. Install the server

```sh
sudo apt install mysql-server valkey-server ./lintune-server_*.deb ./lintune-signer_*.deb
```

The packages create an account for each part of the server: `lintune-console`, `lintune-agentapi`, `lintune-worker`, `lintune-portal` and `lintune-signer`. Only `lintune-agentapi` and `lintune-worker` may reach the signing service. Every part except the signer may reach Valkey.

### The signing service

Place these files in `/etc/lintune/signer`, owned by `lintune-signer` with mode 0600:

- `roots.json`;
- `trust.json`;
- `ca.pem` and `ca.key`;
- the online key;
- the key certificate;
- the SSH user authority's key, if the tenant is to have SSH certificates;
- the escrow key, if the tenant is to have break-glass accounts.

Then write `/etc/lintune/signer/signer.json`:

```json
{ "socket": "/run/lintune/signer.sock", "socket_group": "lintune-signclients",
  "roots": "/etc/lintune/signer/roots.json", "trust_statement": "/etc/lintune/signer/trust.json",
  "ca_cert": "/etc/lintune/signer/ca.pem", "ca_key": "/etc/lintune/signer/ca.key",
  "log": "/var/lib/lintune-signer/signing.log", "client_cert_days": 30,
  "tenants": { "acme": { "online_key": "/etc/lintune/signer/online-acme.key",
                         "keycert": "/etc/lintune/signer/keycert-acme.json",
                         "ssh_user_ca": "/etc/lintune/signer/ssh-user-ca-acme.key",
                         "escrow_key": "/etc/lintune/signer/escrow-acme.key",
                         "repository_keys": [], "classic_snaps": [] } } }
```

Start it with `sudo systemctl start lintune-signer`.

### The database and configuration

Fill in `/usr/share/lintune/mysql/grants.sql.in` with five long random passwords and run it as the MySQL administrator.

Copy `/usr/share/lintune/config/*.php` to `/etc/lintune/` and fill them in. `common.php` holds what every part shares and no secrets. Each other file adds one part's database account:

| File | Owner | Mode | Holds |
|:-----|:------|:-----|:------|
| `common.php` | `root:root` | 0644 | Addresses, root fingerprint, sockets |
| `console.php` | `root:lintune-console` | 0640 | Console database account, `secret_box_key`, WebAuthn addresses, attestation roots, the portal's one-time password public key |
| `agent.php` | `root:lintune-agentapi` | 0640 | Agent API database account |
| `worker.php` | `root:lintune-worker` | 0640 | Worker database account |
| `portal.php` | `root:lintune-portal` | 0640 | Portal database account, its own `secret_box_key` (different from the console's), WebAuthn addresses and `otp_secret_key` |
| `admin.php` | `root:root` | 0600 | Schema and shell administration account |

Then create the schema and grant each account its tables:

```sh
sudo php /usr/share/lintune/server/bin/lintune-migrate
sudo mysql < /usr/share/lintune/mysql/grants-app.sql
```

### The Apache instances

```sh
sudo /usr/share/lintune/apache/setup-instances.sh
```

This creates three instances:

- `apache2@lintune-agent`, the agent API and repository, on port 443, running as `lintune-agentapi`;
- `apache2@lintune-console`, the console, on port 8443, running as `lintune-console`;
- `apache2@lintune-portal`, the self-service portal, on port 8445, running as `lintune-portal`.

Set the server names and certificates in `/etc/apache2-lintune-*/sites-available/`. The agent instance must use the certificate made in the ceremony and must have `/etc/lintune/ca.pem`: the authority's certificate, never its key. The console may use a certificate from your usual authority. Restrict the console to your management network with `Require ip`. The portal is for everyone who uses the estate and may face the internet; give it its own name and a certificate from your usual authority, and if it is to be reached on port 443, give it an address of its own or place it behind your reverse proxy. Set `LINTUNE_PORTAL_PORT` when running `setup-instances.sh` to change its port.

Start the three instances and the worker:

```sh
sudo systemctl start apache2@lintune-agent apache2@lintune-console apache2@lintune-portal lintune-worker
```

`https://lintune.example.org:8443/api/v1/health` then reports the database, Valkey, the worker and the signing service.

## 4. The first administrator

```sh
sudo php /usr/share/lintune/server/bin/lintune-admin create-tenant acme "Acme Ltd"
sudo php /usr/share/lintune/server/bin/lintune-admin create-admin acme alice alice@example.org global_admin "Alice Smith"
```

At first sign-in, the administrator enrols an authenticator and replaces the initial password. Further administrators are added from the console. Add a second global administrator early: the changes that give root need two.

## 5. Building systems

**Zero-touch.** In the console, open Builds, choose what to build and download the autoinstall file. Write it to a small second USB stick whose filesystem is labelled `CIDATA`, as a file named `user-data` beside an empty file named `meta-data` (the cloud-init NoCloud format the Ubuntu installer reads), and boot the machine from unmodified Ubuntu installation media with both sticks attached. The same file can be served over the network to a netboot install instead. The machine installs itself, enrols at first boot, and appears under Builds with its progress.

**One command.** On a system already installed by hand, create a token under Enrolment and run:

```sh
sudo lintune-bootstrap --token 'lt1.…'
```

Take `lintune-bootstrap` from the `lintune-agent` package or from `server/resources` in the source. It checks the server against your root before it installs anything.

Register machines in advance under Assets, by serial number with their role. They then go to the right place without anyone touching them.

## 6. Adopting existing systems

Systems that were built by other means are adopted in observe mode. Create a token under Enrolment with "Adopt existing systems in observe mode" ticked, and enrol the systems with it. Their agents report what they find and change nothing.

Each system's Discovery page shows:
- other management tools;
- accounts to be matched;
- sudo rules;
- SSH keys and settings;
- repositories and services.

Each group's page shows what its members share and where they differ. When a system is ready, take it over from its page.

## 7. Alerts and notifications

Alerts are raised and cleared by the worker, which also sends notifications. To send them:

- Set `notifications.from`, and the SMTP relay if it is not this machine, in `/etc/lintune/common.php`.
- Give `console.php` and `worker.php` the same `notify_key`, made with `php -r 'echo base64_encode(random_bytes(32)), "\n";'`.
- Create rules under Alerts.

A Matrix rule needs:
- the room's identifier;
- the homeserver's address;
- the access token of an account that may post to the room.

A webhook receiver should check `X-LinTune-Signature: t=<time>,v1=<hex>`, an HMAC-SHA256 over `<time>.<body>` with the rule's secret, and refuse times more than five minutes old.

## 8. Monitoring LinTune

To publish metrics for Prometheus, make a token and put its SHA-256 in `console.php` as `metrics_token_sha256`:

```sh
t=$(openssl rand -hex 32); printf %s "$t" > scraper.token; printf %s "$t" | sha256sum
```

The scraper then reads `https://lintune.example.org:8443/api/v1/metrics` with `Authorization: Bearer <token>`. For Nagios and compatible systems:

```sh
/usr/lib/nagios/plugins/check_lintune -u https://lintune.example.org:8443 -t /etc/nagios/lintune.token
```

## 9. Backups and restore drills

On a separate machine, which will be the drill host, create the backup key pair. Keep its private half there, and on offline media.

```sh
gpg --quick-gen-key "LinTune backups <you@example.org>" ed25519 sign never
gpg --quick-add-key <fingerprint> cv25519 encr never
gpg --armor --export <fingerprint> > backup-recipient.asc
```

Copy `backup-recipient.asc` to `/etc/lintune/` on the server. `lintune-backup.timer` then makes a backup every night in `/var/backups/lintune`, or wherever `/etc/lintune/backup.conf` names. Copy the backups off the server, and keep one copy where it cannot be changed.

On the drill host, install `lintune-server` (it carries the drill), MySQL and the backup key. Then enable `lintune-restore-drill.timer`, which restores the latest backup into a scratch database each month and checks it. With `--record` and an `/etc/lintune/admin.php` that reaches the live database, the result appears on the server's Health page and in its metrics. Without that, read the drill's own report. To run a drill by hand:

```sh
sudo /usr/share/lintune/server/bin/lintune-restore-drill /var/backups/lintune/lintune-backup-<time>.tar.gpg
```

The signing keys are not in these backups. Back them up separately, wrapped and under split custody, as the design specification describes.

## 10. People, access and privilege

People are added under **People** in the console. Each is given a username, a numeric ID from 20000 that is never issued again, and an enrolment code, shown once. Give the code to the person by a separate channel. In the self-service portal they choose their password, set up an authenticator app and keep ten recovery codes; from then on they change or reset their own password there, with their authenticator.

Access is given to user groups, not to people. Under **Access**, create user groups, add people to them, and grant each group the system groups whose machines its members may log in to. A change reaches each system at its next check-in. Withdrawing a grant, disabling a person or deleting one disables their accounts at once; deleted accounts are removed after the retention period, thirty days unless changed, and accounts unused for ninety days are disabled. Both periods, and whether a removed account's home directory is kept, are set on the People page.

Those who administer systems are given a second account, their username with `-adm` added, in the `sysadmin` group. Under **Access**, create a sudo role (for example `ALL`, or a list of commands) and grant it to `sysadmin` on the systems they administer. Both the administrative account and the sudo grant need a second global administrator's approval under **Approvals**. The administrator then sets the administrative account's password in the portal; sudo asks for it.

Once a system has an active administrative account with a sudo role, LinTune closes root there: it locks root's password, limits `su` to `sysadmin`, and empties `sudo`, `admin`, `lxd`, `docker` and the other groups that amount to root. Before you grant the first sudo role on systems you have adopted, check their discovery reports for accounts that rely on those groups, and move the people concerned to LinTune.

SSH works the same way on every system LinTune has closed. The SSH server accepts only certificates from the tenant's SSH authority, for keys held on a security key, for `sysadmin`. Each administrator makes a key once, with the security key plugged in:

```sh
ssh-keygen -t ed25519-sk -O verify-required -O resident -C "alice-adm"
```

They register the public half in the portal, and each working day collect a certificate there, valid for sixteen hours, and save it beside the key as `id_ed25519_sk-cert.pub`. `ssh alice-adm@server` then asks for the security key's PIN and a touch.

The roles of console administrators now include **People administrator**, who manages people and user groups but cannot grant access to systems, create sudo roles or approve. Global administrators can do all of these.

## 11. Security keys, workstation sign-in and the break-glass account

**Configuration.** Security keys sign in by WebAuthn, which binds each registration to a host name. Set `webauthn` in `console.php` and `portal.php` to each one's host name (`rp_id`) and the full addresses it is reached at (`origins`), and do not change them afterwards: keys registered for one name do not work at another.

Issuing needs an attestation root. Download Yubico's FIDO attestation root from Yubico's PKI page, check its fingerprint against the one Yubico publishes, and save it as `/etc/lintune/attestation-roots.pem` (mode 0644), or wherever `attestation_roots` in `console.php` points. LinTune ships none, and issues no key until one is pinned.

For YubiKey one-time passwords at the portal, make a key pair and put each half where it belongs:

```sh
sudo php /usr/share/lintune/server/bin/lintune-admin otp-keypair
```

The public half goes in `console.php` as `portal_otp_public_key` and the secret half in `portal.php` as `otp_secret_key`. The console seals each key's one-time password secret to the portal at issue and keeps nothing it can read.

**Issuing keys.** Under **Security keys**, set the lowest firmware you accept (5.7.0 unless you choose otherwise; YubiKeys older than that are affected by EUCLEAK). At the issuing station, plug in the key, read its serial number, model and firmware with `ykman info`, enter them, choose its holder, and press the button. The key proves it is genuine and is recorded. If you chose to programme its one-time password slot, run the command shown, once, with the key still plugged in. Issue two keys to each person where you can, one carried and one kept safe.

**Workstation sign-in.** Workstations need `libpam-u2f`, which the specification approves by name from Ubuntu's universe component for every role, and `pamu2fcfg` to enrol keys; put both in the build. Mark each workstation's class on its page. People enrol their key in the portal: with the key plugged in to a LinTune workstation, they run

```sh
pamu2fcfg -o pam://lintune -i pam://lintune
```

and paste the line it prints. From the next check-in, every sign-in asks for a touch after the password. Once everyone has a key enrolled, turn on **Require a security key at every workstation sign-in**; until then, those without one sign in with their password alone. Someone who has left their key at home can be given up to a day without it on one workstation, from their page, with a second global administrator's approval.

**Console and portal sign-in.** Each administrator registers a key on their profile, confirming with a code from their authenticator app; from then on the app is refused and the key is their second factor. People register their keys for the portal on their own page there. If an administrator loses every key, another global administrator can reset their second factor, or the shell can:

```sh
sudo php /usr/share/lintune/server/bin/lintune-admin reset-mfa acme alice
```

**The break-glass account.** Once the escrow key is in place, every system makes its break-glass account at its next check-in and deposits the sealed password. To retrieve one, open the system's page, give a reason and ask; a second global administrator approves under **Approvals**; the password is then shown once to the administrator who asked, who logs in as `breakglass` at the machine. It is changed four hours later, unless the tenant has chosen otherwise, or as soon as the account is used. Every retrieval raises a critical alert.

**Leases and end dates.** Give a contractor an end date on their page. For laptops, set a lease on their system group: their accounts then stop working that many days after the laptop last reached LinTune, and start again when it checks in.

## 12. Applications

**Repositories.** Systems take packages from the Ubuntu archive, snaps from the Snap Store, and anything else only from repositories you add under **Applications, Repositories**. For each, obtain the publisher's public signing key, check its fingerprint against the one the publisher gives by a separate route, and paste it in armoured form. The signing service will sign a repository only once its operator has added the key's fingerprint to `repository_keys` for the tenant in `signer.json` and restarted it:

```sh
gpg --show-keys --with-colons publisher-key.asc | awk -F: '/^fpr/ {print $10; exit}'
```

The repositories page shows, for each key, whether the signing service names it. The same goes for snaps that need classic confinement, which are named in `classic_snaps`.

**The catalogue and assignments.** Add each application to the catalogue, then assign it to a system, a system group or every system as required, available or prohibited. Make new assignments in audit mode first, or to a small group: until update rings and maintenance windows arrive with daily patching, a required application is installed at each system's next check-in. Each system's page links to its effective applications, which show what every assignment asks of it and what the agent reported. Give system groups priorities where their assignments may disagree.

**Self-service.** An application assigned as available to workstations appears in the self-service portal for each person with an account on them, who can install it and remove it again.

**The component policy.** Under **Applications**, choose strict to install packages from main and restricted only, and list by name the universe packages you approve, such as `libpam-u2f` and the Nextcloud desktop client.

Agents must be 0.6.0 or later to receive software; update them from the LinTune repository first.

## 13. Patching

Systems patch only under a patching policy. Under **Applications, Patching**, create at least two: a pilot policy for a handful of representative systems, and a broad policy for the rest, each with its maintenance window in UTC, the day for updates other than security updates, and the restart limits, three days for workstations and seven for servers unless you choose otherwise. Assign the broad policy to every system and the pilot policy to a pilot group; a system patches under the policy assigned most specifically to it.

The first snapshot is taken as soon as a policy exists, and one each day after. Pilot systems install it in their window; once they have reported, the health gate promotes it, and the rest install it in theirs. If the gate halts a snapshot you are told; look at the pilot systems' patching pages, then promote it or leave it halted. The threshold of pilot failures the gate tolerates, 10 per cent, is a column of the tenant (`gate_failure_percent`).

Systems need outbound HTTPS to `snapshot.ubuntu.com` as well as to the archive. Install `needrestart`, from Ubuntu's main component, on every system, so that services still running replaced code are found and restarted, and `fwupd`, also in main, so that firmware is inventoried and updated in the window. Agents must be 0.7.0 or later to patch.

For a fix that cannot wait, use **Expedite an update** on the patching page; a second administrator approves it under **Approvals**, and it is applied at each system's next check-in.

## 14. Vulnerability management

The advisory data is imported by `lintune-advisories.timer`, which the server package enables, four times a day. The first import reads the whole of Ubuntu's OSV archive, about 70 MB compressed, and takes a few minutes; later imports take only what changed. To run it at once:

```
sudo systemctl start lintune-advisories.service
journalctl -u lintune-advisories.service
```

The server needs outbound HTTPS to `security-metadata.canonical.com`, `www.cisa.gov`, `epss.empiricalsecurity.com` and `endoflife.date`. For an installation without internet access, place the four files on the server by another route, keep them up to date, and name them in `/etc/lintune/worker.php` under `advisories` (`osv`, `kev`, `epss`, `lifecycle`); a feed given as a local path is imported whenever the file changes. The lifecycle file for an offline installation takes the form of `/usr/share/lintune/server/data/lifecycle.json`.

The import keeps the releases 22.04, 24.04 and 26.04, and any other release the estate runs. Under **Applications, Vulnerabilities**, set the time allowed to apply a fix for each severity; Cyber Essentials allows at most 14 days for critical and high. Agents must be 0.8.0 or later to report source packages, listening services, software outside the package manager and firmware; systems with older agents are matched less precisely, by binary package names.

To roll a required application out in stages, choose **Staged** when assigning it. Systems patching under a pilot policy receive it first; the rest install it in their windows once the pilots have it.

## 15. Operating system configuration

Under **Configuration**, create a profile, tick the settings it should set and give their values, and save it. Assign it in audit mode first: each agent then reports, on the system's **Configuration** page, which settings already hold and which differ, and changes nothing. Use **Simulate** before saving a revision or making an assignment, to see what would change on each system. When the differences are understood, remove the audit assignment and assign the profile in enforce mode.

Agents must be 0.9.0 or later. Install `nftables` for the host firewall (it is on Ubuntu servers by default), `auditd` for audit rules, and `libpam-pwquality` for the password quality rules to apply. Try lockout after failed sign-ins on a pilot group first: it changes the PAM stack through `pam-auth-update`. A firewall profile must include the rules for any inbound access you rely on, SSH administration among them; the connectivity guard protects only the system's connection to LinTune.

## 16. Standard configurations and exceptions

Under **Systems, Standard configurations**, open Cyber Essentials, Level 1 or Level 2 to see every setting it contains for workstations and servers, the requirement each serves, and what each would affect. Assign it to a group or to every system: it is always assigned in audit mode. Once the agents have checked in, its readiness view shows what is met and what would change on each system. Set the values your organisation varies under **Values this organisation sets**, then choose **Enforce**. Cyber Essentials and a level of hardening can be assigned together; between standards the stricter value applies.

Level 2 disables squashfs, on which snap packages depend, and Thunderbolt, on which docks depend; Level 1 refuses IPv6 router advertisements and enables strict reverse-path filtering. Read what the readiness view says each change would affect before enforcing either on workstations or on servers that route traffic. On servers, the standards' firewall opens SSH alone; add the rules for the services each server provides, in the standard's values or in a profile.

Where a system cannot meet a setting, choose **Ask for an exception** beside it, give the reason, the administrator who owns the risk and an expiry date within a year, and have a second global administrator approve it under **People, Approvals**. The owner is told by mail a week before it ends. The worker sends that notice through the relay set up in section 7.

## 17. Disk encryption

Agents must be 0.11.0 or later, with `cryptsetup` installed (it is on every Ubuntu system with an encrypted disk). The tenant needs an escrow key, made at the key ceremony with `lintune-rootkey escrow-init`, as for break-glass passwords.

Under **Systems, Disk encryption**, create a policy and assign it. Choose TPM binding for workstations and laptops; on Ubuntu 24.04 only volumes other than the root can be unlocked by the TPM at boot, and the root volume is reported as such. Choose to keep each volume's own methods for servers that unlock by passphrase or over the network. Set the days out of contact after which TPM unlocking is withdrawn only for portable machines.

LinTune needs one way into each existing encrypted volume. At each machine, an administrator runs `sudo lintune disk handover /dev/nvme0n1p3` (the device holding the LUKS volume; `lintune disk status` lists them) and types the volume's passphrase or a recovery key that opens it now. The passphrase is not kept and its key slot is left in place. Within a minute the agent adds its recovery key and deposits it, sealed. Once the disks page shows the recovery key in escrow, the old passphrase may be removed by hand with `systemd-cryptenroll --wipe-slot`, if the organisation wants none known to people.

To read a recovery key, open the system's **Disks** page, choose **Read the recovery key** on the volume and give the reason; a second global administrator approves it under **People, Approvals**, and the administrator who asked sees it once. The system replaces it after the break-glass rotation time.

## 18. Application configuration

Agents must be 0.12.0 or later. For secrets, the tenant needs a secrets key, made with `lintune-rootkey secrets-init` and named as `secrets_key` in the tenant's entry in `/etc/lintune/signer.json`. Restart the signing service, and the console learns the key from the worker within a minute.

Under **Applications, Application configuration**, create a profile for an application and add its items:
- keys to set in its configuration file, each written as its parts separated by `/`, such as `PHP / expose_php`;
- whole files;
- templates.

Under **Applications, Variables and secrets**, set the values templates use, for every system, a group or one system. Set secrets there too: a secret cannot be shown again, by anyone, and is changed by setting it again.

Assign the profile in audit mode first. Each system's **Application configuration** page then shows what would be set and what is there now. When it is right, assign it in enforce mode. A change the application's own check refuses is put back, and appears on the system's page and as an alert. The applications LinTune can configure, and what each allows, are listed on the application configuration page. A new application is added by contributing its definition to `core/catalogue/applications.json`.

## 19. Remote support

Install `lintune-relay` on the server whose name agents already reach, or on another host they can reach. Give the relay its configuration in `/etc/lintune/relay/`, readable by root and the `lintune-relay` group only. It needs four things:
- the server's TLS certificate and key, for the agent address's name;
- LinTune's certificate authority, `ca.pem`;
- the roots, `roots.json`, from the key ceremony;
- `relay.json`, from `/usr/share/doc/lintune-relay/relay.json.example`.

It needs no signing key, and must be given none. Open its port, 8446 by default, to managed systems and to sysadmins, and start it with `systemctl enable --now lintune-relay`. Then set `support_relay` in `common.php` to the name and port that agents and sysadmins use.

To help someone, open the system's page, choose **Remote support**, and give the reason, whom it is for and how long it may last. The console shows a command once. From a machine with the `lintune` command and LinTune's `ca.pem`, run it, putting your administrative account in place of `you-adm`. SSH then asks for your security key as always. End the session in the console when you are done, or let it expire.

To help someone at their desktop, open the workstation's **Remote support** page, choose **A person's desktop**, the person, the reason and how long, up to two hours. The workstation needs agent 0.19.0 or later and the desktop companion running in the person's session; GNOME Remote Desktop, part of Ubuntu's desktop, does the sharing. Keep the code the console shows. The person is asked, with your name and the reason; once they allow it, reload the page to see the user name, password and certificate fingerprint their computer made for the session. Then run the forward command the console showed, which listens on `127.0.0.1:3390`, and point any remote desktop client there, checking the certificate's fingerprint, for example with `xfreerdp /v:127.0.0.1:3390 /u:USER /p:PASSWORD /cert:fingerprint:sha256:FINGERPRINT`. You see their screen; you can use it only if they also agree to give you control. They can end the session at any moment. A session carries one connection, so if your client disconnects, open another.

## 20. The desktop companion

The desktop companion is for workstations. Its package, `lintune-companion`, is published in the same repository as the agent, which every enrolled system already uses, and needs Python, GTK 4 and libadwaita from Ubuntu's main archive. Add it to the application catalogue as a Debian package named `lintune-companion`, with no repository of its own, and assign it as required to your workstation groups. On its next check-in each workstation installs it; it creates the account `lintune-companion` and its two directories, enables `lintune-companion.socket`, and adds the companion to everyone's desktop session at login.

The companion shows its icon in the system tray through the AppIndicator extension, which Ubuntu's desktop enables by default. Where the extension is turned off, the companion still runs: people find **LinTune** in their applications and still receive its notices.

People choose when their computer restarts from the companion, within the number of days the patching policy allows. Applications they install from it are those you make available, exactly as in the portal; each request is in the audit record as `companion.app_installed` or `companion.app_removed`.

People ask for help from the companion, and their requests wait in the console under **Systems**, **Help requests**. So that someone hears of them, add a notification rule for the event type `help.requested` with a minimum severity of information. Set `portal_url` in `/etc/lintune/common.php` to the portal's address, so that the companion can send people there to confirm a security key they enrol from their computer; the companion recommends the `pamu2fcfg` package, from universe, which enrolling a key needs.

## 21. Session recording

To record what is done through sudo on chosen groups of systems, install `lintune-recorder` on the LinTune server itself, whose worker takes the recordings in. It runs two services: sudo's own log server, `sudo_logsrvd`, on the loopback address, as the account `lintune-recorder`, whose group the worker joins; and LinTune's gate in front of it, as the account `lintune-recorder-gate`, which takes the systems' TLS connections. Give the log server `/etc/lintune/recorder/sudo_logsrvd.conf`, from `/usr/share/lintune-recorder/sudo_logsrvd.conf.example`, readable by root and the `lintune-recorder` group only. Give the gate, in `/etc/lintune/recorder-gate/`, readable by root and the `lintune-recorder-gate` group only:
- the server's TLS certificate and key, as `server.pem` and `server.key`, for the name systems reach the recorder at, which may be the agent address's;
- LinTune's certificate authority, `ca.pem`;
- `gate.json`, from `/usr/share/lintune-recorder/gate.json.example`.

Open port 8447 to managed systems, and start both with `systemctl enable --now lintune-recorder-logsrvd lintune-recorder`. Then set `recorder` in `common.php` to the name and port, such as `agent.lintune.example.org:8447`, and restart the worker so that it joins the recorder's group.

To record a group, open **Systems**, **Session recording**, choose the group, whether keystrokes are recorded as well as output, and what happens while the recorder cannot be reached: by default privilege is refused, which keeps the record whole; the other choice lets commands run unrecorded. Confirm with your second factor. The group's systems begin recording at their next check-in. Where sudo-rs provides sudo, as from Ubuntu 25.10, the agent switches to the original sudo, which the `sudo` package still installs, for as long as recording is in force.

Recordings appear under **Session recording** and on each system's page, for global administrators and auditors, within a minute of the session ending. Each plays back in the page and downloads for `sudoreplay`. They are kept for a year; set `recording_retention_days` in `common.php` to change that. Sessions the worker cannot place on a single system are kept aside in `/var/lib/lintune-recorder/io/unmatched/` for you to look at.

## 22. Mail, shares and scripts at sign-in

What people find set up when they sign in to a workstation is set on **Systems**, **Sign-in, mail and shares**. It needs agent 0.21.0 or later and the desktop companion, whose package enables the user unit `lintune-session.service` for every graphical session; it does not apply to servers.

Add a session profile and open it. Give your mail service's incoming (IMAP) and outgoing (SMTP) servers, their ports and encryption, a label people will see, and whether they sign in with their address or account name; each person's account is then added to Thunderbird once, with their own address and name from the directory, and Thunderbird asks for their password the first time. Each person therefore needs an email address in the directory. List the shares one a line, as `Finance = smb://files.example.org/finance`, using `smb://`, `davs://` or `nfs://`, and never a user name or password in the address: people find them in the Files sidebar, give their own credentials the first time, and let their keyring remember them, after which the share is mounted each time they sign in. Then apply the profile to every workstation or to system groups; a group's profile comes before the one for every workstation.

Login and logout scripts are off until a global administrator switches them on, from the same page, with a fresh second factor. A script is proposed on its profile's page, with when it runs, its interpreter, its time limit and its text, and is sent to workstations only once a global administrator other than its author has approved it, again with a second factor; a change is a new revision, which waits for approval in its turn while the previous one stays in force. Scripts run as the person signing in or out, never as root. What they printed and how they ended, and the shares and mail account set up, appear on each workstation's **Sign-ins** page within a check-in, and every script run is in the audit record as `session_script.ran`.
