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

This produces `lintune-agent`, `lintune-server`, `lintune-signer` and `lintune-keytools`. Builds are reproducible: anyone building the same commit gets the same `SHA256SUMS`.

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

## 3. Install the server

```sh
sudo apt install mysql-server valkey-server ./lintune-server_*.deb ./lintune-signer_*.deb
```

The packages create an account for each part of the server: `lintune-console`, `lintune-agentapi`, `lintune-worker` and `lintune-signer`. Only `lintune-agentapi` and `lintune-worker` may reach the signing service. Every part except the signer may reach Valkey.

### The signing service

Place these files in `/etc/lintune/signer`, owned by `lintune-signer` with mode 0600:

- `roots.json`;
- `trust.json`;
- `ca.pem` and `ca.key`;
- the online key;
- the key certificate.

Then write `/etc/lintune/signer/signer.json`:

```json
{ "socket": "/run/lintune/signer.sock", "socket_group": "lintune-signclients",
  "roots": "/etc/lintune/signer/roots.json", "trust_statement": "/etc/lintune/signer/trust.json",
  "ca_cert": "/etc/lintune/signer/ca.pem", "ca_key": "/etc/lintune/signer/ca.key",
  "log": "/var/lib/lintune-signer/signing.log", "client_cert_days": 30,
  "tenants": { "acme": { "online_key": "/etc/lintune/signer/online-acme.key",
                         "keycert": "/etc/lintune/signer/keycert-acme.json" } } }
```

Start it with `sudo systemctl start lintune-signer`.

### The database and configuration

Fill in `/usr/share/lintune/mysql/grants.sql.in` with four long random passwords and run it as the MySQL administrator.

Copy `/usr/share/lintune/config/*.php` to `/etc/lintune/` and fill them in. `common.php` holds what every part shares and no secrets. Each other file adds one part's database account:

| File | Owner | Mode | Holds |
|:-----|:------|:-----|:------|
| `common.php` | `root:root` | 0644 | Addresses, root fingerprint, sockets |
| `console.php` | `root:lintune-console` | 0640 | Console database account, `secret_box_key` |
| `agent.php` | `root:lintune-agentapi` | 0640 | Agent API database account |
| `worker.php` | `root:lintune-worker` | 0640 | Worker database account |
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

This creates two instances:

- `apache2@lintune-agent`, the agent API and repository, on port 443, running as `lintune-agentapi`;
- `apache2@lintune-console`, the console, on port 8443, running as `lintune-console`.

Set the server names and certificates in `/etc/apache2-lintune-*/sites-available/`. The agent instance must use the certificate made in the ceremony and must have `/etc/lintune/ca.pem`: the authority's certificate, never its key. The console may use a certificate from your usual authority. Restrict the console to your management network with `Require ip`.

Start the two instances and the worker:

```sh
sudo systemctl start apache2@lintune-agent apache2@lintune-console lintune-worker
```

`https://lintune.example.org:8443/api/v1/health` then reports the database, Valkey, the worker and the signing service.

## 4. The first administrator

```sh
sudo php /usr/share/lintune/server/bin/lintune-admin create-tenant acme "Acme Ltd"
sudo php /usr/share/lintune/server/bin/lintune-admin create-admin acme alice alice@example.org global_admin "Alice Smith"
```

At first sign-in, the administrator enrols an authenticator and replaces the initial password. Further administrators are added from the console.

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
