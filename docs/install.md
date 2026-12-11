# Installing LinTune

This guide installs a LinTune server on Ubuntu 24.04 or 26.04 LTS and enrols the first system. It uses only packages from Ubuntu's main component. Read [STATUS.md](STATUS.md) first: LinTune is not yet ready for production.

Throughout, `lintune.example.org` is the console's name and `agent.lintune.example.org` is the name agents use. Replace both with your own.

## 1. Packages

```sh
sudo apt install apache2 libapache2-mod-php php-cli php-mysql php-curl php-mbstring php-intl \
                 mysql-server valkey-server golang-go
sudo a2dismod mpm_event && sudo a2enmod mpm_prefork php8.3 ssl headers
```

Build the Go programs on a build machine, not on the server, and copy the binaries across:

```sh
cd core && go build -trimpath -o ../bin/ ./cmd/...
sudo install -m 0755 bin/lintune-signer /usr/sbin/
```

The server's PHP code goes to `/usr/share/lintune/server`, owned by root and not writable by the web server.

## 2. The key ceremony

Carry out the ceremony on a machine that has never been and will never be connected to a network, with the custodians present. Each custodian should be a member of the sysadmin group. The quorum should be at least two and should leave enough custodians that the loss of some does not strand the estate; three of five is a sensible starting point.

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

Give each custodian their active and successor shares on separate media, store the successor shares at a different site, and destroy the `shares` directory. Note the active root's fingerprint from `roots.json`; it goes in the server configuration and in every enrolment token. Take `roots.json`, the online key, the key certificate, the authority, the server certificate and the trust statement to the server. Key certificates expire, so the endorsement is repeated before the ninety days are out.

## 3. The signing service

```sh
sudo useradd --system --home /var/lib/lintune-signer --shell /usr/sbin/nologin --gid www-data lintune-signer
sudo install -d -o lintune-signer -g www-data -m 0750 /etc/lintune/signer /var/lib/lintune-signer
```

Place `roots.json`, `trust.json`, `ca.pem`, `ca.key`, the online key and the key certificate in `/etc/lintune/signer`, owned by `lintune-signer` with mode 0600 for the keys, and write `/etc/lintune/signer/signer.json`:

```json
{ "socket": "/run/lintune/signer.sock", "socket_group": "www-data",
  "roots": "/etc/lintune/signer/roots.json", "trust_statement": "/etc/lintune/signer/trust.json",
  "ca_cert": "/etc/lintune/signer/ca.pem", "ca_key": "/etc/lintune/signer/ca.key",
  "log": "/var/lib/lintune-signer/signing.log", "client_cert_days": 30,
  "tenants": { "acme": { "online_key": "/etc/lintune/signer/online-acme.key",
                         "keycert": "/etc/lintune/signer/keycert-acme.json" } } }
```

Install `packaging/systemd/lintune-signer.service` and start it.

## 4. Database

Fill in `packaging/mysql/grants.sql.in` with four long random passwords, run it as the MySQL administrator, and keep the filled-in copy only as long as it takes to write the server configuration. Copy `server/config/server.example.php` to `/etc/lintune/server.php`, owned by root and group `www-data` with mode 0640, and complete it. Generate `secret_box_key` with `php -r 'echo base64_encode(random_bytes(32)), "\n";'`. Then:

```sh
sudo -u www-data LINTUNE_CONFIG=/etc/lintune/server.php php /usr/share/lintune/server/bin/lintune-migrate
sudo mysql < packaging/mysql/grants-app.sql
```

## 5. Apache

Copy `packaging/apache/lintune-common.conf` to `/etc/lintune/apache/`, the two virtual hosts to `/etc/apache2/sites-available/`, set their names and certificates, and enable them. The agent host uses the certificate made in the ceremony and must have `/etc/lintune/ca.pem` (the authority certificate, not its key). The console host may use a certificate from your usual authority. Restrict the console to your management network with `Require ip`. Check `https://lintune.example.org/api/v1/health`, which reports the database, the signing service and Valkey.

Install and start `packaging/systemd/lintune-worker.service`.

## 6. The first administrator

```sh
sudo LINTUNE_CONFIG=/etc/lintune/server.php php /usr/share/lintune/server/bin/lintune-admin create-tenant acme "Acme Ltd"
sudo LINTUNE_CONFIG=/etc/lintune/server.php php /usr/share/lintune/server/bin/lintune-admin create-admin acme alice alice@example.org global_admin "Alice Smith"
```

At first sign-in the administrator enrols an authenticator and replaces the initial password.

## 7. The first system

In the console, under Enrolment, create a token. On a freshly built Ubuntu system:

```sh
sudo useradd --system --home /var/lib/lintune --shell /usr/sbin/nologin lintune
sudo install -m 0755 lintune-agent /usr/sbin/ && sudo install -m 0755 lintune /usr/bin/
sudo lintune-agent enrol --token 'lt1.…'
sudo systemctl enable --now lintune-fetcher lintune-applier
```

Approve the system in the console. Within a minute it receives its first signed manifest, and its inventory appears.
