# www.lintune.com

The project's website. It is one page about LinTune, a privacy page, and a mailing list on which people ask to be told when LinTune is released and when LinTune Cloud opens.

The site is PHP with no framework, served by Apache, with the mailing list in MySQL. It loads nothing from any other host: Bootstrap and Font Awesome are copied from the console's vendored copies by `build.sh`, and the two typefaces (Schibsted Grotesk and Martian Mono, under the SIL Open Font Licence) are in `public/assets/fonts`. It has three themes, light, dark and VT100, like the console. Every page works without script; the only script applies and switches the theme.

## How the mailing list works

Joining is double opt-in. A visitor gives an address, chooses how they would like to run LinTune, and ticks a box agreeing to hear about the release. The address is stored as pending, with the SHA-256 hash of a random link, and the link is sent to it. The address joins the list only when someone opens that link and presses the button on the page; opening the link alone changes nothing, so that a mail scanner following links cannot confirm an address. Pending addresses are deleted after seven days by a daily timer.

The form says the same thing whether or not the address is already on the list, and sends nothing to an address already confirmed, so it cannot be used to find out who is on the list. A form is accepted only with a token bound to a cookie that only this host sends back, posted between three seconds and two hours after the page was shown, and with a hidden field left empty. Requests are limited to five an hour from one network address (an IPv6 /64) and three a day for one email address, counted by keyed hashes that are deleted after a day.

Each message after confirmation carries a link to leave, derived from the subscriber's number with a keyed MAC, so no secret is stored for it. Mail programs that offer one-click unsubscribe (RFC 8058) can use it directly. Leaving deletes the address.

## Layout

| Path | What it is |
|---|---|
| `public/index.php` | The only script the web server runs; it routes every page |
| `public/assets` | Styles, the theme script, typefaces, the seal and screenshots |
| `src/Site.php` | Configuration, the database, form tokens, rate limits, the list and mail |
| `templates` | The page layout, the home page, messages and the privacy page |
| `bin/prune.php` | Deletes unconfirmed addresses and old request counts; run daily |
| `bin/export.php` | Writes the confirmed addresses as CSV, each with its own link to leave |
| `bin/announce.php` | Sends the release announcement to the list |
| `sql` | The schema and the site's database account |
| `config/config.example.php` | The configuration, to be installed outside the document root |
| `apache`, `systemd` | The Apache site and the daily timer |
| `tests/smoke.sh` | Joins, confirms and leaves through the real pages, with the refusals on the way |

## Deploying on Ubuntu

These steps assume a server of its own running Ubuntu 26.04 LTS or 24.04 LTS, with DNS for `lintune.com` and `www.lintune.com` pointing at it.

Install the packages, and allow only web traffic and SSH:

```
sudo apt install apache2 libapache2-mod-php php-mysql mysql-server postfix certbot python3-certbot-apache
sudo a2enmod ssl headers rewrite
sudo ufw allow OpenSSH && sudo ufw allow 'Apache Full' && sudo ufw enable
```

Build and install the site. Its files are owned by root and only readable by Apache, which can write nothing:

```
website/build.sh
sudo install -d -o root -g root -m 0755 /var/www/lintune.com
sudo rsync -a --delete --chown=root:root --chmod=D755,F644 website/public website/src website/templates website/bin /var/www/lintune.com/
sudo chmod 0755 /var/www/lintune.com/bin/*.php
```

Create the database and its account. Edit `sql/grants.sql` first to give the account a long random password (`openssl rand -base64 30`):

```
sudo mysql < website/sql/schema.sql
sudo mysql < website/sql/grants.sql
```

Install the configuration and fill it in: the database password, a secret from `openssl rand -hex 32`, the sender addresses, and the operator's postal address for the privacy page. Keep the secret: changing it breaks the links to leave the list that have already been sent.

```
sudo install -d -o root -g www-data -m 0750 /etc/lintune-website
sudo install -o root -g www-data -m 0640 website/config/config.example.php /etc/lintune-website/config.php
sudoedit /etc/lintune-website/config.php
```

Install the Apache site, obtain certificates, and start the daily tidy:

```
sudo install -m 0644 website/apache/lintune.com.conf /etc/apache2/sites-available/
sudo a2dissite 000-default && sudo a2ensite lintune.com
sudo certbot certonly --apache -d lintune.com -d www.lintune.com
sudo systemctl reload apache2
sudo install -m 0644 website/systemd/lintune-website-prune.* /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now lintune-website-prune.timer
```

In `/etc/php/*/apache2/php.ini`, set `disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec` and `allow_url_fopen = Off`; the site uses none of them, and `mail()` is unaffected.

## Mail

The site hands mail to the local mail system with `sendmail`. Configure Postfix to send only (`inet_interfaces = loopback-only`), and publish the records that let receiving servers trust it: an SPF record for `lintune.com` naming this server, a DKIM key (with `opendkim`), and a DMARC policy. Without them, confirmation messages are likely to be filed as spam. To send through a relay instead, set Postfix's `relayhost`; if the relay is a third party, name it on the privacy page.

## Sending the announcement

Write the subject in one file and the message, in plain text, in another, then see how many addresses it would go to before sending:

```
sudo -u www-data php /var/www/lintune.com/bin/announce.php --to=both subject.txt body.txt
sudo -u www-data php /var/www/lintune.com/bin/announce.php --send --to=both subject.txt body.txt
```

`--to=self` reaches those who chose to host it themselves or both, `--to=cloud` those who chose LinTune Cloud or both. Each message carries its own link to leave. To use another mailing service, `bin/export.php` writes the list with each address's link.

## Testing

`website/tests/smoke.sh` creates a scratch `lintune_site` database, serves the site with PHP's built-in server and walks through joining, confirming and leaving, including the refusals and the rate limit. It drops and recreates the database and its account, so run it only where the list holds nothing that matters. CI runs it on every change.

## Data protection

The privacy page is built from the `operator` section of the configuration. Check it says who controls the list, how to reach them, and, if a mail relay or anything else outside your own server handles the addresses, that too. The Apache site keeps no access log, because one would record visitors' network addresses; turn it on only with a short rotation if it is needed.
