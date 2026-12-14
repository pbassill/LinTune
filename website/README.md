# www.lintune.com

The project's website. It is one page about LinTune, a privacy page, and a mailing list on which people ask to be told when LinTune is released and when LinTune Cloud opens.

The site is PHP with no framework, served by Apache, with the mailing list in MySQL. It loads nothing from any other host: Bootstrap and Font Awesome are copied from the console's vendored copies by `build.sh`, and the two typefaces (Schibsted Grotesk and Martian Mono, under the SIL Open Font Licence) are in `public/assets/fonts`. It has three themes, light, dark and VT100, like the console. Every page works without script; the only script applies and switches the theme.

## How the mailing list works

Joining is double opt-in. A visitor gives an address, chooses how they would like to run LinTune, and ticks a box agreeing to hear about the release. The address is stored as pending, with the SHA-256 hash of a random link, and the link is sent to it. The address joins the list only when someone opens that link and presses the button on the page; opening the link alone changes nothing, so that a mail scanner following links cannot confirm an address. Pending addresses are deleted after seven days: the site does this itself each time someone asks to join, so it needs no timer.

The form says the same thing whether or not the address is already on the list, and sends nothing to an address already confirmed, so it cannot be used to find out who is on the list. A form is accepted only with a token bound to a cookie that only this host sends back, posted between three seconds and two hours after the page was shown, and with a hidden field left empty. Requests are limited to five an hour from one network address (an IPv6 /64) and three a day for one email address, counted by keyed hashes that are deleted after a day.

Each message after confirmation carries a link to leave, derived from the subscriber's number with a keyed MAC, so no secret is stored for it. Mail programs that offer one-click unsubscribe (RFC 8058) can use it directly. Leaving deletes the address.

## Layout

| Path | What it is |
|---|---|
| `public/index.php` | The only script the web server runs; it routes every page |
| `public/.htaccess` | The Apache rules: only the front controller runs, the headers, HTTPS and one host name |
| `public/assets` | Styles, the theme script, typefaces, the seal and screenshots |
| `src/Site.php` | Configuration, the database, form tokens, rate limits, the list and mail |
| `templates` | The page layout, the home page, messages and the privacy page |
| `bin/prune.php` | Deletes unconfirmed addresses and old request counts, as the site does when someone joins; for a crontab, if wanted |
| `bin/export.php` | Writes the confirmed addresses as CSV, each with its own link to leave |
| `bin/announce.php` | Sends the release announcement to the list |
| `sql` | The schema and the site's database account |
| `config/config.example.php` | The configuration, installed as `config/config.php` beside `public/`, never inside it |
| `apache` | The same Apache rules as a virtual host, for a server whose Apache configuration you manage |
| `tests/smoke.sh` | Joins, confirms and leaves through the real pages, with the refusals on the way |

## Deploying on Ubuntu

Everything the site needs lives in one directory, `/var/www/sites/lintune.com`, and nothing in `/etc`:

| Path | What it is |
|---|---|
| `/var/www/sites/lintune.com/public` | The document root |
| `/var/www/sites/lintune.com/src`, `templates`, `bin` | The code, outside the document root |
| `/var/www/sites/lintune.com/config/config.php` | The configuration, with the database password and the secret |

The site confines PHP to that directory itself (`open_basedir`), and sends its own security headers, so it does not rely on the server's configuration for either. It refuses to start if its configuration is under `public/` or readable by everyone.

These steps assume Apache with PHP, MySQL and a mail system on the server, and DNS for `lintune.com` and `www.lintune.com` pointing at it.

Build the site, and copy it into place. Its files are owned by root and only readable by the web server, which can write nothing:

```
website/build.sh
sudo install -d -o root -g root -m 0755 /var/www/sites/lintune.com
sudo rsync -a --delete --exclude config/ --chown=root:root --chmod=D755,F644 website/public website/src website/templates website/bin /var/www/sites/lintune.com/
sudo chmod 0755 /var/www/sites/lintune.com/bin/*.php
```

The `--exclude config/` keeps the configuration when the code is updated.

Create the database and its account. Edit `sql/grants.sql` first to give the account a long random password (`openssl rand -base64 30`):

```
sudo mysql < website/sql/schema.sql
sudo mysql < website/sql/grants.sql
```

Install the configuration and fill it in: the database password, a secret from `openssl rand -hex 32`, the sender addresses, and the operator's postal address for the privacy page. Keep the secret: changing it breaks the links to leave the list that have already been sent. Use the group the web server runs as, `www-data` on Ubuntu:

```
sudo install -d -o root -g www-data -m 0750 /var/www/sites/lintune.com/config
sudo install -o root -g www-data -m 0640 website/config/config.example.php /var/www/sites/lintune.com/config/config.php
sudoedit /var/www/sites/lintune.com/config/config.php
```

Point the web server's document root for `www.lintune.com` at `/var/www/sites/lintune.com/public`. The rules the site needs are in `public/.htaccess`:
- only `index.php` runs, and every path that is not a file goes to it;
- no directory listings, and nothing beginning with a dot is served;
- request bodies are limited to 16 KiB;
- `lintune.com` goes to `www.lintune.com`, and HTTP to HTTPS, including behind a proxy that ends TLS;
- the security headers are set for static files.

Apache reads `.htaccess` where the site's directory allows overrides (`AllowOverride All`), with `mod_rewrite` and `mod_headers` enabled. Where you manage the Apache configuration yourself, `apache/lintune.com.conf` carries the same rules as a virtual host instead, along with TLS settings. Under PHP-FPM it hands `index.php` to PHP's socket, `/run/php/php-fpm.sock` on Ubuntu, which needs `a2enmod proxy_fcgi setenvif`; without that handler Apache sends the script's source as text. Its PHP limits apply only under mod_php: PHP-FPM has no `php_admin_value`, and Apache refuses to start with it, so they sit inside `<IfModule php_module>`. The site enforces what matters of them itself either way.

Pending addresses and old request counts are deleted whenever someone asks to join. To have them deleted on quiet days too, add `bin/prune.php` to the web server account's crontab, which is kept in `/var/spool/cron` and not in `/etc`:

```
sudo crontab -u www-data -e
17 3 * * * /usr/bin/php /var/www/sites/lintune.com/bin/prune.php > /dev/null
```

The site uses none of PHP's functions for running programs and never opens a URL; where you can set PHP's own configuration, `disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec` and `allow_url_fopen = Off` take them away (`mail()` is unaffected).

## Mail

The site hands mail to the local mail system with `sendmail`. Configure Postfix to send only (`inet_interfaces = loopback-only`), and publish the records that let receiving servers trust it: an SPF record for `lintune.com` naming this server, a DKIM key (with `opendkim`), and a DMARC policy. Without them, confirmation messages are likely to be filed as spam. To send through a relay instead, set Postfix's `relayhost`; if the relay is a third party, name it on the privacy page.

## Sending the announcement

Write the subject in one file and the message, in plain text, in another, then see how many addresses it would go to before sending:

```
sudo -u www-data php /var/www/sites/lintune.com/bin/announce.php --to=both subject.txt body.txt
sudo -u www-data php /var/www/sites/lintune.com/bin/announce.php --send --to=both subject.txt body.txt
```

`--to=self` reaches those who chose to host it themselves or both, `--to=cloud` those who chose LinTune Cloud or both. Each message carries its own link to leave. To use another mailing service, `bin/export.php` writes the list with each address's link.

## Testing

`website/tests/smoke.sh` creates a scratch `lintune_site` database, serves the site with PHP's built-in server and walks through joining, confirming and leaving, including the refusals and the rate limit. It drops and recreates the database and its account, so run it only where the list holds nothing that matters. CI runs it on every change.

## Data protection

The privacy page is built from the `operator` section of the configuration. Check it says who controls the list, how to reach them, and, if a mail relay or anything else outside your own server handles the addresses, that too. The site keeps no record of visitors' network addresses beyond the keyed hashes of the rate limits, deleted after a day. If the web server keeps an access log, it records them; keep it off for the site where you can, or rotate it short.
