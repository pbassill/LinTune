<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTuneSite;

use PDO;

/**
 * The website at www.lintune.com: a page about the project and a mailing
 * list for its release. The list is double opt-in: an address is kept as
 * pending until its owner follows the link sent to it, pending addresses
 * are deleted after seven days, and leaving the list deletes the address.
 * Nothing about a visitor is stored beyond that; rate limits key on a
 * keyed hash of the address and the network address, kept for a day.
 */
final class Site
{
    public const INTERESTS = ['self' => 'Hosting it myself', 'cloud' => 'LinTune Cloud', 'both' => 'Both'];
    public const CONSENT_VERSION = '2026-12-13';
    public const CONFIRM_DAYS = 7;
    private const FORM_COOKIE = '__Host-lt_form';
    private const FORM_MIN_SECONDS = 3;
    private const FORM_MAX_SECONDS = 7200;

    private static ?array $config = null;
    private static ?PDO $db = null;

    /** The site's own directory, which holds everything it needs. */
    public static function root(): string
    {
        return dirname(__DIR__);
    }

    /**
     * The configuration, from config/config.php in the site's own directory,
     * beside the code and outside the document root. LINTUNE_SITE_CONFIG may
     * name another file, for tests.
     */
    public static function config(): array
    {
        if (self::$config === null) {
            $path = getenv('LINTUNE_SITE_CONFIG') ?: self::root() . '/config/config.php';
            $real = realpath($path);
            if ($real === false || !is_file($real) || !is_readable($real)) {
                throw new \RuntimeException("the website configuration {$path} is missing or cannot be read");
            }
            // It holds the database password and the secret: never under the
            // document root, and never readable or writable by everyone.
            if (str_starts_with($real, self::root() . '/public/')) {
                throw new \RuntimeException('the website configuration must not be under public/, where it could be served');
            }
            if ((fileperms($real) & 0o006) !== 0) {
                throw new \RuntimeException("the website configuration {$real} is readable or writable by everyone: chmod 0640 it");
            }
            $c = require $real;
            if (!is_array($c) || !preg_match('/^[0-9a-f]{64}$/', (string) ($c['secret'] ?? ''))) {
                throw new \RuntimeException('the website configuration is missing or has no 64-character hexadecimal secret');
            }
            $c['base_url'] = rtrim((string) $c['base_url'], '/');
            self::$config = $c;
            self::contain(dirname($real), (string) ($c['mail']['transport'] ?? 'sendmail'));
        }
        return self::$config;
    }

    /**
     * Confines PHP to the site's own directory, its configuration and, in
     * development, the directory mail is written to, whatever the server's
     * own settings, so that nothing outside them can be read or written.
     */
    private static function contain(string $configDir, string $transport): void
    {
        $dirs = [self::root(), $configDir];
        if (str_starts_with($transport, 'file:') && ($m = realpath(substr($transport, 5))) !== false) {
            $dirs[] = $m;
        }
        $dirs = array_values(array_unique(array_map(fn($d) => rtrim($d, '/') . '/', $dirs)));
        // A directory within another adds nothing.
        $dirs = array_values(array_filter($dirs, fn($d) => !array_filter($dirs, fn($o) => $o !== $d && str_starts_with($d, $o))));
        $current = (string) ini_get('open_basedir');
        if ($current === '') {
            ini_set('open_basedir', implode(PATH_SEPARATOR, $dirs));
        }
    }

    /**
     * Deletes addresses never confirmed within seven days, and request
     * counts older than a day. It runs as part of every request to join, so
     * the site needs no timer of its own; bin/prune.php runs it from cron.
     */
    public static function prune(): array
    {
        $db = self::db();
        $st = $db->prepare("DELETE FROM subscribers WHERE state = 'pending' AND token_at < ?");
        $st->execute([gmdate('Y-m-d H:i:s', time() - self::CONFIRM_DAYS * 86400)]);
        $pending = $st->rowCount();
        $st = $db->prepare('DELETE FROM rate_events WHERE at < ?');
        $st->execute([gmdate('Y-m-d H:i:s', time() - 86400)]);
        return [$pending, $st->rowCount()];
    }

    public static function db(): PDO
    {
        if (self::$db === null) {
            $c = self::config()['db'];
            self::$db = new PDO($c['dsn'], $c['user'], $c['password'], [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
            self::$db->exec("SET time_zone = '+00:00'");
        }
        return self::$db;
    }

    public static function e(mixed $v): string
    {
        return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function now(): string
    {
        return gmdate('Y-m-d H:i:s');
    }

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function mac(string $purpose, string $data): string
    {
        return hash_hmac('sha256', $purpose . '|' . $data, hex2bin(self::config()['secret']), true);
    }

    // ------------------------------------------------------------- headers

    /** Headers sent with every page, whatever Apache adds. */
    public static function headers(): void
    {
        header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()');
        header('Cross-Origin-Opener-Policy: same-origin');
        header('Cache-Control: no-store');
        header_remove('X-Powered-By');
        // On HTTPS, whether the site terminates it or a proxy in front does.
        if (($_SERVER['HTTPS'] ?? '') === 'on' || str_starts_with(self::config()['base_url'], 'https://')) {
            header('Strict-Transport-Security: max-age=63072000; includeSubDomains');
        }
    }

    public static function render(string $template, array $vars = [], int $status = 200): void
    {
        http_response_code($status);
        self::headers();
        header('Content-Type: text/html; charset=utf-8');
        $vars += ['title' => 'LinTune', 'description' => 'Open-source device management for Ubuntu workstations and servers.', 'config' => self::config()];
        extract($vars, EXTR_SKIP);
        $templates = dirname(__DIR__) . '/templates/';
        ob_start();
        require $templates . $template . '.php';
        $content = ob_get_clean();
        require $templates . 'layout.php';
    }

    public static function redirect(string $path): void
    {
        self::headers();
        header('Location: ' . $path, true, 303);
    }

    // ---------------------------------------------------------------- form

    /**
     * A form token bound to a random value in a cookie that only this host
     * sends back, and to the moment the form was shown, so that a form is
     * refused if posted from elsewhere, at once by a script, or hours later.
     */
    public static function formToken(): string
    {
        $nonce = $_COOKIE[self::FORM_COOKIE] ?? '';
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $nonce)) {
            $nonce = self::b64(random_bytes(32));
            setcookie(self::FORM_COOKIE, $nonce, ['path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
        }
        $ts = (string) time();
        return $ts . '.' . self::b64(self::mac('form', $ts . '|' . $nonce));
    }

    public static function checkForm(array $post): bool
    {
        $nonce = $_COOKIE[self::FORM_COOKIE] ?? '';
        $token = (string) ($post['token'] ?? '');
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $nonce) || !preg_match('/^(\d{10})\.([A-Za-z0-9_-]{43})$/', $token, $m)) {
            return false;
        }
        $age = time() - (int) $m[1];
        return $age >= self::FORM_MIN_SECONDS && $age <= self::FORM_MAX_SECONDS
            && hash_equals(self::b64(self::mac('form', $m[1] . '|' . $nonce)), $m[2]);
    }

    /** Records an event and says whether the bucket is still within its limit. */
    public static function within(string $bucket, int $max, int $seconds): bool
    {
        $key = bin2hex(self::mac('rate', $bucket));
        $db = self::db();
        $st = $db->prepare('SELECT COUNT(*) FROM rate_events WHERE bucket = ? AND at > ?');
        $st->execute([$key, gmdate('Y-m-d H:i:s', time() - $seconds)]);
        if ((int) $st->fetchColumn() >= $max) {
            return false;
        }
        $db->prepare('INSERT INTO rate_events (bucket, at) VALUES (?, ?)')->execute([$key, self::now()]);
        return true;
    }

    public static function clientAddress(): string
    {
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        // IPv6 visitors are limited by their /64, which is what one household or office holds.
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return implode(':', array_slice(explode(':', inet_ntop(inet_pton($ip)) ?: $ip), 0, 4)) . '::/64';
        }
        return $ip;
    }

    public static function normaliseEmail(string $raw): ?string
    {
        $email = trim($raw);
        if ($email === '' || strlen($email) > 254 || preg_match('/[\x00-\x1f\x7f]/', $email)) {
            return null;
        }
        $at = strrpos($email, '@');
        if ($at === false) {
            return null;
        }
        $email = substr($email, 0, $at) . '@' . strtolower(substr($email, $at + 1));
        return filter_var($email, FILTER_VALIDATE_EMAIL) !== false ? $email : null;
    }

    // ---------------------------------------------------------------- list

    /**
     * Adds an address as pending and sends it a link to confirm. An address
     * already confirmed is left alone and sent nothing, and the visitor is
     * told the same either way, so that the form does not reveal who is on
     * the list.
     */
    public static function subscribe(string $email, string $interest): void
    {
        $token = self::b64(random_bytes(32));
        $hash = hash('sha256', $token);
        $db = self::db();
        $st = $db->prepare('SELECT id, state FROM subscribers WHERE email = ?');
        $st->execute([$email]);
        $row = $st->fetch();
        if ($row !== false && $row['state'] === 'confirmed') {
            return;
        }
        if ($row === false) {
            $db->prepare("INSERT INTO subscribers (email, interest, state, confirm_hash, token_at, consent_version, created_at) VALUES (?, ?, 'pending', ?, ?, ?, ?)")
                ->execute([$email, $interest, $hash, self::now(), self::CONSENT_VERSION, self::now()]);
        } else {
            $db->prepare('UPDATE subscribers SET interest = ?, confirm_hash = ?, token_at = ?, consent_version = ? WHERE id = ?')
                ->execute([$interest, $hash, self::now(), self::CONSENT_VERSION, $row['id']]);
        }
        $c = self::config();
        self::mail($email, 'Confirm your place on the LinTune mailing list',
            "Someone, we hope you, asked for this address to be told when LinTune is released.\n\n"
            . "To confirm, open this link within " . self::CONFIRM_DAYS . " days:\n\n"
            . $c['base_url'] . '/confirm?t=' . $token . "\n\n"
            . "If it was not you, ignore this message: the address will be deleted in " . self::CONFIRM_DAYS . " days and you will hear nothing more.\n");
    }

    /** Confirms the address behind a link; returns false when the link is unknown or has expired. */
    public static function confirm(string $token): bool
    {
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $token)) {
            return false;
        }
        $db = self::db();
        $st = $db->prepare("SELECT id, email FROM subscribers WHERE confirm_hash = ? AND state = 'pending' AND token_at > ?");
        $st->execute([hash('sha256', $token), gmdate('Y-m-d H:i:s', time() - self::CONFIRM_DAYS * 86400)]);
        $row = $st->fetch();
        if ($row === false) {
            return false;
        }
        $db->prepare("UPDATE subscribers SET state = 'confirmed', confirm_hash = NULL, confirmed_at = ? WHERE id = ?")->execute([self::now(), $row['id']]);
        $leave = self::leaveUrl((int) $row['id']);
        self::mail($row['email'], 'You are on the LinTune mailing list',
            "Thank you. We will write when LinTune is ready to install and when LinTune Cloud opens, and for nothing else.\n\n"
            . "To leave the list at any time, open this link:\n\n" . $leave . "\n", $leave);
        return true;
    }

    /** A link to leave the list. It is derived from the subscriber's number, so nothing secret is stored. */
    public static function leaveUrl(int $id): string
    {
        return self::config()['base_url'] . '/leave?t=' . $id . '.' . self::b64(self::mac('leave', (string) $id));
    }

    public static function leaveId(string $token): ?int
    {
        if (!preg_match('/^(\d{1,18})\.([A-Za-z0-9_-]{43})$/', $token, $m) || !hash_equals(self::b64(self::mac('leave', $m[1])), $m[2])) {
            return null;
        }
        return (int) $m[1];
    }

    /** Deletes the address, whatever its state. */
    public static function leave(int $id): void
    {
        self::db()->prepare('DELETE FROM subscribers WHERE id = ?')->execute([$id]);
    }

    // ---------------------------------------------------------------- mail

    /**
     * Sends one plain-text message. Every header is built here from
     * configuration and a validated address, so nothing a visitor typed can
     * add a header.
     */
    public static function mail(string $to, string $subject, string $body, ?string $leave = null): void
    {
        $c = self::config()['mail'];
        $headers = [
            'From' => $c['from'],
            'Date' => gmdate('D, d M Y H:i:s') . ' +0000',
            'Message-ID' => '<' . bin2hex(random_bytes(16)) . '@' . parse_url(self::config()['base_url'], PHP_URL_HOST) . '>',
            'MIME-Version' => '1.0',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => '8bit',
            'Auto-Submitted' => 'auto-generated',
        ];
        if ($leave !== null) {
            $headers['List-Unsubscribe'] = '<' . $leave . '>';
            $headers['List-Unsubscribe-Post'] = 'List-Unsubscribe=One-Click';
        }
        $body .= "\n-- \nLinTune, " . self::config()['base_url'] . "\n";
        $transport = (string) ($c['transport'] ?? 'sendmail');
        if (str_starts_with($transport, 'file:')) {
            // For development: each message is written to a directory instead of being sent.
            $lines = '';
            foreach ($headers as $k => $v) {
                $lines .= "$k: $v\n";
            }
            file_put_contents(substr($transport, 5) . '/' . gmdate('Ymd\THis') . '-' . bin2hex(random_bytes(4)) . '.eml',
                "To: $to\nSubject: $subject\n$lines\n$body", LOCK_EX);
            return;
        }
        if (!mail($to, $subject, $body, $headers, '-f' . escapeshellarg((string) $c['envelope']))) {
            throw new \RuntimeException('the message could not be handed to the mail system');
        }
    }
}
