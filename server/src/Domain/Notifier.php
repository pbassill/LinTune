<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Notification rules and their delivery. A rule names the event types and
 * the least severity it covers, a channel and a target, and whether to send
 * at once or as an hourly digest. Events of one type are merged into one
 * message, so a fault on a thousand machines is one message that says a
 * thousand. An event left unacknowledged past a rule's escalation time is
 * sent once more, through the escalation rule.
 *
 * Channel secrets (a Matrix access token, a webhook signing secret) are kept
 * encrypted with the notification key, which only the console and the worker
 * hold. The worker alone sends anything.
 */
final class Notifier
{
    public const CHANNELS = ['email' => 'Email', 'matrix' => 'Matrix room', 'webhook' => 'Signed webhook'];
    private const DIGEST_SECONDS = 3600;
    private const MAX_ATTEMPTS = 5;

    public function __construct(private PDO $db)
    {
    }

    // --- secrets ---

    private static function key(): string
    {
        $k = base64_decode((string) Config::get('notify_key', ''), true);
        if ($k === false || strlen($k) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \RuntimeException('notify_key is not configured');
        }
        return $k;
    }

    public static function seal(string $secret): string
    {
        $n = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return $n . sodium_crypto_secretbox($secret, $n, self::key());
    }

    public static function open(?string $sealed): string
    {
        if ($sealed === null || $sealed === '') {
            return '';
        }
        $p = sodium_crypto_secretbox_open(substr($sealed, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($sealed, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), self::key());
        if ($p === false) {
            throw new \RuntimeException('a channel secret could not be decrypted');
        }
        return $p;
    }

    // --- rules (console) ---

    public function rules(string $tenant): array
    {
        $st = $this->db->prepare('SELECT r.*, e.name AS escalate_name FROM notification_rules r LEFT JOIN notification_rules e ON e.id = r.escalate_rule_id
                                  WHERE r.tenant_id = ? ORDER BY r.name');
        $st->execute([$tenant]);
        return $st->fetchAll();
    }

    public function deliveries(string $tenant, int $limit = 50): array
    {
        $st = $this->db->prepare('SELECT d.id, d.kind, d.status, d.subject, d.attempts, d.last_error, d.created_at, d.sent_at, r.name AS rule_name
                                  FROM notification_deliveries d JOIN notification_rules r ON r.id = d.rule_id WHERE r.tenant_id = ? ORDER BY d.id DESC LIMIT ' . max(1, min($limit, 500)));
        $st->execute([$tenant]);
        return $st->fetchAll();
    }

    /** Validates and creates a rule. */
    public function createRule(array $actor, array $in, string $ip): string
    {
        $name = trim((string) ($in['name'] ?? ''));
        $channel = (string) ($in['channel'] ?? '');
        $target = trim((string) ($in['target'] ?? ''));
        $types = array_values(array_intersect((array) ($in['types'] ?? []), array_keys(Events::TYPES)));
        $severity = (string) ($in['min_severity'] ?? 'warning');
        $delivery = (string) ($in['delivery'] ?? 'immediate');
        $secret = (string) ($in['secret'] ?? '');
        $homeserver = rtrim(trim((string) ($in['homeserver'] ?? '')), '/');
        if ($name === '' || mb_strlen($name) > 120) {
            throw new HttpError(400, 'A rule needs a name of up to 120 characters.');
        }
        if (!isset(self::CHANNELS[$channel]) || !isset(Events::SEVERITIES[$severity]) || !in_array($delivery, ['immediate', 'digest'], true)) {
            throw new HttpError(400, 'Choose a channel, a severity and a delivery.');
        }
        switch ($channel) {
            case 'email':
                $addrs = array_filter(array_map('trim', explode(',', $target)));
                if ($addrs === [] || count($addrs) > 20 || array_filter($addrs, fn($a) => !filter_var($a, FILTER_VALIDATE_EMAIL)) !== []) {
                    throw new HttpError(400, 'Give one or more email addresses, separated by commas.');
                }
                $target = implode(', ', $addrs);
                $secret = '';
                break;
            case 'matrix':
                if (!preg_match('/^![A-Za-z0-9._=\-\/+]+:[A-Za-z0-9.\-]+(:\d+)?$/', $target)) {
                    throw new HttpError(400, 'Give the Matrix room identifier, such as !abcdef:example.org (not its alias).');
                }
                if (!preg_match('#^https://[A-Za-z0-9.\-]+(:\d+)?$#', $homeserver)) {
                    throw new HttpError(400, 'Give the homeserver address, such as https://matrix.example.org.');
                }
                if (strlen($secret) < 20 || strlen($secret) > 500) {
                    throw new HttpError(400, 'Give the access token of the account that will post to the room.');
                }
                break;
            case 'webhook':
                if (!preg_match('#^https://[^\s]{4,490}$#', $target) || !filter_var($target, FILTER_VALIDATE_URL)) {
                    throw new HttpError(400, 'A webhook address must use HTTPS.');
                }
                if (strlen($secret) < 32) {
                    throw new HttpError(400, 'Give a signing secret of at least 32 characters; LinTune signs each request with it.');
                }
                break;
        }
        $escAfter = ($in['escalate_after'] ?? '') === '' ? null : (int) $in['escalate_after'];
        $escRule = ($in['escalate_rule_id'] ?? '') === '' ? null : (string) $in['escalate_rule_id'];
        if (($escAfter === null) !== ($escRule === null) || ($escAfter !== null && ($escAfter < 5 || $escAfter > 10080))) {
            throw new HttpError(400, 'To escalate, give both a rule to escalate to and a time between 5 minutes and 7 days.');
        }
        if ($escRule !== null) {
            $chk = $this->db->prepare('SELECT 1 FROM notification_rules WHERE id = ? AND tenant_id = ?');
            $chk->execute([$escRule, $actor['tenant_id']]);
            if (!$chk->fetchColumn()) {
                throw new HttpError(400, 'Unknown escalation rule.');
            }
        }
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO notification_rules (id, tenant_id, name, event_types, min_severity, channel, target, matrix_homeserver, secret_enc,
                                delivery, escalate_after_minutes, escalate_rule_id, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $actor['tenant_id'], $name, $types === [] ? '*' : implode(',', $types), $severity, $channel, $target,
                           $channel === 'matrix' ? $homeserver : '', $secret === '' ? null : self::seal($secret), $delivery, $escAfter, $escRule,
                           $actor['id'], Util::sql()]);
        } catch (\PDOException) {
            throw new HttpError(409, 'A rule with that name already exists.');
        }
        \LinTune\Core\Audit::record($this->db, $actor['tenant_id'], 'admin', $actor['id'], $actor['username'], 'notification.rule_created', 'rule', $id,
            ['name' => $name, 'channel' => $channel, 'target' => $target], $ip);
        return $id;
    }

    public function deleteRule(array $actor, string $id, string $ip): void
    {
        $st = $this->db->prepare('DELETE FROM notification_rules WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $actor['tenant_id']]);
        if ($st->rowCount() > 0) {
            \LinTune\Core\Audit::record($this->db, $actor['tenant_id'], 'admin', $actor['id'], $actor['username'], 'notification.rule_deleted', 'rule', $id, [], $ip);
        }
    }

    /** Queues a test message; the worker sends it. */
    public function queueTest(array $actor, string $id): void
    {
        $st = $this->db->prepare('SELECT name FROM notification_rules WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $actor['tenant_id']]);
        if ($st->fetchColumn() === false) {
            throw new HttpError(404, 'No such rule.');
        }
        $this->db->prepare("INSERT INTO notification_deliveries (rule_id, kind, status, subject, body, created_at) VALUES (?, 'test', 'queued', ?, ?, ?)")
            ->execute([$id, 'LinTune test notification', 'This is a test notification from LinTune, sent at ' . gmdate('Y-m-d H:i') . ' UTC at the request of ' . $actor['username'] . '.', Util::sql()]);
    }

    // --- dispatch (worker) ---

    private static function matches(array $rule, array $event): bool
    {
        if (Events::SEVERITIES[$event['severity']] < Events::SEVERITIES[$rule['min_severity']]) {
            return false;
        }
        return $rule['event_types'] === '*' || in_array($event['type'], explode(',', $rule['event_types']), true);
    }

    /** Composes one message from many events, merged by type. */
    public static function compose(array $events, string $prefix = ''): array
    {
        $byType = [];
        foreach ($events as $e) {
            $byType[$e['type']][] = $e;
        }
        $lines = [];
        $worst = 'info';
        foreach ($byType as $type => $list) {
            foreach ($list as $e) {
                if (Events::SEVERITIES[$e['severity']] > Events::SEVERITIES[$worst]) {
                    $worst = $e['severity'];
                }
            }
            $n = count($list);
            $lines[] = (Events::TYPES[$type] ?? $type) . ($n > 1 ? " ({$n})" : '') . ':';
            foreach (array_slice($list, 0, 20) as $e) {
                $lines[] = '  [' . $e['severity'] . '] ' . $e['summary'];
            }
            if ($n > 20) {
                $lines[] = '  … and ' . ($n - 20) . ' more';
            }
        }
        $total = count($events);
        $subject = $prefix . 'LinTune: ' . ($total === 1 ? $events[0]['summary'] : $total . ' alerts (' . $worst . ')');
        $body = implode("\n", $lines) . "\n\nAll times UTC. Acknowledge alerts in the LinTune console: " . Config::get('console_url', '') . "/alerts\n";
        return [mb_substr($subject, 0, 300), $body];
    }

    /** Builds deliveries for new and escalating events, then sends whatever is queued. */
    public function run(): int
    {
        $now = Util::now();
        foreach ($this->db->query('SELECT * FROM notification_rules WHERE enabled = 1')->fetchAll() as $rule) {
            $due = $rule['delivery'] === 'immediate' || $rule['last_run_at'] === null
                || $now->getTimestamp() - Util::fromSql($rule['last_run_at'])->getTimestamp() >= self::DIGEST_SECONDS;
            if (!$due) {
                continue;
            }
            $st = $this->db->prepare("SELECT e.* FROM events e WHERE e.tenant_id = ? AND e.state = 'open' AND e.acknowledged_at IS NULL
                                      AND NOT EXISTS (SELECT 1 FROM event_notifications n WHERE n.event_id = e.id AND n.rule_id = ? AND n.kind = 'notified')");
            $st->execute([$rule['tenant_id'], $rule['id']]);
            $new = array_values(array_filter($st->fetchAll(), fn($e) => self::matches($rule, $e)));
            if ($new !== []) {
                [$subject, $body] = self::compose($new);
                $this->queue($rule['id'], $rule['delivery'] === 'digest' ? 'digest' : 'alert', $subject, $body, $new, $rule['id'], 'notified');
            }
            if ($rule['escalate_rule_id'] !== null) {
                $st = $this->db->prepare("SELECT e.* FROM events e JOIN event_notifications n ON n.event_id = e.id AND n.rule_id = ? AND n.kind = 'notified'
                                          WHERE e.state = 'open' AND e.acknowledged_at IS NULL AND n.at < ?
                                          AND NOT EXISTS (SELECT 1 FROM event_notifications x WHERE x.event_id = e.id AND x.rule_id = ? AND x.kind = 'escalated')");
                $st->execute([$rule['id'], Util::sql($now->modify('-' . (int) $rule['escalate_after_minutes'] . ' minutes')), $rule['id']]);
                $late = $st->fetchAll();
                if ($late !== []) {
                    [$subject, $body] = self::compose($late, 'Unacknowledged after ' . $rule['escalate_after_minutes'] . ' minutes: ');
                    $this->queue($rule['escalate_rule_id'], 'escalation', $subject, $body, $late, $rule['id'], 'escalated');
                }
            }
            $this->db->prepare('UPDATE notification_rules SET last_run_at = ? WHERE id = ?')->execute([Util::sql($now), $rule['id']]);
        }
        return $this->sendQueued();
    }

    private function queue(string $ruleId, string $kind, string $subject, string $body, array $events, string $markRule, string $markKind): void
    {
        $this->db->beginTransaction();
        $this->db->prepare("INSERT INTO notification_deliveries (rule_id, kind, status, subject, body, created_at) VALUES (?,?,'queued',?,?,?)")
            ->execute([$ruleId, $kind, $subject, $body, Util::sql()]);
        $mark = $this->db->prepare('INSERT IGNORE INTO event_notifications (event_id, rule_id, kind, at) VALUES (?,?,?,?)');
        foreach ($events as $e) {
            $mark->execute([$e['id'], $markRule, $markKind, Util::sql()]);
        }
        $this->db->commit();
    }

    private function sendQueued(): int
    {
        $sent = 0;
        $st = $this->db->prepare("SELECT d.*, r.channel, r.target, r.matrix_homeserver, r.secret_enc FROM notification_deliveries d
                                  JOIN notification_rules r ON r.id = d.rule_id WHERE d.status = 'queued' ORDER BY d.id LIMIT 50");
        $st->execute();
        foreach ($st->fetchAll() as $d) {
            try {
                match ($d['channel']) {
                    'email' => $this->sendEmail($d),
                    'matrix' => $this->sendMatrix($d),
                    'webhook' => $this->sendWebhook($d),
                };
                $this->db->prepare("UPDATE notification_deliveries SET status = 'sent', sent_at = ?, attempts = attempts + 1, last_error = '' WHERE id = ?")
                    ->execute([Util::sql(), $d['id']]);
                $sent++;
            } catch (\Throwable $t) {
                $failed = (int) $d['attempts'] + 1 >= self::MAX_ATTEMPTS;
                $this->db->prepare('UPDATE notification_deliveries SET status = ?, attempts = attempts + 1, last_error = ? WHERE id = ?')
                    ->execute([$failed ? 'failed' : 'queued', mb_substr($t->getMessage(), 0, 500), $d['id']]);
            }
        }
        return $sent;
    }

    /**
     * Sends by SMTP to the relay named in notifications.smtp_host (the local
     * mail server by default). A relay other than this machine must offer
     * STARTTLS, and its certificate is verified.
     */
    private function sendEmail(array $d): void
    {
        self::smtp($d['target'], $d['subject'], $d['body'], 'lintune-' . $d['id']);
    }

    /** Sends one plain-text message; also used for mail to people (see Mail). */
    public static function smtp(string $target, string $subject, string $body, string $messageId): void
    {
        $from = (string) Config::get('notifications.from', '');
        $host = (string) Config::get('notifications.smtp_host', '127.0.0.1');
        $port = (int) Config::get('notifications.smtp_port', 25);
        if (!filter_var($from, FILTER_VALIDATE_EMAIL)) {
            throw new \RuntimeException('email is not configured: set notifications.from');
        }
        $to = array_map('trim', explode(',', $target));
        $s = @stream_socket_client('tcp://' . $host . ':' . $port, $errno, $errstr, 15);
        if ($s === false) {
            throw new \RuntimeException('cannot reach the mail relay: ' . $errstr);
        }
        stream_set_timeout($s, 30);
        $read = function () use ($s): array {
            $text = '';
            do {
                $line = fgets($s, 1024);
                if ($line === false) {
                    throw new \RuntimeException('the mail relay closed the connection');
                }
                $text .= $line;
            } while (isset($line[3]) && $line[3] === '-');
            return [(int) substr($text, 0, 3), $text];
        };
        $cmd = function (string $c, array $ok) use ($s, $read): string {
            fwrite($s, $c . "\r\n");
            [$code, $text] = $read();
            if (!in_array($code, $ok, true)) {
                throw new \RuntimeException('mail relay refused ' . strtok($c, ' ') . ': ' . trim($text));
            }
            return $text;
        };
        try {
            [$code] = $read();
            if ($code !== 220) {
                throw new \RuntimeException('mail relay is not ready');
            }
            $me = gethostname() ?: 'lintune';
            $ehlo = $cmd('EHLO ' . $me, [250]);
            $local = in_array($host, ['127.0.0.1', '::1', 'localhost'], true);
            if (!$local) {
                if (!str_contains(strtoupper($ehlo), 'STARTTLS')) {
                    throw new \RuntimeException('the mail relay does not offer STARTTLS');
                }
                $cmd('STARTTLS', [220]);
                stream_context_set_option($s, 'ssl', 'peer_name', $host);
                stream_context_set_option($s, 'ssl', 'verify_peer', true);
                if (!stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
                    throw new \RuntimeException('TLS with the mail relay failed');
                }
                $cmd('EHLO ' . $me, [250]);
            }
            $cmd('MAIL FROM:<' . $from . '>', [250]);
            foreach ($to as $rcpt) {
                $cmd('RCPT TO:<' . $rcpt . '>', [250, 251]);
            }
            $cmd('DATA', [354]);
            $msg = "From: LinTune <{$from}>\r\nTo: " . implode(', ', $to) . "\r\nSubject: " . mb_encode_mimeheader($subject, 'UTF-8')
                . "\r\nDate: " . gmdate('D, d M Y H:i:s') . " +0000\r\nMessage-ID: <{$messageId}@" . $me . ">\r\nMIME-Version: 1.0\r\n"
                . "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\n"
                . preg_replace('/^\./m', '..', str_replace(["\r\n", "\n"], ["\n", "\r\n"], $body));
            $cmd($msg . "\r\n.", [250]);
            $cmd('QUIT', [221]);
        } finally {
            fclose($s);
        }
    }

    private function post(string $method, string $url, string $body, array $headers): void
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15, CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $out = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($out === false || $code < 200 || $code >= 300) {
            throw new \RuntimeException($out === false ? $err : "status {$code}");
        }
    }

    private function sendMatrix(array $d): void
    {
        $url = $d['matrix_homeserver'] . '/_matrix/client/v3/rooms/' . rawurlencode($d['target']) . '/send/m.room.message/lintune-' . $d['id']; // a stable transaction id: a retry cannot post twice
        $this->post('PUT', $url, Util::json(['msgtype' => 'm.notice', 'body' => $d['subject'] . "\n\n" . $d['body']]),
            ['Content-Type: application/json', 'Authorization: Bearer ' . self::open($d['secret_enc'])]);
    }

    /**
     * Posts JSON signed with HMAC-SHA256 over "timestamp.body", in the header
     * X-LinTune-Signature: t=<unix time>,v1=<hex>. Receivers should check the
     * signature and reject timestamps more than five minutes old.
     */
    private function sendWebhook(array $d): void
    {
        $body = Util::json(['delivery' => (int) $d['id'], 'kind' => $d['kind'], 'subject' => $d['subject'], 'body' => $d['body'], 'sent_at' => gmdate('c')]);
        $t = (string) time();
        $sig = hash_hmac('sha256', $t . '.' . $body, self::open($d['secret_enc']));
        $this->post('POST', $d['target'], $body, ['Content-Type: application/json', 'X-LinTune-Signature: t=' . $t . ',v1=' . $sig, 'User-Agent: LinTune']);
    }
}
