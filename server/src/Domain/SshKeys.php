<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Signer;
use LinTune\Core\Util;
use PDO;

/**
 * SSH access for administrative accounts. Servers accept no passwords and no
 * plain keys: an administrator registers a hardware-backed key (a FIDO2
 * security key such as a YubiKey, generated with ssh-keygen -t ed25519-sk)
 * in the self-service portal, and asks for a certificate each working day.
 * The certificate names only their administrative account, lasts at most a
 * day, and requires the key to be touched and its PIN entered at every use
 * (the verify-required option), so that each login takes something they
 * have and something they know.
 *
 * The portal faces the internet and cannot reach the signing service, so it
 * queues each request; the worker asks the signer and stores the result.
 */
final class SshKeys
{
    public const TYPES = ['sk-ssh-ed25519@openssh.com' => 'Ed25519 security key', 'sk-ecdsa-sha2-nistp256@openssh.com' => 'ECDSA security key'];
    public const MAX_KEYS = 5;
    public const VALIDITY_SECONDS = 16 * 3600;

    /**
     * Parses an OpenSSH public key line. Returns [type, base64 blob, comment,
     * fingerprint], or throws if it is not a security-key public key.
     */
    public static function parse(string $line): array
    {
        $line = trim(preg_replace('/\s+/', ' ', $line));
        if (strlen($line) > 2000 || !preg_match('#^(\S+) ([A-Za-z0-9+/]+={0,2})(?: (.*))?$#', $line, $m)) {
            throw new HttpError(400, 'That is not an OpenSSH public key. Paste the whole line of the .pub file.');
        }
        if (!isset(self::TYPES[$m[1]])) {
            throw new HttpError(400, 'Only keys held on a security key are accepted (made with ssh-keygen -t ed25519-sk -O verify-required). A key kept in a file can be copied without anyone knowing.');
        }
        $blob = base64_decode($m[2], true);
        if ($blob === false || strlen($blob) < 8) {
            throw new HttpError(400, 'The key is damaged.');
        }
        $len = unpack('N', substr($blob, 0, 4))[1];
        if (substr($blob, 4, $len) !== $m[1]) {
            throw new HttpError(400, 'The key’s contents do not match its type.');
        }
        $comment = mb_substr(preg_replace('/[^\p{L}\p{N} @._+-]/u', '', $m[3] ?? ''), 0, 100);
        return [$m[1], $m[2], $comment, 'SHA256:' . rtrim(base64_encode(hash('sha256', $blob, true)), '=')];
    }

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public function keys(string $userId): array
    {
        $st = $this->db->prepare('SELECT * FROM user_ssh_keys WHERE user_id = ? ORDER BY revoked_at IS NOT NULL, added_at DESC');
        $st->execute([$userId]);
        return $st->fetchAll();
    }

    public function certificates(string $userId, int $limit = 10): array
    {
        $st = $this->db->prepare('SELECT c.*, k.fingerprint, k.label FROM ssh_certificates c JOIN user_ssh_keys k ON k.id = c.key_id
                                  WHERE c.user_id = ? ORDER BY c.id DESC LIMIT ' . max(1, min($limit, 100)));
        $st->execute([$userId]);
        return $st->fetchAll();
    }

    /** Registers a key for an administrative account. */
    public function add(array $admin, array $person, string $line, string $label, string $ip, ?string $securityKeyId = null): string
    {
        if ($admin['kind'] !== 'admin' || $admin['status'] !== 'active') {
            throw new HttpError(403, 'Only an active administrative account can hold SSH keys.');
        }
        [$type, $b64, $comment, $fp] = self::parse($line);
        $count = $this->db->prepare('SELECT COUNT(*) FROM user_ssh_keys WHERE user_id = ? AND revoked_at IS NULL');
        $count->execute([$admin['id']]);
        if ((int) $count->fetchColumn() >= self::MAX_KEYS) {
            throw new HttpError(409, 'An account can hold at most ' . self::MAX_KEYS . ' keys. Revoke one you no longer use first.');
        }
        $label = mb_substr(trim($label) !== '' ? trim($label) : $comment, 0, 100);
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO user_ssh_keys (id, user_id, public_key, key_type, fingerprint, label, added_at, security_key_id) VALUES (?,?,?,?,?,?,?,?)')
                ->execute([$id, $admin['id'], $type . ' ' . $b64, $type, $fp, $label, Util::sql(), $securityKeyId]);
        } catch (\PDOException) {
            throw new HttpError(409, 'That key is already registered.');
        }
        Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'ssh_key.added', 'user', $admin['id'],
            ['account' => $admin['username'], 'fingerprint' => $fp, 'type' => $type], $ip);
        return $id;
    }

    public function revoke(array $admin, array $person, string $keyId, string $ip): void
    {
        $st = $this->db->prepare('SELECT * FROM user_ssh_keys WHERE id = ? AND user_id = ? AND revoked_at IS NULL');
        $st->execute([$keyId, $admin['id']]);
        $k = $st->fetch() ?: throw new HttpError(404, 'No such key.');
        $this->db->prepare('UPDATE user_ssh_keys SET revoked_at = ? WHERE id = ?')->execute([Util::sql(), $keyId]);
        Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'ssh_key.revoked', 'user', $admin['id'],
            ['account' => $admin['username'], 'fingerprint' => $k['fingerprint']], $ip);
    }

    /** Queues a certificate request; the worker issues it within seconds. */
    public function request(array $admin, array $person, string $keyId, string $ip): int
    {
        if ($admin['kind'] !== 'admin' || $admin['status'] !== 'active') {
            throw new HttpError(403, 'Only an active administrative account can be given a certificate.');
        }
        $st = $this->db->prepare('SELECT * FROM user_ssh_keys WHERE id = ? AND user_id = ? AND revoked_at IS NULL');
        $st->execute([$keyId, $admin['id']]);
        $k = $st->fetch() ?: throw new HttpError(404, 'No such key.');
        $q = $this->db->prepare("SELECT COUNT(*) FROM ssh_certificates WHERE key_id = ? AND (status = 'queued' OR requested_at > UTC_TIMESTAMP() - INTERVAL 1 MINUTE)");
        $q->execute([$keyId]);
        if ((int) $q->fetchColumn() > 0) {
            throw new HttpError(429, 'A certificate for this key was asked for in the last minute. Wait a moment and reload the page.');
        }
        $this->db->prepare("INSERT INTO ssh_certificates (user_id, key_id, status, requested_at) VALUES (?,?, 'queued', ?)")->execute([$admin['id'], $keyId, Util::sql()]);
        $id = (int) $this->db->lastInsertId();
        Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'ssh_certificate.requested', 'user', $admin['id'],
            ['account' => $admin['username'], 'fingerprint' => $k['fingerprint'], 'request' => $id], $ip);
        return $id;
    }

    /** Issues queued certificates. Run by the worker, which alone may reach the signer. */
    public static function issueQueued(PDO $db, Signer $signer, int $limit = 50): int
    {
        $st = $db->prepare("SELECT c.id, c.user_id, k.public_key, k.revoked_at, k.fingerprint, u.username, u.status, u.kind, u.tenant_id, t.slug
                            FROM ssh_certificates c JOIN user_ssh_keys k ON k.id = c.key_id JOIN users u ON u.id = c.user_id JOIN tenants t ON t.id = u.tenant_id
                            WHERE c.status = 'queued' ORDER BY c.id LIMIT " . max(1, min($limit, 500)));
        $st->execute();
        $n = 0;
        foreach ($st->fetchAll() as $c) {
            $refuse = function (string $why) use ($db, $c): void {
                $db->prepare("UPDATE ssh_certificates SET status = 'refused', detail = ? WHERE id = ?")->execute([mb_substr($why, 0, 500), $c['id']]);
            };
            if ($c['kind'] !== 'admin' || $c['status'] !== 'active' || $c['revoked_at'] !== null) {
                $refuse('the account or key is no longer active');
                continue;
            }
            try {
                $r = $signer->sshCertificate($c['slug'], $c['public_key'], $c['username'], $c['username'] . '@' . $c['slug'] . ':request-' . $c['id'], self::VALIDITY_SECONDS);
            } catch (\Throwable $t) {
                $refuse($t->getMessage());
                continue;
            }
            $db->beginTransaction();
            $db->prepare("UPDATE ssh_certificates SET status = 'issued', certificate = ?, serial = ?, valid_before = ?, issued_at = ? WHERE id = ?")
                ->execute([(string) $r['certificate'], (string) ($r['serial'] ?? ''),
                           Util::sql((new \DateTimeImmutable((string) $r['valid_before']))->setTimezone(new \DateTimeZone('UTC'))), Util::sql(), $c['id']]);
            Audit::record($db, $c['tenant_id'], 'system', 'lintune-worker', 'lintune-worker', 'ssh_certificate.issued', 'user', $c['user_id'],
                ['account' => $c['username'], 'fingerprint' => $c['fingerprint'], 'serial' => (string) ($r['serial'] ?? ''), 'valid_before' => (string) $r['valid_before']]);
            $db->commit();
            $n++;
        }
        return $n;
    }
}
