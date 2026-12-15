<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * The register of security keys (YubiKeys) and their life: issue at the key
 * issuing station after the key proves it is genuine, use for every factor a
 * person needs, loss, return and destruction.
 *
 * Losing a key withdraws everything it held at once: its sign-in credentials
 * leave every workstation at the next check-in, its SSH keys are revoked on
 * every server, its WebAuthn registrations stop working, and its one-time
 * password slot is no longer accepted.
 *
 * A YubiKey's firmware cannot be updated, so its version is tracked like any
 * other software and matched against Yubico's published advisories.
 */
final class SecurityKeys
{
    public const STATUSES = ['stock' => 'In stock', 'issued' => 'Issued', 'lost' => 'Lost', 'returned' => 'Returned', 'destroyed' => 'Destroyed'];
    public const MODELS = ['YubiKey 5 NFC', 'YubiKey 5C NFC', 'YubiKey 5C', 'YubiKey 5 Nano', 'YubiKey 5C Nano', 'YubiKey 5Ci', 'YubiKey 5 FIPS',
        'YubiKey 5C NFC FIPS', 'YubiKey Bio - FIDO Edition', 'YubiKey C Bio - FIDO Edition', 'Security Key NFC', 'Security Key C NFC'];

    /**
     * Yubico's advisories that concern the keys LinTune manages, by model
     * family and the first firmware version that is not affected.
     */
    public const ADVISORIES = [
        ['id' => 'YSA-2024-03', 'cve' => 'CVE-2024-45678', 'title' => 'Infineon ECDSA private key recovery (EUCLEAK)', 'severity' => 'moderate',
         'url' => 'https://www.yubico.com/support/security-advisories/ysa-2024-03/',
         'fixed' => ['yubikey5' => '5.7.0', 'yubikey5fips' => '5.7.0', 'securitykey' => '5.7.0', 'bio' => '5.7.2'],
         'note' => 'A clone of the key’s ECDSA credentials is possible with physical possession and specialist equipment. The firmware cannot be updated; replace the key.'],
        ['id' => 'YSA-2024-02', 'cve' => 'CVE-2024-35311', 'title' => 'FIDO relying-party enumeration', 'severity' => 'low',
         'url' => 'https://www.yubico.com/support/security-advisories/ysa-2024-02/',
         'fixed' => ['yubikey5' => '5.7.0', 'securitykey' => '5.7.0', 'bio' => '5.6.4'],
         'note' => 'Without the PIN, someone holding the key can list the sites it holds discoverable credentials for.'],
    ];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function family(string $model): string
    {
        $m = strtolower($model);
        return match (true) {
            str_contains($m, 'bio') => 'bio',
            str_contains($m, 'security key') => 'securitykey',
            str_contains($m, 'fips') => 'yubikey5fips',
            str_contains($m, 'yubikey 5') => 'yubikey5',
            default => 'other',
        };
    }

    /** The advisories that affect a key of this model and firmware. */
    public static function advisoriesFor(string $model, string $firmware): array
    {
        $fam = self::family($model);
        return array_values(array_filter(self::ADVISORIES,
            fn($a) => isset($a['fixed'][$fam]) && version_compare($firmware, $a['fixed'][$fam], '<')));
    }

    public function keys(string $filter = ''): array
    {
        $sql = 'SELECT k.*, u.username, u.display_name, a.username AS issued_by_name,
                       (SELECT COUNT(*) FROM u2f_credentials c WHERE c.security_key_id = k.id AND c.revoked_at IS NULL)
                     + (SELECT COUNT(*) FROM webauthn_credentials w WHERE w.security_key_id = k.id AND w.revoked_at IS NULL)
                     + (SELECT COUNT(*) FROM user_ssh_keys s WHERE s.security_key_id = k.id AND s.revoked_at IS NULL) AS credentials
                FROM security_keys k LEFT JOIN users u ON u.id = k.user_id LEFT JOIN admins a ON a.id = k.issued_by WHERE k.tenant_id = ?';
        $args = [$this->tenantId];
        if (isset(self::STATUSES[$filter])) {
            $sql .= ' AND k.status = ?';
            $args[] = $filter;
        }
        $st = $this->db->prepare($sql . ' ORDER BY k.status = \'issued\' DESC, u.username, k.serial LIMIT 5000');
        $st->execute($args);
        return array_map(fn($k) => $k + ['advisories' => self::advisoriesFor($k['model'], $k['firmware'])], $st->fetchAll());
    }

    public function key(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such security key.');
        }
        $st = $this->db->prepare('SELECT k.*, u.username, u.display_name FROM security_keys k LEFT JOIN users u ON u.id = k.user_id WHERE k.id = ? AND k.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $k = $st->fetch() ?: throw new HttpError(404, 'No such security key.');
        return $k + ['advisories' => self::advisoriesFor($k['model'], $k['firmware'])];
    }

    /** The keys a person holds now. */
    public function heldBy(string $userId): array
    {
        $st = $this->db->prepare("SELECT * FROM security_keys WHERE user_id = ? AND status = 'issued' ORDER BY issued_at");
        $st->execute([$userId]);
        return array_map(fn($k) => $k + ['advisories' => self::advisoriesFor($k['model'], $k['firmware'])], $st->fetchAll());
    }

    /** Counts for the register's summary, and the keys an advisory affects. */
    public function summary(): array
    {
        $out = array_fill_keys(array_keys(self::STATUSES), 0) + ['affected' => 0, 'unattested' => 0];
        foreach ($this->keys() as $k) {
            $out[$k['status']]++;
            if ($k['status'] === 'issued' && $k['advisories'] !== []) {
                $out['affected']++;
            }
            if ($k['status'] === 'issued' && !(int) $k['attested']) {
                $out['unattested']++;
            }
        }
        return $out;
    }

    /**
     * Issues a key to a person, or puts it in stock, once its attestation has
     * been verified at the issuing station. Optionally programmes its
     * one-time password slot: the secret is sealed for the portal, which
     * alone checks the codes, and the command to programme the key is
     * returned to be shown once.
     *
     * @param array $attestation the result of WebAuthn::verifyRegistration
     */
    public function issue(array $actor, array $in, array $attestation, string $ip): array
    {
        $serial = trim((string) ($in['serial'] ?? ''));
        $model = trim((string) ($in['model'] ?? ''));
        $firmware = trim((string) ($in['firmware'] ?? ''));
        if (!preg_match('/^[0-9]{6,12}$/', $serial)) {
            throw new HttpError(400, 'The serial number is the 6 to 12 digits printed on the key, or shown by “ykman info”.');
        }
        if ($model === '' || mb_strlen($model) > 80 || preg_match('/[\x00-\x1f]/', $model)) {
            throw new HttpError(400, 'Give the key’s model, as “ykman info” shows it.');
        }
        if (!preg_match('/^\d+\.\d+\.\d+$/', $firmware)) {
            throw new HttpError(400, 'The firmware version is three numbers, such as 5.7.1.');
        }
        $min = (string) $this->db->query('SELECT min_key_firmware FROM tenants WHERE id = ' . $this->db->quote($this->tenantId))->fetchColumn();
        if (version_compare($firmware, $min, '<')) {
            throw new HttpError(409, "This key’s firmware, {$firmware}, is older than the minimum of {$min} that this organisation accepts. Firmware cannot be updated: issue a newer key.");
        }
        if (!$attestation['attested']) {
            throw new HttpError(409, 'This key could not prove that it was made by a trusted manufacturer: its attestation does not chain to a pinned root. It has not been issued.');
        }
        $userId = null;
        if (($in['user_id'] ?? '') !== '') {
            $u = (new Directory($this->db, $this->tenantId))->user((string) $in['user_id']);
            if ($u['kind'] !== 'person' || !in_array($u['status'], ['staged', 'active'], true)) {
                throw new HttpError(409, 'Keys are issued to current people.');
            }
            $userId = $u['id'];
        }
        $otp = null;
        $sealed = null;
        $publicId = null;
        if (!empty($in['program_otp'])) {
            $portalKey = base64_decode((string) Config::get('portal_otp_public_key', ''), true);
            if ($portalKey === false || strlen($portalKey) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
                throw new HttpError(409, 'The portal’s one-time password key is not configured (portal_otp_public_key), so the slot cannot be programmed.');
            }
            $publicIdBin = "\xcc\xcc" . random_bytes(4); // modhex "cccc…": LinTune's own, never Yubico's cloud
            $privateId = random_bytes(6);
            $aes = random_bytes(16);
            $publicId = YubicoOtp::modhex($publicIdBin);
            $sealed = sodium_crypto_box_seal($privateId . $aes, $portalKey);
            $otp = 'ykman otp yubiotp --force --public-id ' . $publicId . ' --private-id ' . bin2hex($privateId) . ' --key ' . bin2hex($aes) . ' 1';
            sodium_memzero($aes);
        }
        $status = $userId ? 'issued' : 'stock';
        $now = Util::sql();
        $this->db->beginTransaction();
        try {
            $st = $this->db->prepare('SELECT * FROM security_keys WHERE tenant_id = ? AND serial = ? FOR UPDATE');
            $st->execute([$this->tenantId, $serial]);
            $existing = $st->fetch();
            if ($existing && !in_array($existing['status'], ['stock', 'returned'], true)) {
                throw new HttpError(409, 'That key is already in the register as ' . strtolower(self::STATUSES[$existing['status']]) . '.');
            }
            $id = $existing['id'] ?? Util::uuid();
            if ($existing) {
                $this->db->prepare('UPDATE security_keys SET model = ?, firmware = ?, user_id = ?, status = ?, status_reason = \'\', attested = 1, attestation_subject = ?, aaguid = ?,
                                           otp_public_id = ?, otp_sealed = ?, otp_counter = -1, issued_at = ?, issued_by = ?, status_changed_at = ? WHERE id = ?')
                    ->execute([$model, $firmware, $userId, $status, $attestation['attestation_subject'], $attestation['aaguid'], $publicId, $sealed,
                               $userId ? $now : null, $userId ? $actor['id'] : null, $now, $id]);
            } else {
                $this->db->prepare('INSERT INTO security_keys (id, tenant_id, serial, model, firmware, user_id, status, attested, attestation_subject, aaguid,
                                                               otp_public_id, otp_sealed, issued_at, issued_by, status_changed_at, created_at)
                                    VALUES (?,?,?,?,?,?,?, 1, ?,?,?,?,?,?,?,?)')
                    ->execute([$id, $this->tenantId, $serial, $model, $firmware, $userId, $status, $attestation['attestation_subject'], $attestation['aaguid'],
                               $publicId, $sealed, $userId ? $now : null, $userId ? $actor['id'] : null, $now, $now]);
            }
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $userId ? 'security_key.issued' : 'security_key.stocked',
                'security_key', $id, ['serial' => $serial, 'model' => $model, 'firmware' => $firmware, 'attestation' => $attestation['attestation_subject'],
                                      'to' => $userId ? ($u['username'] ?? '') : null, 'otp' => $publicId !== null], $ip);
            $this->db->commit();
        } catch (\Throwable $t) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $t;
        }
        return [$id, $otp];
    }

    /**
     * Marks a key lost, returned or destroyed, withdrawing everything it held.
     * People report their own keys lost from the portal ($actorType user).
     */
    public function setStatus(array $actor, string $id, string $to, string $reason, string $ip, string $actorType = 'admin'): void
    {
        $k = $this->key($id);
        $allowed = ['lost' => ['issued', 'stock'], 'returned' => ['issued', 'lost'], 'destroyed' => ['stock', 'returned', 'lost', 'issued']];
        if (!isset($allowed[$to]) || !in_array($k['status'], $allowed[$to], true)) {
            throw new HttpError(409, 'That change does not apply to a key that is ' . strtolower(self::STATUSES[$k['status']]) . '.');
        }
        $now = Util::sql();
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE security_keys SET status = ?, status_reason = ?, status_changed_at = ? WHERE id = ?')
            ->execute([$to, mb_substr(trim($reason), 0, 200), $now, $id]);
        if ($to === 'returned') {
            $this->db->prepare('UPDATE security_keys SET user_id = NULL WHERE id = ?')->execute([$id]);
        }
        $withdrawn = $this->withdraw($id, $now);
        Audit::record($this->db, $this->tenantId, $actorType, $actor['id'], $actor['username'], 'security_key.' . $to, 'security_key', $id,
            ['serial' => $k['serial'], 'holder' => $k['username'], 'withdrawn' => $withdrawn] + ($reason !== '' ? ['reason' => $reason] : []), $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    /** Revokes every credential a key holds. Must run inside a transaction. */
    private function withdraw(string $keyId, string $now): int
    {
        $n = 0;
        foreach (['u2f_credentials', 'webauthn_credentials', 'user_ssh_keys'] as $table) {
            $st = $this->db->prepare("UPDATE {$table} SET revoked_at = ? WHERE security_key_id = ? AND revoked_at IS NULL");
            $st->execute([$now, $keyId]);
            $n += $st->rowCount();
        }
        return $n;
    }

    public function saveSettings(array $actor, string $minFirmware, bool $required, int $rotateHours, string $ip): void
    {
        if (!preg_match('/^\d+\.\d+\.\d+$/', $minFirmware) || $rotateHours < 1 || $rotateHours > 72) {
            throw new HttpError(400, 'The minimum firmware is three numbers, such as 5.7.0, and break-glass passwords are rotated 1 to 72 hours after use.');
        }
        $this->db->prepare('UPDATE tenants SET min_key_firmware = ?, security_keys_required = ?, breakglass_rotate_hours = ? WHERE id = ?')
            ->execute([$minFirmware, $required ? 1 : 0, $rotateHours, $this->tenantId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'tenant.security_key_settings', 'tenant', $this->tenantId,
            ['min_key_firmware' => $minFirmware, 'security_keys_required' => $required, 'breakglass_rotate_hours' => $rotateHours], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // --- pam_u2f credentials ---

    /**
     * Parses what pamu2fcfg prints, with or without the leading username, and
     * returns the credentials it holds.
     */
    public static function parseU2f(string $text): array
    {
        $text = trim($text);
        if ($text === '' || strlen($text) > 6000) {
            throw new HttpError(400, 'Paste the line that pamu2fcfg printed.');
        }
        if (preg_match('/^[a-z][a-z0-9_-]{0,31}:/', $text) && !preg_match('/^[A-Za-z0-9+\/=_-]{16,},/', $text)) {
            $text = substr($text, strpos($text, ':') + 1);
        }
        $out = [];
        foreach (explode(':', $text) as $c) {
            if (!preg_match('/^[A-Za-z0-9+\/=_-]{16,1000},[A-Za-z0-9+\/=_-]{16,1000},(es256|eddsa|rs256),[+a-z]{0,40}$/', $c)) {
                throw new HttpError(400, 'That is not a pam_u2f credential. Run pamu2fcfg -o pam://lintune -i pam://lintune with your key plugged in, and paste the line it prints.');
            }
            $out[] = $c;
        }
        if (count($out) > 2) {
            throw new HttpError(400, 'Paste one key’s credential at a time.');
        }
        return $out;
    }

    public function u2fCredentials(string $userId): array
    {
        $st = $this->db->prepare('SELECT c.*, k.serial FROM u2f_credentials c LEFT JOIN security_keys k ON k.id = c.security_key_id
                                  WHERE c.user_id = ? AND c.revoked_at IS NULL ORDER BY c.created_at');
        $st->execute([$userId]);
        return $st->fetchAll();
    }

    /** Adds a person's sign-in credential from the portal. */
    public function addU2f(array $person, string $text, string $keyId, string $ip): void
    {
        $creds = self::parseU2f($text);
        $key = $this->ownKey($person, $keyId);
        $this->db->beginTransaction();
        foreach ($creds as $c) {
            try {
                $this->db->prepare('INSERT INTO u2f_credentials (id, user_id, security_key_id, credential, credential_hash, label, created_at) VALUES (?,?,?,?,?,?,?)')
                    ->execute([Util::uuid(), $person['id'], $key['id'] ?? null, $c, hash('sha256', $c), $key ? 'Key ' . $key['serial'] : '', Util::sql()]);
            } catch (\PDOException) {
                $this->db->rollBack();
                throw new HttpError(409, 'That credential is already registered.');
            }
        }
        Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'u2f.added', 'user', $person['id'],
            ['key' => $key['serial'] ?? null], $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    public function revokeU2f(array $person, string $credId, string $ip): void
    {
        $st = $this->db->prepare('UPDATE u2f_credentials SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL');
        $st->execute([Util::sql(), $credId, $person['id']]);
        if ($st->rowCount() !== 1) {
            throw new HttpError(404, 'No such credential.');
        }
        Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'u2f.revoked', 'user', $person['id'], [], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // --- keys enrolled from the desktop companion ---

    /** Enrolments made on the person's computers, waiting for them here. */
    public function pendingEnrolments(string $userId): array
    {
        $this->db->prepare("UPDATE u2f_enrolments SET state = 'expired', decided_at = ? WHERE user_id = ? AND state = 'pending' AND expires_at <= ?")
            ->execute([Util::sql(), $userId, Util::sql()]);
        $st = $this->db->prepare("SELECT e.id, e.created_at, e.expires_at, s.hostname FROM u2f_enrolments e JOIN systems s ON s.id = e.system_id
                                  WHERE e.user_id = ? AND e.state = 'pending' ORDER BY e.created_at");
        $st->execute([$userId]);
        return $st->fetchAll();
    }

    /**
     * Confirms a key enrolled on a computer, with the code the LinTune app
     * showed there; only then does it count for signing in. Five wrong codes
     * set the enrolment aside, as someone may be guessing.
     */
    public function confirmEnrolment(array $person, string $id, string $code, string $keyId, string $ip): void
    {
        $st = $this->db->prepare("SELECT * FROM u2f_enrolments WHERE id = ? AND user_id = ? AND state = 'pending'");
        $st->execute([$id, $person['id']]);
        $e = $st->fetch() ?: throw new HttpError(404, 'That enrolment is no longer waiting: it may have expired. Enrol the key again from the LinTune app.');
        if ($e['expires_at'] <= Util::sql()) {
            $this->db->prepare("UPDATE u2f_enrolments SET state = 'expired', decided_at = ? WHERE id = ?")->execute([Util::sql(), $id]);
            throw new HttpError(410, 'That enrolment has expired. Enrol the key again from the LinTune app.');
        }
        $typed = strtoupper(preg_replace('/[\s-]+/', '', $code) ?? '');
        if (!hash_equals($e['code'], $typed)) {
            $attempts = (int) $e['attempts'] + 1;
            $this->db->prepare('UPDATE u2f_enrolments SET attempts = ?, state = ?, decided_at = ? WHERE id = ?')
                ->execute([$attempts, $attempts >= 5 ? 'rejected' : 'pending', $attempts >= 5 ? Util::sql() : null, $id]);
            Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'u2f.enrolment_code_wrong', 'user', $person['id'],
                ['attempts' => $attempts], $ip);
            throw new HttpError(400, $attempts >= 5 ? 'That code was wrong five times, so the enrolment has been set aside. Enrol the key again from the LinTune app.'
                : 'That is not the code the LinTune app showed. Check it and try again.');
        }
        $this->addU2f($person, $e['credential'], $keyId, $ip);
        $this->db->prepare("UPDATE u2f_enrolments SET state = 'confirmed', decided_at = ? WHERE id = ?")->execute([Util::sql(), $id]);
        Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'u2f.enrolment_confirmed', 'user', $person['id'],
            ['system' => $e['system_id']], $ip);
    }

    /** Sets aside a key enrolled on a computer that the person did not enrol. */
    public function rejectEnrolment(array $person, string $id, string $ip): void
    {
        $st = $this->db->prepare("UPDATE u2f_enrolments SET state = 'rejected', decided_at = ? WHERE id = ? AND user_id = ? AND state = 'pending'");
        $st->execute([Util::sql(), $id, $person['id']]);
        if ($st->rowCount() !== 1) {
            throw new HttpError(404, 'That enrolment is no longer waiting.');
        }
        Audit::record($this->db, $this->tenantId, 'user', $person['id'], $person['username'], 'u2f.enrolment_rejected', 'user', $person['id'], [], $ip);
    }

    /**
     * The person's own issued key, named by a credential's registration. A
     * person who holds keys must say which one a credential lives on, so that
     * losing that key withdraws it.
     */
    public function ownKey(array $person, string $keyId): ?array
    {
        $held = $this->heldBy($person['id']);
        if ($keyId === '') {
            if ($held !== []) {
                throw new HttpError(400, 'Choose which of your security keys this is, so that it can be withdrawn if the key is lost.');
            }
            return null;
        }
        foreach ($held as $k) {
            if ($k['id'] === $keyId) {
                return $k;
            }
        }
        throw new HttpError(404, 'You do not hold that key.');
    }

    // --- one-time passwords ---

    /**
     * Checks a Yubico OTP typed by a person's key, with the secret only the
     * portal can open. Returns the key on success.
     */
    public function verifyOtp(array $person, string $otp, string $portalSecret): ?array
    {
        if (!preg_match('/^[cbdefghijklnrtuv]{44}$/', $otp)) {
            return null;
        }
        $st = $this->db->prepare("SELECT * FROM security_keys WHERE otp_public_id = ? AND user_id = ? AND status = 'issued' AND otp_sealed IS NOT NULL");
        $st->execute([substr($otp, 0, 12), $person['id']]);
        $k = $st->fetch();
        if (!$k) {
            return null;
        }
        $kp = base64_decode($portalSecret, true);
        if ($kp === false || strlen($kp) !== SODIUM_CRYPTO_BOX_SECRETKEYBYTES) {
            return null;
        }
        $pair = sodium_crypto_box_keypair_from_secretkey_and_publickey($kp, sodium_crypto_box_publickey_from_secretkey($kp));
        $plain = sodium_crypto_box_seal_open($k['otp_sealed'], $pair);
        if ($plain === false || strlen($plain) !== 22) {
            return null;
        }
        $counter = YubicoOtp::check(substr($otp, 12), substr($plain, 0, 6), substr($plain, 6));
        sodium_memzero($plain);
        if ($counter === null || $counter <= (int) $k['otp_counter']) {
            return null;
        }
        $upd = $this->db->prepare('UPDATE security_keys SET otp_counter = ? WHERE id = ? AND otp_counter < ?');
        $upd->execute([$counter, $k['id'], $counter]);
        return $upd->rowCount() === 1 ? $k : null;
    }
}

/** Yubico OTP: the 44 characters a YubiKey types, checked with its AES key. */
final class YubicoOtp
{
    private const MODHEX = 'cbdefghijklnrtuv';

    public static function modhex(string $bin): string
    {
        return strtr(bin2hex($bin), '0123456789abcdef', self::MODHEX);
    }

    public static function unmodhex(string $m): string
    {
        return (string) hex2bin(strtr($m, self::MODHEX, '0123456789abcdef'));
    }

    private static function crcOk(string $token): bool
    {
        $crc = 0xffff;
        for ($i = 0; $i < 16; $i++) {
            $crc ^= ord($token[$i]);
            for ($j = 0; $j < 8; $j++) {
                $lsb = $crc & 1;
                $crc >>= 1;
                if ($lsb) {
                    $crc ^= 0x8408;
                }
            }
        }
        return $crc === 0xf0b8;
    }

    /** Returns the token's counter (usage counter and session counter), or null if it is not genuine. */
    public static function check(string $cipherModhex, string $privateId, string $aesKey): ?int
    {
        $token = openssl_decrypt(self::unmodhex($cipherModhex), 'aes-128-ecb', $aesKey, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING);
        if ($token === false || strlen($token) !== 16 || !self::crcOk($token) || !hash_equals($privateId, substr($token, 0, 6))) {
            return null;
        }
        $use = unpack('v', substr($token, 6, 2))[1] & 0x7fff;
        return ($use << 8) | ord($token[11]);
    }

    /** Makes a token as a key would, for tests. */
    public static function make(string $publicId, string $privateId, string $aesKey, int $use, int $session): string
    {
        $t = $privateId . pack('v', $use) . random_bytes(3) . chr($session) . random_bytes(2);
        $crc = 0xffff;
        for ($i = 0; $i < 14; $i++) {
            $crc ^= ord($t[$i]);
            for ($j = 0; $j < 8; $j++) {
                $lsb = $crc & 1;
                $crc >>= 1;
                if ($lsb) {
                    $crc ^= 0x8408;
                }
            }
        }
        $t .= pack('v', ~$crc & 0xffff);
        return self::modhex($publicId) . self::modhex((string) openssl_encrypt($t, 'aes-128-ecb', $aesKey, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING));
    }
}
