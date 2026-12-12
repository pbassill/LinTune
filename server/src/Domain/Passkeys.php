<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Request;
use LinTune\Core\Util;
use LinTune\Core\WebAuthn;
use LinTune\Core\WebAuthnError;
use PDO;

/**
 * The WebAuthn credentials of one console administrator or one person, and
 * the ceremonies that use them. Each ceremony has a challenge of its own,
 * kept for five minutes and spent at its first use. The relying party and
 * the web addresses allowed are set per face in the configuration, as
 * webauthn.rp_id and webauthn.origins.
 */
final class Passkeys
{
    public const CHALLENGE_SECONDS = 300;

    public function __construct(private PDO $db, private string $tenantId, private string $ownerType, private string $ownerId)
    {
    }

    public static function rpId(): string
    {
        return (string) Config::get('webauthn.rp_id', 'localhost');
    }

    public static function origins(): array
    {
        return array_values(array_filter((array) Config::get('webauthn.origins', []), 'is_string'));
    }

    /** The attestation roots the operator pins, as PEM certificates. */
    public static function roots(): array
    {
        $path = (string) Config::get('attestation_roots', '');
        if ($path === '' || !is_readable($path)) {
            return [];
        }
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', (string) file_get_contents($path), $m);
        return $m[0];
    }

    public function credentials(): array
    {
        $st = $this->db->prepare('SELECT w.*, k.serial FROM webauthn_credentials w LEFT JOIN security_keys k ON k.id = w.security_key_id
                                  WHERE w.owner_type = ? AND w.owner_id = ? AND w.rp_id = ? AND w.revoked_at IS NULL ORDER BY w.created_at');
        $st->execute([$this->ownerType, $this->ownerId, self::rpId()]);
        return $st->fetchAll();
    }

    public function has(): bool
    {
        return $this->credentials() !== [];
    }

    public function challenge(string $purpose): string
    {
        $c = WebAuthn::challenge();
        $this->db->prepare('DELETE FROM webauthn_challenges WHERE owner_type = ? AND owner_id = ? AND expires_at < ?')
            ->execute([$this->ownerType, $this->ownerId, Util::sql()]);
        $this->db->prepare('INSERT INTO webauthn_challenges (challenge_hash, purpose, owner_type, owner_id, expires_at) VALUES (?,?,?,?,?)')
            ->execute([hash('sha256', $c), $purpose, $this->ownerType, $this->ownerId, Util::sql(Util::now()->modify('+' . self::CHALLENGE_SECONDS . ' seconds'))]);
        return $c;
    }

    /** Spends the challenge a response answers; returns it, or throws. */
    private function take(string $purpose, string $clientDataJSON): string
    {
        $c = json_decode($clientDataJSON, true);
        $challenge = is_array($c) && is_string($c['challenge'] ?? null) ? $c['challenge'] : '';
        $st = $this->db->prepare('DELETE FROM webauthn_challenges WHERE challenge_hash = ? AND purpose = ? AND owner_type = ? AND owner_id = ? AND expires_at >= ?');
        $st->execute([hash('sha256', $challenge), $purpose, $this->ownerType, $this->ownerId, Util::sql()]);
        if ($st->rowCount() !== 1) {
            throw new HttpError(400, 'That security key request has expired or was already used. Reload the page and try again.');
        }
        return $challenge;
    }

    public function creationOptions(string $purpose, string $name, string $display): array
    {
        return WebAuthn::creationOptions(self::rpId(), 'LinTune', hash('sha256', $this->ownerType . ':' . $this->ownerId, true), $name, $display,
            $this->challenge($purpose), array_column($this->credentials(), 'credential_id'));
    }

    public function requestOptions(string $purpose): array
    {
        return WebAuthn::requestOptions(self::rpId(), $this->challenge($purpose), array_column($this->credentials(), 'credential_id'));
    }

    /** The posted fields of a WebAuthn response, decoded. */
    public static function posted(Request $req): ?array
    {
        $f = [];
        foreach (['client' => 'webauthn_client', 'data' => 'webauthn_data', 'sig' => 'webauthn_sig', 'id' => 'webauthn_id'] as $k => $name) {
            $v = $req->input($name);
            if (strlen($v) > 8192) {
                return null;
            }
            $f[$k] = $v;
        }
        if ($f['client'] === '' || $f['data'] === '') {
            return null;
        }
        try {
            $f['client'] = WebAuthn::unb64u($f['client']);
            $f['data'] = WebAuthn::unb64u($f['data']);
            $f['sig'] = WebAuthn::unb64u($f['sig']);
        } catch (WebAuthnError) {
            return null;
        }
        return $f;
    }

    /** Verifies a registration ceremony without keeping the credential (the issuing station's check). */
    public function attest(string $purpose, array $f): array
    {
        $challenge = $this->take($purpose, $f['client']);
        try {
            return WebAuthn::verifyRegistration($f['client'], $f['data'], $challenge, self::origins(), self::rpId(), self::roots());
        } catch (WebAuthnError $e) {
            throw new HttpError(400, $e->getMessage());
        }
    }

    /** Registers a credential. */
    public function register(array $f, string $label, ?string $securityKeyId, array $actor, string $actorType, string $ip): array
    {
        $r = $this->attest('register', $f);
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO webauthn_credentials (id, tenant_id, owner_type, owner_id, rp_id, credential_id, credential_hash, public_key, alg,
                                                                  sign_count, aaguid, attested, security_key_id, label, created_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $this->ownerType, $this->ownerId, self::rpId(), $r['id'], hash('sha256', $r['id']), $r['public_key'], $r['alg'],
                           $r['count'], $r['aaguid'], $r['attested'] ? 1 : 0, $securityKeyId, mb_substr(trim($label), 0, 100), Util::sql()]);
        } catch (\PDOException) {
            throw new HttpError(409, 'That security key is already registered.');
        }
        Audit::record($this->db, $this->tenantId, $actorType, $actor['id'], $actor['username'], 'webauthn.registered', $this->ownerType, $this->ownerId,
            ['label' => $label, 'attested' => $r['attested'], 'aaguid' => $r['aaguid']], $ip);
        return $r;
    }

    /** Verifies an assertion with one of the owner's credentials; returns that credential. */
    public function verify(string $purpose, array $f): array
    {
        $challenge = $this->take($purpose, $f['client']);
        $st = $this->db->prepare('SELECT * FROM webauthn_credentials WHERE credential_hash = ? AND owner_type = ? AND owner_id = ? AND rp_id = ? AND revoked_at IS NULL');
        $st->execute([hash('sha256', $f['id']), $this->ownerType, $this->ownerId, self::rpId()]);
        $cred = $st->fetch() ?: throw new HttpError(400, 'That security key is not registered to you, or has been withdrawn.');
        try {
            $count = WebAuthn::verifyAssertion($f['client'], $f['data'], $f['sig'], $challenge, self::origins(), self::rpId(), $cred);
        } catch (WebAuthnError $e) {
            throw new HttpError(400, $e->getMessage());
        }
        $this->db->prepare('UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?')->execute([$count, Util::sql(), $cred['id']]);
        return $cred;
    }

    public function revoke(string $credId, array $actor, string $actorType, string $ip): void
    {
        $st = $this->db->prepare('UPDATE webauthn_credentials SET revoked_at = ? WHERE id = ? AND owner_type = ? AND owner_id = ? AND revoked_at IS NULL');
        $st->execute([Util::sql(), $credId, $this->ownerType, $this->ownerId]);
        if ($st->rowCount() !== 1) {
            throw new HttpError(404, 'No such security key.');
        }
        Audit::record($this->db, $this->tenantId, $actorType, $actor['id'], $actor['username'], 'webauthn.revoked', $this->ownerType, $this->ownerId, [], $ip);
    }
}
