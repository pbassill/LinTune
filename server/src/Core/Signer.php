<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/**
 * Client for the signing service, which listens on a Unix socket. The web
 * application holds no signing key; it can only ask, and the signer checks
 * every request for itself.
 */
final class Signer
{
    public function __construct(private ?string $socket = null)
    {
        $this->socket ??= (string) Config::get('signer_socket', '/run/lintune/signer.sock');
    }

    private function call(string $method, string $path, ?array $body = null): array
    {
        $ch = curl_init('http://signer' . $path);
        $opts = [
            CURLOPT_UNIX_SOCKET_PATH => $this->socket,
            CURLOPT_RETURNTRANSFER   => true,
            CURLOPT_CUSTOMREQUEST    => $method,
            CURLOPT_TIMEOUT          => 10,
            CURLOPT_HTTPHEADER       => ['Content-Type: application/json', 'Accept: application/json'],
        ];
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = Util::json($body);
        }
        curl_setopt_array($ch, $opts);
        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($raw === false) {
            throw new \RuntimeException('the signing service is not reachable: ' . $err);
        }
        $data = json_decode((string) $raw, true);
        if (!is_array($data)) {
            throw new \RuntimeException('the signing service returned an unreadable response');
        }
        if ($status !== 200) {
            throw new \RuntimeException('the signing service refused: ' . ($data['error'] ?? ('status ' . $status)));
        }
        return $data;
    }

    public function trust(): array
    {
        return $this->call('GET', '/v1/trust');
    }

    /** Signs a manifest; returns the SignedManifest structure. */
    public function signManifest(array $manifest): array
    {
        return $this->call('POST', '/v1/manifest', ['manifest' => $manifest]);
    }

    public function issueCertificate(string $tenant, string $systemId, string $csrPem): array
    {
        return $this->call('POST', '/v1/certificate', ['tenant' => $tenant, 'system_id' => $systemId, 'csr_pem' => $csrPem]);
    }

    /**
     * Asks for an SSH user certificate for a hardware-backed key. The signer
     * enforces what may be certified; see core/signer.
     */
    public function sshCertificate(string $tenant, string $publicKey, string $principal, string $keyId, int $validitySeconds): array
    {
        return $this->call('POST', '/v1/ssh-certificate', ['tenant' => $tenant, 'public_key' => $publicKey,
            'principal' => $principal, 'key_id' => $keyId, 'validity_seconds' => $validitySeconds]);
    }

    /** Has the signer open an escrow deposit and seal it again to a one-time key. */
    public function escrowOpen(string $tenant, string $sealed, string $recipient, string $reference): array
    {
        return $this->call('POST', '/v1/escrow/open', ['tenant' => $tenant, 'sealed' => $sealed, 'recipient' => $recipient, 'reference' => $reference]);
    }

    /**
     * Seals a system's secrets again, from the tenant's secrets key to the
     * system's own. Returns name => sealed.
     */
    public function sealSecrets(string $tenant, string $systemId, string $recipient, array $sealed): array
    {
        $r = $this->call('POST', '/v1/secrets/seal', ['tenant' => $tenant, 'system_id' => $systemId, 'recipient' => $recipient, 'secrets' => (object) $sealed]);
        return (array) ($r['secrets'] ?? []);
    }

    /** Signs a support grant; returns the signed grant with its key certificate. */
    public function supportGrant(array $grant): array
    {
        return $this->call('POST', '/v1/support-grant', ['grant' => $grant]);
    }

    public function logHead(): array
    {
        return $this->call('GET', '/v1/log/head');
    }
}
