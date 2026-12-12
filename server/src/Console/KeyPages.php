<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Core\Util;
use LinTune\Domain\Access;
use LinTune\Domain\Breakglass;
use LinTune\Domain\Directory;
use LinTune\Domain\Passkeys;
use LinTune\Domain\SecurityKeys;

/**
 * The console's pages for security keys: an administrator's own, the register
 * of keys issued to people, sign-in bypasses, the break-glass escrow, account
 * leases, and the approvals these need.
 */
trait KeyPages
{
    public const KEY_MESSAGES = [
        'key_registered' => 'Your security key is registered. From now on you sign in, and confirm sensitive actions, with a security key; the authenticator app is no longer accepted.',
        'key_removed' => 'The security key has been removed.',
        'key_lost' => 'The key is marked lost. Everything it held is withdrawn: sign-in credentials leave each workstation, and its SSH keys are refused by each server, at their next check-in.',
        'key_returned' => 'The key is marked returned and is back in stock. Its credentials have been withdrawn; reset it before issuing it again.',
        'key_destroyed' => 'The key is recorded as destroyed.',
        'key_settings' => 'The security key settings have been saved.',
        'bypass_requested' => 'The bypass waits for a second global administrator’s approval under Approvals.',
        'admin_password_requested' => 'Clearing the administrative password waits for a second global administrator’s approval under Approvals.',
        'enrolment_requested' => 'A new enrolment code for an enrolled person waits for a second global administrator’s approval; the approver is shown the code.',
        'breakglass_requested' => 'The retrieval waits for a second global administrator’s approval. Once approved, open it here to see the password, once.',
        'lease_saved' => 'The lease has been saved. It reaches the group’s systems at their next check-in.',
    ];

    private function keyRoutes(Router $r): void
    {
        $r->add('POST', '/profile/keys', fn() => $this->registerOwnKey());
        $r->add('POST', '/profile/keys/{id}/revoke', fn($q, $p) => $this->revokeOwnKey($p['id']));
        $r->add('GET', '/security-keys', fn() => $this->keyRegister());
        $r->add('POST', '/security-keys', fn() => $this->issueKey());
        $r->add('POST', '/security-keys/settings', fn() => $this->keySettings());
        $r->add('POST', '/security-keys/{id}/status', fn($q, $p) => $this->keyStatus($p['id']));
        $r->add('POST', '/users/{id}/bypass', fn($q, $p) => $this->requestBypass($p['id']));
        $r->add('POST', '/users/{id}/admin-account/password', fn($q, $p) => $this->requestAdminPasswordReset($p['id']));
        $r->add('POST', '/systems/{id}/breakglass', fn($q, $p) => $this->requestBreakglass($p['id']));
        $r->add('GET', '/breakglass/{id}', fn($q, $p) => $this->breakglassPage($p['id']));
        $r->add('POST', '/breakglass/{id}/collect', fn($q, $p) => $this->collectBreakglass($p['id']));
        $r->add('POST', '/groups/{id}/lease', fn($q, $p) => $this->saveLease($p['id']));
    }

    private function keys(): SecurityKeys
    {
        return new SecurityKeys($this->db, $this->auth->admin['tenant_id']);
    }

    // --- an administrator's own keys ---

    private function registerOwnKey(): Response
    {
        if (!$this->auth->fullyAuthenticated()) {
            return Response::redirect('/login');
        }
        $this->auth->checkCsrf($this->req);
        $f = Passkeys::posted($this->req) ?? throw new HttpError(400, 'Use the button, with your security key plugged in.');
        $a = $this->auth->admin;
        $label = $this->req->input('label');
        if ($label === '') {
            throw new HttpError(400, 'Give the key a name.');
        }
        // Registering a key changes how this administrator signs in, so it
        // needs the factor they have now: a fresh authenticator code for a
        // first key, and for a further one a sign-in with a key in the last
        // fifteen minutes (a key's answer cannot confirm the registration of
        // another in the same form).
        if ($this->auth->passkeys()->has()) {
            $since = new \DateTimeImmutable((string) $this->auth->session['created_at'], new \DateTimeZone('UTC'));
            if ($since->getTimestamp() < time() - 900) {
                throw new HttpError(403, 'To add another key, sign out and sign in again with a key you hold, then add the new one within fifteen minutes.');
            }
        } else {
            $this->totpStepUp();
        }
        $this->auth->passkeys()->register($f, $label, null, $a, 'admin', $this->ip());
        return Response::redirect('/profile?m=key_registered#keys');
    }

    private function revokeOwnKey(string $id): Response
    {
        if (!$this->auth->fullyAuthenticated()) {
            return Response::redirect('/login');
        }
        $this->auth->checkCsrf($this->req);
        $this->stepUp();
        $keys = $this->auth->passkeys();
        if (count($keys->credentials()) < 2) {
            throw new HttpError(409, 'You cannot remove your only security key. Register another first, or ask another global administrator to reset your second factor.');
        }
        $keys->revoke($id, $this->auth->admin, 'admin', $this->ip());
        return Response::redirect('/profile?m=key_removed#keys');
    }

    // --- the register ---

    private function keyRegister(?array $issued = null): Response
    {
        $this->gate();
        $filter = $this->req->q('status');
        $k = $this->keys();
        $d = $this->directory();
        $options = $this->auth->can('keys.manage')
            ? (new Passkeys($this->db, $this->auth->admin['tenant_id'], 'admin', $this->auth->admin['id']))->creationOptions('issue', 'issuing-station', 'Key issuing station')
            : null;
        $settings = $this->db->prepare('SELECT min_key_firmware, security_keys_required, breakglass_rotate_hours FROM tenants WHERE id = ?');
        $settings->execute([$this->auth->admin['tenant_id']]);
        return $this->page('security_keys', 'Security keys', [
            'keys' => $k->keys($filter), 'filter' => $filter, 'summary' => $k->summary(), 'issued' => $issued,
            'people' => array_values(array_filter($d->users(), fn($u) => in_array($u['status'], ['staged', 'active'], true))),
            'issueOptions' => $options, 'models' => SecurityKeys::MODELS, 'advisories' => SecurityKeys::ADVISORIES,
            'settings' => $settings->fetch(), 'rootsPinned' => count(Passkeys::roots()),
        ], 'security_keys');
    }

    /**
     * Issues a key at the issuing station: the key itself answers a
     * registration with its attestation, which must chain to a pinned root.
     * The registration is not kept; it serves only to prove the key genuine.
     */
    private function issueKey(): Response
    {
        $this->gate('keys.manage', true);
        $f = Passkeys::posted($this->req) ?? throw new HttpError(400, 'Use the button, with the key to be issued plugged in.');
        if (Passkeys::roots() === []) {
            throw new HttpError(409, 'No attestation roots are pinned (attestation_roots in the console configuration), so no key can prove it is genuine. Pin Yubico’s FIDO attestation root first.');
        }
        $att = (new Passkeys($this->db, $this->auth->admin['tenant_id'], 'admin', $this->auth->admin['id']))->attest('issue', $f);
        $in = ['serial' => $this->req->input('serial'), 'model' => $this->req->input('model'), 'firmware' => $this->req->input('firmware'),
               'user_id' => $this->req->input('user_id'), 'program_otp' => $this->req->input('program_otp') === '1'];
        [$id, $otp] = $this->keys()->issue($this->auth->admin, $in, $att, $this->ip());
        return $this->keyRegister(['id' => $id, 'otp' => $otp, 'serial' => $in['serial'], 'attestation' => $att['attestation_subject']]);
    }

    private function keyStatus(string $id): Response
    {
        $this->gate('keys.manage', true);
        $to = $this->req->input('to');
        $this->keys()->setStatus($this->auth->admin, $id, $to, $this->req->input('reason'), $this->ip());
        $back = $this->req->input('back');
        return Response::redirect((Util::isUuid($back) ? '/users/' . $back : '/security-keys') . '?m=key_' . $to);
    }

    private function keySettings(): Response
    {
        $this->gate('access.manage', true);
        $this->stepUp();
        $this->keys()->saveSettings($this->auth->admin, $this->req->input('min_key_firmware'), $this->req->input('security_keys_required') === '1',
            (int) $this->req->input('breakglass_rotate_hours'), $this->ip());
        return Response::redirect('/security-keys?m=key_settings');
    }

    // --- people ---

    private function requestBypass(string $userId): Response
    {
        $this->gate('users.manage', true);
        (new Access($this->db, $this->auth->admin['tenant_id']))->requestBypass($this->auth->admin, $userId, $this->req->input('system_id'),
            (int) $this->req->input('hours'), $this->req->input('reason'), $this->ip());
        return Response::redirect('/users/' . rawurlencode($userId) . '?m=bypass_requested');
    }

    private function requestAdminPasswordReset(string $personId): Response
    {
        $this->gate('users.manage', true);
        $d = $this->directory();
        $p = $d->user($personId);
        $a = $d->adminOf($personId) ?? throw new HttpError(404, 'This person has no administrative account.');
        (new Access($this->db, $this->auth->admin['tenant_id']))->request($this->auth->admin, 'admin_password_reset', ['person_id' => $p['id']],
            'Clear the forgotten password of ' . $a['username'] . ', so that ' . $p['display_name'] . ' can set a new one in the portal', $this->ip());
        return Response::redirect('/users/' . rawurlencode($personId) . '?m=admin_password_requested');
    }

    // --- break-glass ---

    private function requestBreakglass(string $systemId): Response
    {
        $this->gate('breakglass.request', true);
        $id = (new Breakglass($this->db, $this->auth->admin['tenant_id']))->request($this->auth->admin, $systemId, $this->req->input('reason'), $this->ip());
        return Response::redirect('/breakglass/' . $id . '?m=breakglass_requested');
    }

    private function breakglassPage(string $id, ?array $revealed = null): Response
    {
        $this->gate('breakglass.request');
        $r = (new Breakglass($this->db, $this->auth->admin['tenant_id']))->retrieval($id);
        return $this->page('breakglass', 'Break-glass password', ['r' => $r, 'revealed' => $revealed,
            'mine' => $r['requested_by'] === $this->auth->admin['id']], 'systems');
    }

    private function collectBreakglass(string $id): Response
    {
        $this->gate('breakglass.request', true);
        $this->stepUp();
        $revealed = (new Breakglass($this->db, $this->auth->admin['tenant_id']))->collect($this->auth->admin, $id, $this->ip());
        $resp = $this->breakglassPage($id, $revealed);
        $resp->headers['Cache-Control'] = 'no-store';
        return $resp;
    }

    // --- leases ---

    private function saveLease(string $groupId): Response
    {
        $this->gate('access.manage', true);
        $days = $this->req->input('lease_days');
        if ($days !== '' && (!ctype_digit($days) || (int) $days < 1 || (int) $days > 365)) {
            throw new HttpError(400, 'A lease is 1 to 365 days, or empty for none.');
        }
        $g = $this->gate()->group($groupId);
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE system_groups SET lease_days = ? WHERE id = ? AND tenant_id = ?')->execute([$days === '' ? null : (int) $days, $g['id'], $this->auth->admin['tenant_id']]);
        \LinTune\Core\Audit::record($this->db, $this->auth->admin['tenant_id'], 'admin', $this->auth->admin['id'], $this->auth->admin['username'], 'group.lease_set',
            'group', $g['id'], ['lease_days' => $days === '' ? null : (int) $days], $this->ip());
        \LinTune\Domain\Identity::touch($this->db, $this->auth->admin['tenant_id']);
        $this->db->commit();
        return Response::redirect('/groups/' . $g['id'] . '?m=lease_saved');
    }
}
