<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Core\Util;
use LinTune\Domain\Access;
use LinTune\Domain\Directory;
use LinTune\Domain\SshKeys;

/** The console's pages for people, user groups, grants, sudo roles and approvals. */
trait IdentityPages
{
    public const IDENTITY_MESSAGES = [
        'user_updated' => 'The details have been saved. They reach each system at its next check-in.',
        'user_disabled' => 'The account has been disabled. Each system disables it at its next check-in, and its portal sessions have ended.',
        'user_enabled' => 'The account has been enabled.',
        'user_deleted' => 'The account has been deleted. It is disabled everywhere now and removed from every system when the retention period ends; until then it can be restored.',
        'user_restored' => 'The account has been restored, disabled. Enable it when the person should have access again.',
        'user_unlocked' => 'The portal lockout has been cleared.',
        'user_member' => 'Group membership has been changed. It reaches each system at its next check-in.',
        'admin_requested' => 'The request has been recorded. A second global administrator must approve it under Approvals.',
        'admin_revoked' => 'Administrative access has been withdrawn. The account is disabled on every system at its next check-in, and its SSH keys are revoked.',
        'ugroup_created' => 'The user group has been created.',
        'ugroup_deleted' => 'The user group has been deleted, with its grants.',
        'grant_created' => 'The grant has been made. Its systems receive the accounts at their next check-in.',
        'grant_requested' => 'A grant with a sudo role gives root, so it needs a second global administrator’s approval under Approvals.',
        'grant_revoked' => 'The grant has been withdrawn. Its members are disabled on those systems at their next check-in.',
        'role_created' => 'The sudo role has been created.',
        'role_deleted' => 'The sudo role has been deleted, with any grants that used it.',
        'approved' => 'Approved. The change has been made.',
        'rejected' => 'The request has been rejected.',
        'identity_settings' => 'The directory settings have been saved.',
    ];

    private function identityRoutes(Router $r): void
    {
        $r->add('GET', '/users', fn() => $this->users());
        $r->add('POST', '/users', fn() => $this->createUser());
        $r->add('POST', '/users/settings', fn() => $this->identitySettings());
        $r->add('GET', '/users/{id}', fn($q, $p) => $this->userPage($p['id']));
        $r->add('POST', '/users/{id}/update', fn($q, $p) => $this->updateUser($p['id']));
        $r->add('POST', '/users/{id}/status', fn($q, $p) => $this->userStatus($p['id']));
        $r->add('POST', '/users/{id}/enrolment', fn($q, $p) => $this->userEnrolment($p['id']));
        $r->add('POST', '/users/{id}/unlock', fn($q, $p) => $this->userUnlock($p['id']));
        $r->add('POST', '/users/{id}/groups', fn($q, $p) => $this->userGroups($p['id']));
        $r->add('POST', '/users/{id}/admin-account', fn($q, $p) => $this->requestAdminAccount($p['id']));
        $r->add('POST', '/users/{id}/admin-account/revoke', fn($q, $p) => $this->revokeAdminAccount($p['id']));
        $r->add('GET', '/user-groups', fn() => $this->userGroupList());
        $r->add('POST', '/user-groups', fn() => $this->createUserGroup());
        $r->add('GET', '/user-groups/{id}', fn($q, $p) => $this->userGroupPage($p['id']));
        $r->add('POST', '/user-groups/{id}/delete', fn($q, $p) => $this->deleteUserGroup($p['id']));
        $r->add('POST', '/user-groups/{id}/members', fn($q, $p) => $this->userGroupMembers($p['id']));
        $r->add('POST', '/user-groups/{id}/grants', fn($q, $p) => $this->createGrant($p['id']));
        $r->add('POST', '/grants/{id}/revoke', fn($q, $p) => $this->revokeGrant($p['id']));
        $r->add('GET', '/sudo-roles', fn() => $this->sudoRoles());
        $r->add('POST', '/sudo-roles', fn() => $this->createSudoRole());
        $r->add('POST', '/sudo-roles/{id}/delete', fn($q, $p) => $this->deleteSudoRole($p['id']));
        $r->add('GET', '/approvals', fn() => $this->approvals());
        $r->add('POST', '/approvals/{id}/approve', fn($q, $p) => $this->decide($p['id'], true));
        $r->add('POST', '/approvals/{id}/reject', fn($q, $p) => $this->decide($p['id'], false));
    }

    private function directory(): Directory
    {
        return new Directory($this->db, $this->auth->admin['tenant_id']);
    }

    private function access(): Access
    {
        return new Access($this->db, $this->auth->admin['tenant_id']);
    }

    private function fields(): array
    {
        return array_map(fn($v) => is_string($v) ? $v : (is_array($v) ? array_values(array_filter($v, 'is_string')) : ''), $this->req->post);
    }

    // --- people ---

    private function users(): Response
    {
        $this->gate();
        $filter = $this->req->q('filter');
        if (!in_array($filter, ['', 'admins', ...array_keys(Directory::STATUSES)], true)) {
            $filter = '';
        }
        $q = mb_substr(trim($this->req->q('q')), 0, 100);
        $d = $this->directory();
        return $this->page('users', 'People', ['users' => $d->users($filter, $q), 'filter' => $filter, 'q' => $q, 'counts' => $d->counts(),
            'groups' => array_values(array_filter($d->groups(), fn($g) => $g['kind'] !== 'sysadmin')), 'settings' => $d->settings(), 'today' => gmdate('Y-m-d'),
            'shells' => Directory::SHELLS], 'users');
    }

    private function createUser(): Response
    {
        $this->gate('users.manage', true);
        [$id, $code] = $this->directory()->create($this->auth->admin, $this->fields(), $this->ip());
        return $this->userPage($id, $code);
    }

    private function userPage(string $id, ?string $code = null): Response
    {
        $this->gate();
        $d = $this->directory();
        $u = $d->user($id);
        if ($u['kind'] === 'admin') {
            return $u['person_id'] !== null ? Response::redirect('/users/' . rawurlencode($u['person_id'])) : throw new HttpError(404, 'No such user.');
        }
        $admin = $d->adminOf($u['id']);
        $st = $this->db->prepare("SELECT * FROM audit_log WHERE tenant_id = ? AND ((target_type = 'user' AND target_id IN (?, ?)) OR (actor_type = 'user' AND actor_id = ?)) ORDER BY seq DESC LIMIT 30");
        $st->execute([$this->auth->admin['tenant_id'], $u['id'], $admin['id'] ?? $u['id'], $u['id']]);
        $memberOf = $d->groupsOf($u['id']);
        $ids = array_column($memberOf, 'id');
        $keys = new SshKeys($this->db, $this->auth->admin['tenant_id']);
        $pending = array_filter($this->access()->approvals('pending'), fn($p) => $p['kind'] === 'admin_account'
            && (json_decode((string) $p['payload'], true)['person_id'] ?? '') === $u['id']);
        return $this->page('user', $u['display_name'], ['u' => $u, 'account' => $admin, 'code' => $code, 'memberOf' => $memberOf,
            'available' => array_values(array_filter($d->groups(), fn($g) => $g['kind'] !== 'sysadmin' && !in_array($g['id'], $ids, true))),
            'keys' => $admin ? $keys->keys($admin['id']) : [], 'certs' => $admin ? $keys->certificates($admin['id'], 5) : [],
            'history' => $st->fetchAll(), 'pendingAdmin' => $pending !== [], 'shells' => Directory::SHELLS,
            'heldKeys' => (new \LinTune\Domain\SecurityKeys($this->db, $this->auth->admin['tenant_id']))->heldBy($u['id']),
            'u2f' => (new \LinTune\Domain\SecurityKeys($this->db, $this->auth->admin['tenant_id']))->u2fCredentials($u['id']),
            'bypasses' => $this->access()->bypasses($u['id']),
            'workstations' => array_values(array_filter($this->gate()->systems(), fn($s) => $s['class'] === 'workstation' && $s['status'] === 'active'))], 'users');
    }

    private function updateUser(string $id): Response
    {
        $this->gate('users.manage', true);
        $this->directory()->update($this->auth->admin, $id, $this->fields(), $this->ip());
        return Response::redirect('/users/' . rawurlencode($id) . '?m=user_updated');
    }

    private function userStatus(string $id): Response
    {
        $this->gate('users.manage', true);
        $op = $this->req->input('op');
        if ($op === 'delete' && $this->req->input('confirm') !== 'delete') {
            throw new HttpError(400, 'Type “delete” to confirm.');
        }
        $this->directory()->setStatus($this->auth->admin, $id, $op, $this->req->input('reason'), $this->ip());
        $m = ['disable' => 'user_disabled', 'enable' => 'user_enabled', 'delete' => 'user_deleted', 'restore' => 'user_restored'][$op] ?? 'user_updated';
        return Response::redirect('/users/' . rawurlencode($id) . '?m=' . $m);
    }

    private function userEnrolment(string $id): Response
    {
        $this->gate('users.manage', true);
        $this->stepUp();
        $u = $this->directory()->user($id);
        if ($u['totp_secret_enc'] !== null || $u['status'] === 'active') {
            // Someone already enrolled: re-enrolling them ends their sign-in,
            // so a second administrator confirms it, and sees the code.
            $this->access()->request($this->auth->admin, 'enrolment_reset', ['user_id' => $u['id']],
                'Give ' . $u['display_name'] . ' (' . $u['username'] . ') a new enrolment code, ending their sign-in', $this->ip());
            return Response::redirect('/users/' . rawurlencode($id) . '?m=enrolment_requested');
        }
        // The code is shown once, in this response.
        return $this->userPage($id, $this->directory()->newEnrolmentCode($this->auth->admin, $id, $this->ip()));
    }

    private function userUnlock(string $id): Response
    {
        $this->gate('users.manage', true);
        $this->directory()->unlock($this->auth->admin, $id, $this->ip());
        return Response::redirect('/users/' . rawurlencode($id) . '?m=user_unlocked');
    }

    private function userGroups(string $id): Response
    {
        $this->gate('users.manage', true);
        $this->directory()->setMembership($this->auth->admin, $this->req->input('group_id'), $id, $this->req->input('op') === 'add', $this->ip());
        return Response::redirect('/users/' . rawurlencode($id) . '?m=user_member');
    }

    private function requestAdminAccount(string $id): Response
    {
        $this->gate('users.manage', true);
        $d = $this->directory();
        $u = $d->user($id);
        if ($u['kind'] !== 'person' || $u['status'] !== 'active') {
            throw new HttpError(409, 'Only an active, enrolled person can be given an administrative account.');
        }
        $existing = $d->adminOf($id);
        if ($existing !== null && $existing['status'] === 'active') {
            throw new HttpError(409, 'This person already has an administrative account.');
        }
        $name = $u['username'] . Directory::ADMIN_SUFFIX;
        $this->access()->request($this->auth->admin, 'admin_account', ['person_id' => $u['id']],
            ($existing ? 'Restore ' : 'Give ') . $u['display_name'] . ' the administrative account ' . $name . ' in sysadmin', $this->ip());
        return Response::redirect('/users/' . rawurlencode($id) . '?m=admin_requested');
    }

    private function revokeAdminAccount(string $id): Response
    {
        $this->gate('users.manage', true);
        $this->directory()->revokeAdminAccount($this->auth->admin, $id, $this->ip());
        return Response::redirect('/users/' . rawurlencode($id) . '?m=admin_revoked');
    }

    private function identitySettings(): Response
    {
        $this->gate('access.manage', true);
        $this->directory()->saveSettings($this->auth->admin, $this->req->input('home_policy'), (int) $this->req->input('deletion_retention_days'),
            (int) $this->req->input('inactivity_days'), $this->ip());
        return Response::redirect('/users?m=identity_settings');
    }

    // --- user groups and grants ---

    private function userGroupList(): Response
    {
        $this->gate();
        return $this->page('user_groups', 'User groups', ['groups' => $this->directory()->groups(), 'grants' => $this->access()->grants()], 'user_groups');
    }

    private function createUserGroup(): Response
    {
        $this->gate('users.manage', true);
        $id = $this->directory()->createGroup($this->auth->admin, $this->req->input('name'), $this->req->input('description'), $this->ip());
        return Response::redirect('/user-groups/' . $id . '?m=ugroup_created');
    }

    private function userGroupPage(string $id): Response
    {
        $e = $this->gate();
        $d = $this->directory();
        $g = $d->group($id);
        $members = $d->members($g['id']);
        $memberIds = array_column($members, 'id');
        $candidates = $g['kind'] === 'sysadmin' ? [] : array_values(array_filter($d->users(), fn($u) => in_array($u['status'], ['staged', 'active', 'disabled'], true)
            && !in_array($u['id'], $memberIds, true)));
        return $this->page('user_group', $g['name'], ['g' => $g, 'members' => $members, 'candidates' => $candidates,
            'grants' => $this->access()->grants($g['id']), 'systemGroups' => $e->groups(), 'roles' => $this->access()->roles()], 'user_groups');
    }

    private function deleteUserGroup(string $id): Response
    {
        $this->gate('users.manage', true);
        $this->directory()->deleteGroup($this->auth->admin, $id, $this->ip());
        return Response::redirect('/user-groups?m=ugroup_deleted');
    }

    private function userGroupMembers(string $id): Response
    {
        $this->gate('users.manage', true);
        $this->directory()->setMembership($this->auth->admin, $id, $this->req->input('user_id'), $this->req->input('op') === 'add', $this->ip());
        return Response::redirect('/user-groups/' . rawurlencode($id) . '?m=user_member');
    }

    private function createGrant(string $id): Response
    {
        $this->gate('access.manage', true);
        [, $request] = $this->access()->grant($this->auth->admin, $id, $this->req->input('system_group_id'), $this->req->input('sudo_role_id') ?: null, $this->ip());
        return Response::redirect('/user-groups/' . rawurlencode($id) . '?m=' . ($request ? 'grant_requested' : 'grant_created'));
    }

    private function revokeGrant(string $id): Response
    {
        $this->gate('access.manage', true);
        $this->access()->revoke($this->auth->admin, $id, $this->ip());
        $back = $this->req->input('back');
        return Response::redirect((Util::isUuid($back) ? '/user-groups/' . $back : '/user-groups') . '?m=grant_revoked');
    }

    // --- sudo roles ---

    private function sudoRoles(): Response
    {
        $this->gate();
        return $this->page('sudo_roles', 'Sudo roles', ['roles' => $this->access()->roles()], 'sudo_roles');
    }

    private function createSudoRole(): Response
    {
        $this->gate('access.manage', true);
        $this->access()->createRole($this->auth->admin, $this->req->input('name'), $this->req->input('description'), (string) ($this->req->post['commands'] ?? ''), $this->ip());
        return Response::redirect('/sudo-roles?m=role_created');
    }

    private function deleteSudoRole(string $id): Response
    {
        $this->gate('access.manage', true);
        $this->access()->deleteRole($this->auth->admin, $id, $this->ip());
        return Response::redirect('/sudo-roles?m=role_deleted');
    }

    // --- approvals ---

    private function approvals(): Response
    {
        $this->gate();
        $a = $this->access();
        return $this->page('approvals', 'Approvals', ['pending' => $a->approvals('pending'),
            'decided' => array_merge($a->approvals('approved', 25), $a->approvals('rejected', 25)), 'kinds' => Access::APPROVAL_KINDS], 'approvals');
    }

    private function decide(string $id, bool $approve): Response
    {
        $this->gate('access.approve', true);
        $this->stepUp();
        $result = $this->access()->decide($this->auth->admin, $id, $approve, $this->ip());
        if (isset($result['code'])) {
            // A new enrolment code: shown once, to the approver.
            return $this->userPage($result['user_id'], $result['code']);
        }
        return Response::redirect('/approvals?m=' . ($approve ? 'approved' : 'rejected'));
    }
}
