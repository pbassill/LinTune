<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\Util;
use LinTune\Domain\Estate;

/** Small pieces of markup shared by templates. Every value is escaped. */
final class Ui
{
    public static function presence(array $s): string
    {
        $p = Estate::presence($s);
        [$cls, $icon, $label] = match ($p) {
            'online' => ['text-bg-success', 'fa-circle', 'Online'],
            'offline' => ['text-bg-secondary', 'fa-moon', 'Offline'],
            'silent' => ['text-bg-warning', 'fa-triangle-exclamation', 'Silent'],
            'retired' => ['text-bg-dark', 'fa-box-archive', 'Retired'],
            default => ['text-bg-light border', 'fa-circle-question', 'Never seen'],
        };
        return '<span class="badge lt-badge ' . $cls . '"><i class="fa-solid ' . $icon . ' me-1" aria-hidden="true"></i>' . $label . '</span>';
    }

    public static function status(array $s): string
    {
        return match ($s['status']) {
            'pending' => '<span class="badge lt-badge text-bg-info"><i class="fa-solid fa-hourglass-half me-1" aria-hidden="true"></i>Awaiting approval</span>',
            'active' => '<span class="badge lt-badge text-bg-primary"><i class="fa-solid fa-check me-1" aria-hidden="true"></i>Managed</span>',
            default => '<span class="badge lt-badge text-bg-dark">Retired</span>',
        };
    }

    public static function classIcon(string $class): string
    {
        return $class === 'workstation'
            ? '<i class="fa-solid fa-desktop" title="Workstation" aria-label="Workstation"></i>'
            : '<i class="fa-solid fa-server" title="Server" aria-label="Server"></i>';
    }

    public static function time(?string $sql): string
    {
        if ($sql === null || $sql === '') {
            return '<span class="text-body-secondary">never</span>';
        }
        $t = Util::fromSql($sql);
        return '<time datetime="' . e($t->format('Y-m-d\TH:i:s\Z')) . '" title="' . e($t->format('Y-m-d H:i:s') . ' UTC') . '">' . e(Util::ago($sql)) . '</time>';
    }

    public static function utc(?string $sql): string
    {
        return $sql === null ? '—' : e(Util::fromSql($sql)->format('Y-m-d H:i') . ' UTC');
    }

    public static function bytes(int|float $kb): string
    {
        $gb = $kb / 1048576;
        return e(number_format($gb, $gb < 10 ? 1 : 0) . ' GB');
    }

    public static function csrf(string $token): string
    {
        return '<input type="hidden" name="_csrf" value="' . e($token) . '">';
    }

    public static function action(string $a): string
    {
        $danger = ['system.retired', 'auth.locked', 'token.revoked', 'group.deleted', 'admin.mfa_reset', 'user.deleted', 'user.removed',
                   'user.admin_account_revoked', 'grant.revoked', 'portal.locked', 'approval.rejected'];
        $warn = ['auth.password_failed', 'auth.code_failed', 'portal.password_failed', 'portal.code_failed', 'portal.enrolment_failed', 'user.disabled',
                 'user.enrolment_reset', 'approval.requested', 'portal.recovery_code_used'];
        $cls = in_array($a, $danger, true) ? 'text-bg-danger' : (in_array($a, $warn, true) ? 'text-bg-warning' : 'text-bg-secondary');
        return '<span class="badge lt-badge font-monospace ' . $cls . '">' . e($a) . '</span>';
    }

    public static function userStatus(string $status): string
    {
        [$cls, $icon] = match ($status) {
            'active' => ['text-bg-success', 'fa-check'],
            'staged' => ['text-bg-info', 'fa-hourglass-half'],
            'disabled' => ['text-bg-warning', 'fa-ban'],
            'deleted' => ['text-bg-danger', 'fa-trash'],
            default => ['text-bg-dark', 'fa-box-archive'],
        };
        return '<span class="badge lt-badge ' . $cls . '"><i class="fa-solid ' . $icon . ' me-1" aria-hidden="true"></i>' . e(\LinTune\Domain\Directory::STATUSES[$status] ?? $status) . '</span>';
    }
}
