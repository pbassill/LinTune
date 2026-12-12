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

    /** Makes the step-up request options, when the administrator has a security key. */
    public static ?\Closure $stepUpOptions = null;
    private static ?array $stepUpCache = null;
    private static bool $stepUpMade = false;

    /**
     * The confirmation a sensitive form asks for: the administrator's security
     * key, which the browser asks for when the form is sent, or else a code
     * from their authenticator.
     */
    public static function stepUp(string $id, string $size = 'sm'): string
    {
        if (!self::$stepUpMade) {
            self::$stepUpMade = true;
            self::$stepUpCache = self::$stepUpOptions !== null ? (self::$stepUpOptions)() : null;
        }
        if (self::$stepUpCache !== null) {
            return '<input type="hidden" name="stepup" value="key" data-stepup-options="' . e(json_encode(self::$stepUpCache, JSON_UNESCAPED_SLASHES)) . '">'
                . '<span class="small text-body-secondary align-self-center" data-webauthn-status><i class="fa-solid fa-key me-1" aria-hidden="true"></i>Your security key confirms this</span>';
        }
        $cls = $size === 'sm' ? 'form-control form-control-sm' : 'form-control';
        return '<label class="visually-hidden" for="' . e($id) . '">Your authenticator code</label><input class="' . $cls . ' font-monospace lt-code-input" id="' . e($id)
            . '" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" placeholder="Your code" required>';
    }

    /** A button that asks the browser to use a security key with the given options. */
    public static function keyButton(string $mode, array $options, string $label, string $class = 'btn btn-primary'): string
    {
        return '<button type="button" class="' . e($class) . '" data-webauthn="' . e($mode) . '" data-options="' . e(json_encode($options, JSON_UNESCAPED_SLASHES)) . '">'
            . '<i class="fa-solid fa-key me-2" aria-hidden="true"></i>' . e($label) . '</button>'
            . '<div class="small mt-2" role="status" data-webauthn-status></div>';
    }

    /** Where a package came from, as a small badge. */
    public static function component(?string $c): string
    {
        [$cls, $label] = match ($c) {
            'main' => ['text-bg-success', 'main'],
            'restricted' => ['text-bg-success', 'restricted'],
            'universe' => ['text-bg-warning', 'universe'],
            'multiverse' => ['text-bg-warning', 'multiverse'],
            'third-party' => ['text-bg-info', 'third party'],
            'local' => ['text-bg-secondary', 'local'],
            default => ['text-bg-light', 'unknown'],
        };
        return '<span class="badge ' . $cls . '">' . e($label) . '</span>';
    }

    /** A severity, coloured as in reports. */
    public static function severity(string $p): string
    {
        $p = in_array($p, ['critical', 'high', 'medium', 'low', 'negligible'], true) ? $p : 'unknown';
        return '<span class="badge lt-sev lt-sev-' . $p . '">' . e(ucfirst($p)) . '</span>';
    }

    /** Whether a fix is available, as a small badge. */
    public static function fix(string $f): string
    {
        [$cls, $label] = match ($f) {
            'available' => ['text-bg-success', 'fix available'],
            'subscription' => ['text-bg-warning', 'fix only under subscription'],
            default => ['text-bg-secondary', 'no fix published'],
        };
        return '<span class="badge ' . $cls . '">' . e($label) . '</span>';
    }

    /** An application's intent, as a small badge. */
    public static function intent(string $i, string $mode = 'enforce'): string
    {
        [$cls, $icon] = match ($i) {
            'required' => ['text-bg-primary', 'fa-circle-check'],
            'prohibited' => ['text-bg-danger', 'fa-ban'],
            default => ['text-bg-info', 'fa-hand-pointer'],
        };
        return '<span class="badge ' . $cls . '"><i class="fa-solid ' . $icon . ' me-1" aria-hidden="true"></i>' . e(ucfirst($i)) . '</span>'
            . ($mode === 'audit' ? ' <span class="badge text-bg-secondary">Audit</span>' : '');
    }
}
