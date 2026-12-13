<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Configuration;
use LinTune\Domain\Standards;
use PHPUnit\Framework\TestCase;

final class StandardsTest extends TestCase
{
    protected function tearDown(): void
    {
        Standards::useData(null);
    }

    public function testEveryValueIsOneTheAgentWouldAccept(): void
    {
        $cat = Configuration::catalogue();
        foreach (Standards::all() as $id => $std) {
            foreach ($std['versions'] as $v) {
                foreach (Standards::VARIANTS as $variant) {
                    $x = Standards::expand($id, $v['version'], $variant);
                    $this->assertNotEmpty($x['settings'], "$id $variant");
                    foreach ($x['settings'] as $sid => $s) {
                        $this->assertArrayHasKey($sid, $cat, "$id: $sid is not in the catalogue");
                        $this->assertNull(Configuration::check($cat[$sid], $s['value']), "$id $variant: $sid");
                        $this->assertArrayHasKey($s['control'], $x['controls'], "$id: $sid");
                        if (isset($s['variable'])) {
                            $this->assertNull(Standards::checkVariable($s, $s['value']), "$id: $sid's own value is outside its range");
                        }
                    }
                }
            }
        }
    }

    public function testLevelTwoContainsLevelOneAndTheVariantsDiffer(): void
    {
        $l1 = Standards::expand('level1', '1.0', 'server')['settings'];
        $l2 = Standards::expand('level2', '1.0', 'server')['settings'];
        $this->assertEmpty(array_diff_key($l1, $l2), 'Level 2 leaves out part of Level 1');
        $this->assertSame(1, $l1['kernel.ptrace_scope']['value']);
        $this->assertSame(2, $l2['kernel.ptrace_scope']['value']);
        $this->assertSame('level2', $l2['kernel.ptrace_scope']['from']);
        $this->assertSame('level1', $l2['kernel.aslr']['from']);
        // A workstation keeps USB storage at Level 1 and loses it at Level 2.
        $this->assertArrayNotHasKey('modules.usb_storage', Standards::expand('level1', '1.0', 'workstation')['settings']);
        $this->assertArrayHasKey('modules.usb_storage', Standards::expand('level2', '1.0', 'workstation')['settings']);
        // A server's firewall keeps SSH open; a workstation has no desktop settings for a server.
        $this->assertSame([['proto' => 'tcp', 'port' => 22, 'reason' => 'SSH administration']], $l1['firewall.rules']['value']);
        $this->assertArrayNotHasKey('desktop.lock', $l1);
        $this->assertArrayHasKey('desktop.lock', Standards::expand('ce', '1.0', 'workstation')['settings']);
    }

    public function testVariablesStayWithinTheStandardsRange(): void
    {
        $ce = Standards::expand('ce', '1.0', 'workstation')['settings'];
        $this->assertNull(Standards::checkVariable($ce['desktop.idle_delay'], 300));
        $this->assertStringContainsString('allows 60 to 900', (string) Standards::checkVariable($ce['desktop.idle_delay'], 1200));
        $this->assertNotNull(Standards::checkVariable($ce['accounts.quality.minlen'], 8), 'the catalogue allows 8; Cyber Essentials does not');
        $this->assertSame('This setting cannot be varied.', Standards::checkVariable($ce['firewall.inbound'], 'accept'));
        $values = Standards::values($ce, ['desktop.idle_delay' => 300, 'firewall.inbound' => 'accept']);
        $this->assertSame(300, $values['desktop.idle_delay']);
        $this->assertSame('drop', $values['firewall.inbound'], 'a variable is honoured only where the standard allows one');
        $vars = Standards::variables('level1', '1.0');
        $this->assertSame(['workstation'], $vars['desktop.idle_delay']['variants']);
        $this->assertSame(['server'], $vars['firewall.rules']['variants']);
        $this->assertSame(['workstation', 'server'], $vars['ssh.client_alive_interval']['variants']);
    }

    public function testANewVersionIsOfferedWithItsDifferences(): void
    {
        $std = Standards::all()['ce'];
        $v2 = $std['versions'][0];
        $v2['version'] = '1.1';
        $v2['settings'] = array_values(array_filter($v2['settings'], fn($s) => $s['id'] !== 'services.vsftpd'));
        foreach ($v2['settings'] as &$s) {
            if ($s['id'] === 'accounts.lockout.deny') {
                $s['value'] = 8;
            }
        }
        unset($s);
        $v2['settings'][] = ['id' => 'kernel.syncookies', 'value' => true, 'control' => 'secure_configuration', 'ref' => 'An example of a setting added in a revision.'];
        $std['versions'][] = $v2;
        Standards::useData(['ce' => $std] + Standards::all());
        $this->assertSame('1.1', Standards::latest(Standards::get('ce'))['version']);
        $d = Standards::diff('ce', '1.0', '1.1')['server'];
        $this->assertSame([
            ['setting' => 'accounts.lockout.deny', 'what' => 'changed', 'from' => 10, 'to' => 8],
            ['setting' => 'kernel.syncookies', 'what' => 'added', 'from' => null, 'to' => true],
            ['setting' => 'services.vsftpd', 'what' => 'removed', 'from' => 'disabled', 'to' => null],
        ], $d);
    }

    public function testStandardsResolveWithProfilesExceptionsAndClasses(): void
    {
        $t = [
            'profiles' => ['p' => ['name' => 'Estate baseline', 'settings' => ['accounts.quality.minlen' => 16, 'accounts.lockout.deny' => 8, 'services.cups' => 'enabled']]],
            'assignments' => [['id' => 'pa', 'profile_id' => 'p', 'target_type' => 'tenant', 'target_id' => null, 'mode' => 'enforce', 'exclusion_ids' => []]],
            'priority' => [],
        ];
        Standards::add($t, [
            ['id' => 'a1', 'standard' => 'level1', 'version' => '1.0', 'target_type' => 'tenant', 'target_id' => null, 'mode' => 'audit', 'exclusions' => '[]',
             'variables' => '{"sudo.timestamp_timeout": 10}'],
            ['id' => 'a2', 'standard' => 'ce', 'version' => '1.0', 'target_type' => 'group', 'target_id' => 'g', 'mode' => 'enforce', 'exclusions' => '[]', 'variables' => '{}'],
        ], [['id' => 'x', 'standard' => 'level1', 'setting_id' => 'kernel.ip_forward', 'target_type' => 'system', 'target_id' => 'srv', 'expires_at' => '2099-01-01', 'reason' => 'Router', 'owner' => 'Peter']]);

        $srv = Configuration::resolve($t, 'srv', ['g'], 'server');
        // Between equals the stricter value wins: the profile's 16 over Level 1's 14.
        $this->assertSame(16, $srv['accounts.quality.minlen']['winner']['value']);
        // Level 1's lockout after 5 is stricter than the profile's 8 and Cyber Essentials' 10.
        $this->assertSame(5, $srv['accounts.lockout.deny']['winner']['value']);
        $this->assertSame('Level 1 hardening (server)', $srv['accounts.lockout.deny']['winner']['profile']);
        $this->assertSame('level1', $srv['accounts.lockout.deny']['winner']['standard']);
        $this->assertSame('a1', $srv['accounts.lockout.deny']['winner']['assignment_id']);
        // Disabled is stricter than enabled.
        $this->assertSame('disabled', $srv['services.cups']['winner']['value']);
        // A variable replaces the standard's value.
        $this->assertSame(10, $srv['sudo.timestamp_timeout']['winner']['value']);
        // The exception takes the setting out for this system only.
        $this->assertArrayNotHasKey('kernel.ip_forward', $srv);
        $this->assertArrayHasKey('kernel.ip_forward', Configuration::resolve($t, 'srv2', [], 'server'));
        $this->assertCount(1, Standards::exceptionsFor($t, 'srv', ['g']));
        $this->assertCount(0, Standards::exceptionsFor($t, 'srv2', ['g']));

        // A workstation receives the workstation variant only.
        $ws = Configuration::resolve($t, 'ws', ['g'], 'workstation');
        $this->assertSame(300, $ws['ssh.client_alive_interval']['winner']['value']);
        $this->assertArrayHasKey('desktop.lock', $ws);
        $this->assertArrayNotHasKey('firewall.rules', $ws);
        $this->assertSame('enabled', $ws['services.cups']['winner']['value'], 'cups is disabled on servers only, below Level 2');
        foreach ($ws as $r) {
            $this->assertStringNotContainsString('(server)', $r['winner']['profile']);
        }
        // What is sent carries the mode of the winning assignment.
        $sent = Configuration::build($t, 'ws', ['g'], 'workstation')[0]['spec']['settings'];
        $this->assertSame('audit', $sent['kernel.aslr']['mode']);
        $this->assertSame('enforce', $sent['desktop.autorun']['mode'], 'Cyber Essentials is enforced on the group');
        $this->assertSame('audit', $sent['mac.apparmor']['mode'], 'a setting only checked is always audited');
    }
}
