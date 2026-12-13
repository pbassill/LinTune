<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\HttpError;
use LinTune\Domain\Configuration;
use PHPUnit\Framework\TestCase;

final class ConfigurationTest extends TestCase
{
    private function def(string $id): array
    {
        return Configuration::catalogue()[$id];
    }

    public function testCatalogueChecksAsTheAgentDoes(): void
    {
        $this->assertNull(Configuration::check($this->def('kernel.aslr'), 2));
        $this->assertNotNull(Configuration::check($this->def('kernel.aslr'), 3));
        $this->assertNotNull(Configuration::check($this->def('kernel.aslr'), '2'));
        $this->assertNull(Configuration::check($this->def('time.timezone'), 'Europe/London'));
        $this->assertNotNull(Configuration::check($this->def('time.timezone'), '../../etc/passwd'));
        $this->assertNotNull(Configuration::check($this->def('ssh.max_startups'), "10:30:60\nPermitRootLogin yes"));
        $this->assertNull(Configuration::check($this->def('banners.issue_net'), "Authorised use only.\nActivity is recorded.\n"));
        $this->assertNotNull(Configuration::check($this->def('banners.issue_net'), "Host \\n\n"));
        $this->assertNotNull(Configuration::check($this->def('logging.audit_rules'), ['identity', 'identity']));
        $this->assertNotNull(Configuration::check($this->def('firewall.rules'), [['proto' => 'tcp', 'port' => 22, 'reason' => '']]));
        $this->assertNotNull(Configuration::check($this->def('firewall.rules'), [['proto' => 'tcp', 'port' => 22, 'from' => '10.0.0.0/33', 'reason' => 'admin']]));
        $this->assertNull(Configuration::check($this->def('firewall.rules'), [['proto' => 'tcp', 'port' => 22, 'from' => '2001:db8::/32', 'reason' => 'admin']]));
    }

    public function testFormValues(): void
    {
        $this->assertSame(
            [['proto' => 'tcp', 'port' => 22, 'from' => '10.20.0.0/16', 'reason' => 'administration over SSH'], ['proto' => 'udp', 'port' => 60000, 'to' => 61000, 'reason' => 'mosh']],
            Configuration::parse($this->def('firewall.rules'), "tcp 22 from 10.20.0.0/16 # administration over SSH\r\n\nudp 60000-61000 # mosh\n"));
        $this->assertSame(['ntp.ubuntu.com', '10.0.0.1'], Configuration::parse($this->def('time.servers'), "ntp.ubuntu.com\n 10.0.0.1 \n"));
        $this->assertSame(true, Configuration::parse($this->def('kernel.dmesg_restrict'), 'true'));
        $this->assertSame(365, Configuration::parse($this->def('accounts.pass_max_days'), '365'));
        $this->assertSame("Authorised use only.\n", Configuration::parse($this->def('banners.motd'), 'Authorised use only.'));
        $this->expectException(HttpError::class);
        Configuration::parse($this->def('firewall.rules'), 'tcp 22 from anywhere');
    }

    public function testValuesAreComparedWhateverTheKeyOrder(): void
    {
        // MySQL's JSON type gives keys back in its own order.
        $form = [['proto' => 'tcp', 'port' => 22, 'from' => '10.20.0.0/16', 'reason' => 'admin']];
        $stored = [['from' => '10.20.0.0/16', 'port' => 22, 'proto' => 'tcp', 'reason' => 'admin']];
        $this->assertTrue(Configuration::same($form, $stored));
        $this->assertFalse(Configuration::same($form, [['proto' => 'tcp', 'port' => 23, 'from' => '10.20.0.0/16', 'reason' => 'admin']]));
        $this->assertFalse(Configuration::same(['a', 'b'], ['b', 'a']), 'the order of a list matters');
        $this->assertFalse(Configuration::same(1, '1'));
    }

    public function testStricter(): void
    {
        $this->assertLessThan(0, Configuration::stricter($this->def('kernel.dmesg_restrict'), true, false));
        $this->assertLessThan(0, Configuration::stricter($this->def('kernel.aslr'), 2, 1));
        $this->assertLessThan(0, Configuration::stricter($this->def('accounts.pass_max_days'), 90, 365));
        $this->assertGreaterThan(0, Configuration::stricter($this->def('services.cups'), 'enabled', 'masked'));
        $this->assertSame(0, Configuration::stricter($this->def('time.timezone'), 'Etc/UTC', 'Europe/London'));
    }

    private function tenant(): array
    {
        return [
            'profiles' => [
                'base' => ['name' => 'Baseline', 'settings' => ['accounts.pass_max_days' => 365, 'kernel.dmesg_restrict' => true, 'boot.secure_boot' => true, 'time.timezone' => 'Etc/UTC']],
                'strict' => ['name' => 'Strict', 'settings' => ['accounts.pass_max_days' => 90]],
                'lab' => ['name' => 'Lab', 'settings' => ['kernel.dmesg_restrict' => false, 'time.timezone' => 'Europe/London']],
                'loose' => ['name' => 'Loose', 'settings' => ['accounts.pass_max_days' => 9999]],
            ],
            'assignments' => [
                ['profile_id' => 'base', 'target_type' => 'tenant', 'target_id' => null, 'mode' => 'enforce', 'exclusion_ids' => []],
                ['profile_id' => 'strict', 'target_type' => 'tenant', 'target_id' => null, 'mode' => 'audit', 'exclusion_ids' => []],
                ['profile_id' => 'lab', 'target_type' => 'group', 'target_id' => 'g-lab', 'mode' => 'enforce', 'exclusion_ids' => []],
                ['profile_id' => 'loose', 'target_type' => 'tenant', 'target_id' => null, 'mode' => 'enforce', 'exclusion_ids' => ['g-lab']],
            ],
            'priority' => ['g-lab' => 5],
        ];
    }

    public function testResolution(): void
    {
        $r = Configuration::resolve($this->tenant(), 's1', ['g-lab']);
        // Between equals the stricter value wins, whatever the mode.
        $this->assertSame(90, $r['accounts.pass_max_days']['winner']['value']);
        $this->assertSame('Strict', $r['accounts.pass_max_days']['winner']['profile']);
        $this->assertTrue($r['accounts.pass_max_days']['others'][0]['conflict']);
        // A group's assignment beats the tenant's, even when less strict.
        $this->assertFalse($r['kernel.dmesg_restrict']['winner']['value']);
        $this->assertSame('Europe/London', $r['time.timezone']['winner']['value']);
        // A setting the agent can only check is always in audit mode.
        $this->assertSame('audit', $r['boot.secure_boot']['winner']['mode']);
        // An exclusion keeps the loose profile out of the lab, but not elsewhere.
        $elsewhere = Configuration::resolve($this->tenant(), 's2', []);
        $this->assertCount(2, $elsewhere['accounts.pass_max_days']['others']);
        $this->assertCount(1, $r['accounts.pass_max_days']['others']);

        $res = Configuration::build($this->tenant(), 's2', [], 'server');
        $this->assertSame('os_settings', $res[0]['kind']);
        $this->assertSame(['value' => true, 'mode' => 'enforce', 'profile' => 'Baseline'], $res[0]['spec']['settings']['kernel.dmesg_restrict']);
        $this->assertSame([], Configuration::build(['profiles' => [], 'assignments' => [], 'priority' => []], 's', [], 'server'));

        // A setting newer than a system's agent is held back until the agent
        // is updated, since the agent would refuse a manifest naming it.
        $t = $this->tenant();
        $t['profiles']['base']['settings']['office.macros'] = false;
        $this->assertArrayNotHasKey('office.macros', Configuration::build($t, 's2', [], 'workstation', '0.13.0')[0]['spec']['settings']);
        $this->assertFalse(Configuration::build($t, 's2', [], 'workstation', '0.14.0')[0]['spec']['settings']['office.macros']['value']);
    }
}
