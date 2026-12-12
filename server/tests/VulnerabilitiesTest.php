<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\Debver;
use LinTune\Domain\Advisories;
use LinTune\Domain\Applications;
use LinTune\Domain\Lifecycle;
use LinTune\Domain\Patching;
use PHPUnit\Framework\TestCase;

final class VulnerabilitiesTest extends TestCase
{
    public function testDebianVersions(): void
    {
        foreach ([['1.0', '1.0-1', -1], ['1.0~rc1', '1.0', -1], ['2:1.0', '1:9.9', 1], ['3.0.13-0ubuntu3.6', '3.0.13-0ubuntu3.7', -1],
                  ['6.8.0-90.91', '6.8.0-88.89', 1], ['1.2a', '1.2', 1], ['1.0-0ubuntu0.24.04.1', '1.0-0ubuntu0.24.04.10', -1], ['1.0', '1.0', 0],
                  ['1.0~', '1.0~~', 1], ['1.0.0001', '1.0.1', 0], ['1.0+dfsg-1', '1.0-1', 1], ['1:2.0', '2.0', 1]] as [$a, $b, $want]) {
            $this->assertSame($want, Debver::compare($a, $b) <=> 0, "$a against $b");
        }
    }

    public function testCvss3(): void
    {
        $this->assertSame(9.8, Advisories::cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'));
        $this->assertSame(10.0, Advisories::cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'));
        $this->assertSame(7.4, Advisories::cvss3('CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N'));
        $this->assertSame(5.5, Advisories::cvss3('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H'));
        $this->assertSame(0.0, Advisories::cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'));
        $this->assertNull(Advisories::cvss3('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'));
        $this->assertNull(Advisories::cvss3('CVSS:3.1/AV:X/AC:L'));
    }

    public function testCveRecord(): void
    {
        $d = ['id' => 'UBUNTU-CVE-2026-1234', 'upstream' => ['CVE-2026-1234'], 'details' => "A flaw in the parser.\nMore detail.",
              'published' => '2026-11-01T10:00:00Z', 'modified' => '2026-12-01T10:00:00Z',
              'severity' => [['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'source' => 'NVD'], ['type' => 'Ubuntu', 'score' => 'high', 'source' => 'SELF']],
              'affected' => [
                  ['package' => ['ecosystem' => 'Ubuntu:24.04:LTS', 'name' => 'openssl'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '3.0.13-0ubuntu3.7']]]]],
                  ['package' => ['ecosystem' => 'Ubuntu:22.04:LTS', 'name' => 'libxml2'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0']]]]],
                  ['package' => ['ecosystem' => 'Ubuntu:Pro:22.04:LTS', 'name' => 'libxml2'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '2.9.13+dfsg-1ubuntu0.9+esm1']]]]],
                  ['package' => ['ecosystem' => 'Ubuntu:18.04:LTS', 'name' => 'openssl'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0']]]]],
                  ['package' => ['ecosystem' => 'Ubuntu:Pro:FIPS-updates:24.04:LTS', 'name' => 'openssl'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0']]]]],
              ]];
        [$a, $rows] = Advisories::cveRecord($d, array_flip(['22.04', '24.04']));
        $this->assertSame('CVE-2026-1234', $a['id']);
        $this->assertSame('high', $a['priority']);
        $this->assertSame(9.8, $a['cvss']);
        $this->assertSame('A flaw in the parser.', $a['summary']);
        $this->assertSame('2026-11-01 10:00:00', $a['published']);
        $byKey = [];
        foreach ($rows as $r) {
            $byKey[$r['release'] . '/' . $r['source']] = $r;
        }
        $this->assertCount(2, $byKey, 'only kept releases, and no Pro variant ecosystem of its own');
        $this->assertSame('3.0.13-0ubuntu3.7', $byKey['24.04/openssl']['fixed']);
        $this->assertNull($byKey['22.04/libxml2']['fixed'], 'no free fix');
        $this->assertSame('2.9.13+dfsg-1ubuntu0.9+esm1', $byKey['22.04/libxml2']['pro_fixed'], 'a fix only under subscription');
        $this->assertNull(Advisories::cveRecord(['id' => 'UBUNTU-CVE-2026-1', 'upstream' => ['not a cve'], 'affected' => []], ['24.04' => 0]));
    }

    public function testNoticeRows(): void
    {
        $rows = Advisories::noticeRows(['id' => 'USN-9001-1', 'published' => '2026-12-01T12:00:00Z', 'upstream' => ['UBUNTU-CVE-2026-1234', 'UBUNTU-CVE-2026-1235'],
            'affected' => [['package' => ['ecosystem' => 'Ubuntu:24.04:LTS', 'name' => 'openssl']], ['package' => ['ecosystem' => 'Ubuntu:Pro:24.04:LTS', 'name' => 'openssl']],
                           ['package' => ['ecosystem' => 'Ubuntu:20.04:LTS', 'name' => 'openssl']]]], ['24.04' => 0]);
        $this->assertSame([['USN-9001-1', 'CVE-2026-1234', '24.04', 'openssl', '2026-12-01 12:00:00'], ['USN-9001-1', 'CVE-2026-1235', '24.04', 'openssl', '2026-12-01 12:00:00']], $rows);
        $this->assertSame([], Advisories::noticeRows(['id' => 'not a notice'], ['24.04' => 0]));
    }

    public function testLifecycleProducts(): void
    {
        $this->assertSame(['nodejs', '18'], Lifecycle::product('nodejs', '18.20.4-1nodesource1'));
        $this->assertSame(['php', '8.1'], Lifecycle::product('php8.1-fpm', '8.1.31-1+ubuntu24.04.1+deb.sury.org+1'));
        $this->assertSame(['postgresql', '13'], Lifecycle::product('postgresql-13', '13.18-1.pgdg24.04+1'));
        $this->assertSame(['mysql', '8.0'], Lifecycle::product('mysql-community-server', '8.0.40-1ubuntu24.04'));
        $this->assertSame(['mariadb', '10.6'], Lifecycle::product('mariadb-server', '1:10.6.20+maria~ubu2404'));
        $this->assertSame(['python', '3.9'], Lifecycle::product('python3.9', '3.9.21-1+noble1'));
        $this->assertNull(Lifecycle::product('php8.1-mysql', '8.1.31'));
        $this->assertNull(Lifecycle::product('bash', '5.2'));
    }

    public function testWindowOpen(): void
    {
        $p = ['window_days' => '1,2,3,4,5', 'window_start' => '22:00', 'window_hours' => 4];
        $at = fn(string $t) => strtotime($t . ' UTC');
        $this->assertTrue(Patching::windowOpen($p, $at('2026-12-14 22:30')), 'Monday night');
        $this->assertTrue(Patching::windowOpen($p, $at('2026-12-15 01:30')), 'past midnight, into Tuesday');
        $this->assertFalse(Patching::windowOpen($p, $at('2026-12-15 02:00')), 'closed after four hours');
        $this->assertFalse(Patching::windowOpen($p, $at('2026-12-13 23:00')), 'not on Sunday');
        $this->assertTrue(Patching::windowOpen($p, $at('2026-12-12 01:00')), 'Friday night runs into Saturday');
        $this->assertFalse(Patching::windowOpen($p, $at('2026-12-13 01:00')), 'Saturday night is not a window');
    }

    public function testStagedRollout(): void
    {
        $deb = ['kind' => 'deb', 'package' => 'e2e-hello', 'version' => '1.0-2'];
        $x = fn(string $state) => ['rollout' => 'staged', 'rollout_state' => $state];
        $ctx = fn(bool $pilot, ?bool $open, array $installed = []) => ['pilot' => $pilot, 'open' => $open, 'installed' => $installed, 'snaps' => []];
        $this->assertTrue(Applications::rolledOut($x('pilot'), $deb, 'present', $ctx(true, false)), 'pilots receive it at once');
        $this->assertFalse(Applications::rolledOut($x('pilot'), $deb, 'present', $ctx(false, true)), 'the rest wait for the pilots');
        $this->assertFalse(Applications::rolledOut($x('released'), $deb, 'present', $ctx(false, false)), 'released, but outside the window');
        $this->assertTrue(Applications::rolledOut($x('released'), $deb, 'present', $ctx(false, true)), 'released, in the window');
        $this->assertTrue(Applications::rolledOut($x('released'), $deb, 'present', $ctx(false, null)), 'no patching policy: no window to wait for');
        $this->assertTrue(Applications::rolledOut($x('halted'), $deb, 'present', $ctx(false, false, ['e2e-hello' => '1.0-2'])), 'once installed it is kept');
        $this->assertFalse(Applications::rolledOut($x('halted'), $deb, 'present', $ctx(false, true, ['e2e-hello' => '1.0-1'])), 'halted: no new version beyond the pilots');
        $this->assertTrue(Applications::rolledOut($x('pilot'), $deb, 'absent', $ctx(false, false)), 'removal is never staged');
        $this->assertTrue(Applications::rolledOut(['rollout' => 'immediate', 'rollout_state' => null], $deb, 'present', $ctx(false, false)));
    }

    public function testFirmwareOnlyForAgentsThatKnowIt(): void
    {
        $pol = ['id' => 'p', 'name' => 'p', 'stage' => 'broad', 'window_days' => '1', 'window_start' => '02:00', 'window_hours' => 4, 'other_updates' => 'daily',
                'other_weekday' => 0, 'restart_services' => 1, 'reboot_days_workstation' => 3, 'reboot_days_server' => 7, 'firmware' => 1];
        $t = ['policies' => ['p' => $pol], 'assignments' => [['policy_id' => 'p', 'target_type' => 'tenant', 'target_id' => null, 'exclusion_ids' => []]],
              'latest' => '20261212T000000Z', 'promoted' => '20261212T000000Z', 'expedite' => [], 'priority' => []];
        $old = Patching::build($t, ['id' => 's', 'class' => 'server', 'agent_version' => '0.7.0', 'restart_urgent' => 1], [])[0]['spec'];
        $this->assertArrayNotHasKey('firmware', $old, 'a 0.7 agent would refuse the field, and the manifest with it');
        $this->assertArrayNotHasKey('reboot_urgent', $old);
        $new = Patching::build($t, ['id' => 's', 'class' => 'server', 'agent_version' => '0.8.0', 'restart_urgent' => 1], [])[0]['spec'];
        $this->assertTrue($new['firmware']);
        $this->assertTrue($new['reboot_urgent']);
    }
}
