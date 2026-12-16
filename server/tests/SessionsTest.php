<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Sessions;
use PHPUnit\Framework\TestCase;

final class SessionsTest extends TestCase
{
    public function testSharesAreCheckedAsTheAgentWillCheckThem(): void
    {
        [$shares, $e] = Sessions::parseShares("Finance = smb://files.acme.example/finance\n\nProjects = davs://cloud.acme.example/remote.php/dav/files/%20team/\nArchive = nfs://nas.acme.example:2049/archive");
        $this->assertNull($e);
        $this->assertSame(['Finance', 'Projects', 'Archive'], array_column($shares, 'name'));
        foreach (['Finance smb://files/finance', 'A = http://files/x', 'A = smb://bob:pw@files/x', 'A = smb://bob@files/x', 'A = smb://files/../etc',
                  'A = smb://files/a b', '-A = smb://files/x', "A = smb://files/x\na = smb://files/y", 'A = smb:///x'] as $bad) {
            $this->assertNotNull(Sessions::parseShares($bad)[1], $bad);
        }
        $this->assertSame([[], null], Sessions::parseShares(" \n"));
    }

    public function testMailAndScripts(): void
    {
        $mail = ['mail_label' => 'Acme mail', 'imap_host' => 'mail.acme.example', 'imap_port' => '993', 'imap_security' => 'ssl',
                 'smtp_host' => 'mail.acme.example', 'smtp_port' => '587', 'smtp_security' => 'starttls', 'mail_login' => 'email'];
        [$m, $e] = Sessions::checkMail($mail);
        $this->assertNull($e);
        $this->assertSame(993, $m['imap_port']);
        $this->assertSame([null, null], Sessions::checkMail(['imap_host' => '', 'smtp_host' => '']));
        foreach (['imap_security' => 'none', 'smtp_port' => '0', 'imap_host' => 'mail acme', 'mail_login' => 'other', 'mail_label' => "two\nlines"] as $k => $v) {
            $this->assertNotNull(Sessions::checkMail([$k => $v] + $mail)[1], $k);
        }
        [$s, $e] = Sessions::checkScript(['phase' => 'login', 'name' => 'Map drives', 'body' => "#!/bin/sh\r\necho hi\r\n", 'interpreter' => '/bin/sh', 'timeout' => '30']);
        $this->assertNull($e);
        $this->assertSame("#!/bin/sh\necho hi\n", $s['body']);
        foreach ([['phase' => 'boot'], ['interpreter' => '/usr/bin/python3'], ['timeout' => '4'], ['timeout' => '601'], ['body' => ''], ['body' => str_repeat('a', 16385)], ['name' => '../x']] as $bad) {
            $this->assertNotNull(Sessions::checkScript($bad + ['phase' => 'login', 'name' => 'x', 'body' => 'true', 'interpreter' => '/bin/sh', 'timeout' => 60])[1], json_encode($bad));
        }
    }

    public function testBuild(): void
    {
        $profile = fn(string $id, string $name, string $type, ?string $target, ?string $imap, array $shares) => ['id' => $id, 'name' => $name, 'target_type' => $type, 'target_id' => $target,
            'mail_label' => $imap ? 'Mail ' . $name : null, 'imap_host' => $imap, 'imap_port' => 993, 'imap_security' => 'ssl', 'smtp_host' => $imap, 'smtp_port' => 587,
            'smtp_security' => 'starttls', 'mail_login' => 'email', 'shares_json' => json_encode($shares)];
        $loaded = [
            'assigned' => [
                $profile('p-all', 'Everyone', 'tenant', null, 'mail.acme.example', [['name' => 'Public', 'url' => 'smb://files/public'], ['name' => 'Finance', 'url' => 'smb://files/old']]),
                $profile('p-fin', 'Finance', 'group', 'g-fin', 'finmail.acme.example', [['name' => 'finance', 'url' => 'smb://files/finance']]),
                $profile('p-des', 'Design', 'group', 'g-des', null, [['name' => 'Renders', 'url' => 'smb://files/renders']]),
            ],
            'scripts' => ['p-all' => [['phase' => 'login', 'name' => 'Hello', 'revision' => 3, 'interpreter' => '/bin/sh', 'body' => 'true', 'sha256' => hash('sha256', 'true'), 'timeout_seconds' => 30]]],
            'people' => ['bob' => ['username' => 'bob', 'display_name' => 'Bob "Bobby" O\\Brien', 'email' => 'bob@acme.example'],
                         'eve' => ['username' => 'eve', 'display_name' => 'Eve', 'email' => '']],
        ];
        $accounts = [
            ['kind' => 'account', 'id' => 'bob', 'spec' => ['state' => 'active']],
            ['kind' => 'account', 'id' => 'eve', 'spec' => ['state' => 'disabled']],
            ['kind' => 'account', 'id' => 'adm-bob', 'spec' => ['state' => 'active']],
            ['kind' => 'packages', 'id' => 'x', 'spec' => []],
        ];
        $this->assertSame([], Sessions::build($loaded, ['class' => 'server'], ['g-fin'], $accounts));
        $this->assertSame([], Sessions::build(['assigned' => []], ['class' => 'workstation'], [], $accounts));
        $r = Sessions::build($loaded, ['class' => 'workstation'], ['g-fin'], $accounts);
        $this->assertSame('session_policy', $r[0]['kind']);
        $spec = $r[0]['spec'];
        $this->assertSame('finmail.acme.example', $spec['mail']['imap_host'], 'a group\'s profile comes before the tenant\'s');
        $this->assertSame(['finance', 'Public'], array_column($spec['shares'], 'name'));
        $this->assertSame('Hello', $spec['login'][0]['name']);
        $this->assertSame(3, $spec['login'][0]['revision']);
        $this->assertArrayNotHasKey('logout', $spec);
        $this->assertSame([['user' => 'bob', 'name' => 'Bob Bobby OBrien', 'email' => 'bob@acme.example']], $spec['people']);
        $none = Sessions::build(['scripts' => []] + $loaded, ['class' => 'workstation'], ['g-des'], $accounts)[0]['spec'];
        $this->assertSame('mail.acme.example', $none['mail']['imap_host']);
        $this->assertSame(['Renders', 'Public', 'Finance'], array_column($none['shares'], 'name'));
        $this->assertArrayNotHasKey('login', $none);
    }

    public function testAgentVersions(): void
    {
        $this->assertTrue(Sessions::agentSupports('0.21.0'));
        $this->assertFalse(Sessions::agentSupports('0.20.3'));
        $this->assertFalse(Sessions::agentSupports(null));
    }
}
