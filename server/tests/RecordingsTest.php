<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Recordings;
use PDO;
use PHPUnit\Framework\TestCase;

final class RecordingsTest extends TestCase
{
    private string $dir = '';

    protected function tearDown(): void
    {
        if ($this->dir !== '' && is_dir($this->dir)) {
            exec('rm -rf ' . escapeshellarg($this->dir));
        }
    }

    public function testTheStrictestGroupWins(): void
    {
        $rows = [['system_group_id' => 'g1', 'record_input' => 0, 'strict' => 0], ['system_group_id' => 'g2', 'record_input' => 1, 'strict' => 1]];
        $this->assertSame([], Recordings::build($rows, ['g3'], 'rec.example.org:8447'), 'a system in no recorded group');
        $this->assertSame([], Recordings::build($rows, ['g1'], null), 'no recorder configured');
        $this->assertSame(['server' => 'rec.example.org:8447', 'input' => false, 'strict' => false], Recordings::build($rows, ['g1'], 'rec.example.org:8447')[0]['spec']);
        $this->assertSame(['server' => 'rec.example.org:8447', 'input' => true, 'strict' => true], Recordings::build($rows, ['g1', 'g2'], 'rec.example.org:8447')[0]['spec']);
        $this->assertFalse(Recordings::agentSupports('0.19.0'));
        $this->assertTrue(Recordings::agentSupports('0.20.0'));
    }

    public function testTarRoundTrip(): void
    {
        $files = ['log.json' => '{"a":1}', 'timing' => str_repeat('x', 1000), 'empty' => ''];
        $back = Recordings::untar(Recordings::tar($files));
        $this->assertSame(['session/log.json' => '{"a":1}', 'session/timing' => str_repeat('x', 1000), 'session/empty' => ''], $back);
        if (is_executable('/usr/bin/tar')) {
            $f = tempnam(sys_get_temp_dir(), 'lt-tar');
            file_put_contents($f, Recordings::tar($files));
            exec('/usr/bin/tar -tf ' . escapeshellarg($f), $out, $rc);
            unlink($f);
            $this->assertSame(0, $rc, 'tar reads the archive');
            $this->assertContains('session/timing', $out);
        }
    }

    public function testPlainText(): void
    {
        $this->assertSame("root@web:~# ls\nfile", Recordings::plain("\e]0;title\x07\e[01;32mroot@web\e[00m:~# ls\r\nfile"));
        $this->assertSame('progress 100%', Recordings::plain("progress  10%\rprogress 100%"));
        $this->assertSame('ab', Recordings::plain("abc\x08"));
    }

    private function session(string $base, string $host, bool $complete = true, string $input = '', string $seq = '01'): string
    {
        $d = $base . '/' . $host . '/00/00/' . $seq;
        mkdir($d, 0770, true);
        file_put_contents($d . '/log.json', json_encode(['timestamp' => ['seconds' => 1797400000, 'nanoseconds' => 0], 'submituser' => 'peter-adm', 'runuser' => 'root',
            'command' => '/usr/bin/systemctl', 'runargv' => ['systemctl', 'restart', 'apache2'], 'runcwd' => '/root', 'ttyname' => '/dev/pts/1', 'submithost' => $host,
            'lines' => 30, 'columns' => 100, 'run_time' => ['seconds' => 3, 'nanoseconds' => 500000000], 'exit_value' => 0,
            'runenv' => ['SECRET=hunter2'], 'submitenv' => ['TOKEN=abc123']]));
        file_put_contents($d . '/log', "1797400000:peter-adm:root::/dev/pts/1\n/root\n/usr/bin/systemctl restart apache2\n");
        file_put_contents($d . '/ttyout', gzencode("hello\r\n" . "world\r\n"));
        file_put_contents($d . '/ttyin', gzencode($input));
        $timing = "5 0.0 30 100\n4 0.5 7\n" . ($input !== '' ? '3 0.2 ' . strlen($input) . "\n" : '') . "4 4.0 7\n";
        file_put_contents($d . '/timing', gzencode($timing));
        chmod($d . '/timing', $complete ? 0440 : 0660);
        return $d;
    }

    public function testImport(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            $this->markTestSkipped('pdo_sqlite is not available');
        }
        $db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
        $db->exec("CREATE TABLE systems (id TEXT, tenant_id TEXT, hostname TEXT, status TEXT, class TEXT)");
        $db->exec("INSERT INTO systems VALUES ('s1', 't1', 'web-01', 'active', 'server'), ('s2', 't1', 'twin', 'active', 'server'), ('s3', 't2', 'twin', 'active', 'server'),
                   ('s4', 't1', 'old', 'retired', 'server'), ('s5', 't1', 'pair', 'active', 'server'), ('s6', 't1', 'pair', 'active', 'server')");
        $db->exec('CREATE TABLE system_groups (id TEXT, tenant_id TEXT, kind TEXT)');
        $db->exec('CREATE TABLE group_members (group_id TEXT, system_id TEXT)');
        $db->exec('CREATE TABLE recording_groups (tenant_id TEXT, system_group_id TEXT, record_input INTEGER, strict INTEGER)');
        $db->exec("INSERT INTO system_groups VALUES ('g1', 't1', 'static')");
        $db->exec("INSERT INTO group_members VALUES ('g1', 's6')");
        $db->exec("INSERT INTO recording_groups VALUES ('t1', 'g1', 0, 1)");
        $db->exec('CREATE TABLE session_recordings (id TEXT, tenant_id TEXT, system_id TEXT, hostname TEXT, submit_user TEXT, run_user TEXT, command TEXT, cwd TEXT, tty TEXT,
                   started_at TEXT, duration_ms INTEGER, exit_value INTEGER, term_lines INTEGER, term_cols INTEGER, has_input INTEGER, complete INTEGER, size_bytes INTEGER, data BLOB,
                   source TEXT UNIQUE, imported_at TEXT)');
        $this->dir = sys_get_temp_dir() . '/lt-rec-' . bin2hex(random_bytes(4));
        $base = $this->dir . '/io';
        $this->session($base, 'web-01', true, "ls\r");
        $busy = $this->session($base, 'web-01', false, '', '02');
        $this->session($base, 'twin');
        $this->session($base, 'nobody');
        $this->session($base, 'pair');

        $this->assertSame(2, Recordings::import($db, $base, 1797400100));
        $this->assertSame('s6', $db->query("SELECT system_id FROM session_recordings WHERE hostname = 'pair'")->fetchColumn(), 'of two systems with one name, the recorded one');
        $r = $db->query("SELECT * FROM session_recordings WHERE hostname = 'web-01'")->fetch();
        $this->assertSame('s1', $r['system_id']);
        $this->assertSame('t1', $r['tenant_id']);
        $this->assertSame('peter-adm', $r['submit_user']);
        $this->assertSame('/usr/bin/systemctl restart apache2', $r['command']);
        $this->assertSame(3500, (int) $r['duration_ms']);
        $this->assertSame(1, (int) $r['has_input']);
        $this->assertFileDoesNotExist($base . '/web-01/00/00/01/log.json', 'the recorder\'s copy is removed');
        $this->assertDirectoryDoesNotExist($base . '/web-01/00/00/01', 'with the directory left empty');
        $this->assertFileExists($busy . '/timing', 'a session still being written is left alone');
        $this->assertFileExists($base . '/unmatched/twin/00/00/01/log.json', 'a name two systems share is kept aside');
        $this->assertFileExists($base . '/unmatched/nobody/00/00/01/log.json', 'as is a name no system has');

        $files = Recordings::untar(gzdecode($r['data']));
        $meta = json_decode($files['session/log.json'], true);
        $this->assertArrayNotHasKey('runenv', $meta);
        $this->assertArrayNotHasKey('submitenv', $meta);
        $this->assertStringNotContainsString('hunter2', gzdecode($r['data']));

        $play = Recordings::playback($r['data']);
        $this->assertSame([30, 100], [$play['lines'], $play['cols']]);
        $this->assertSame([30, 100], $play['events'][0]['size']);
        $this->assertSame(0.5, $play['events'][1]['t']);
        $this->assertSame("hello\r\n", base64_decode($play['events'][1]['o']));
        $this->assertSame(4.7, $play['events'][2]['t']);
        $this->assertSame("ls\n", $play['keys']);
        $this->assertSame("hello\nworld\n", Recordings::transcript($play));

        // A session the recorder never finished is taken in after a day; a
        // second pass takes nothing twice.
        $this->assertSame(1, Recordings::import($db, $base, time() + Recordings::STALE_SECONDS + 60));
        $this->assertSame(0, (int) $db->query("SELECT complete FROM session_recordings WHERE source = '/web-01/00/00/02'")->fetchColumn());
        $this->assertDirectoryDoesNotExist($base . '/web-01', 'and once both are taken in, the host\'s directory goes too');
        $this->assertSame(0, Recordings::import($db, $base, 1797400100));
        $this->assertSame(3, (int) $db->query('SELECT COUNT(*) FROM session_recordings')->fetchColumn());
    }
}
