<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\HttpError;
use LinTune\Domain\Companion;
use PDO;
use PHPUnit\Framework\TestCase;

final class CompanionTest extends TestCase
{
    private const T = 'aaaaaaaa-0000-4000-8000-000000000001';
    private const S = 'bbbbbbbb-0000-4000-8000-000000000001';
    private const GIMP = 'cccccccc-0000-4000-8000-000000000001';
    private const INK = 'cccccccc-0000-4000-8000-000000000002';

    private PDO $db;

    protected function setUp(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            $this->markTestSkipped('pdo_sqlite is not available');
        }
        // Enough of the schema for what the companion reads; accepting a
        // request writes with MySQL's upsert and is covered end to end.
        $this->db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
        $this->db->exec("CREATE TABLE users (id TEXT, tenant_id TEXT, username TEXT, status TEXT, deleted_at TEXT, kind TEXT DEFAULT 'person', display_name TEXT DEFAULT '')");
        foreach (["system_groups (id TEXT, tenant_id TEXT, kind TEXT)", "group_members (group_id TEXT, system_id TEXT)",
                  "grants (tenant_id TEXT, user_group_id TEXT, system_group_id TEXT)", "user_group_members (group_id TEXT, user_id TEXT)",
                  "u2f_credentials (credential_hash TEXT)",
                  "help_requests (agent_ref TEXT, system_id TEXT, user_id TEXT, topic TEXT, message TEXT, status TEXT, reply TEXT, replied_by_name TEXT, created_at TEXT, replied_at TEXT)",
                  "u2f_enrolments (agent_ref TEXT, system_id TEXT, user_id TEXT, code TEXT, state TEXT, created_at TEXT, expires_at TEXT)"] as $t) {
            $this->db->exec("CREATE TABLE $t");
        }
        // alice has an account on the system, through the workstations group; bob does not.
        $this->db->exec("INSERT INTO system_groups VALUES ('g-ws', '" . self::T . "', 'builtin_workstations'), ('g-srv', '" . self::T . "', 'builtin_servers')");
        $this->db->exec("INSERT INTO grants VALUES ('" . self::T . "', 'ug-staff', 'g-ws'), ('" . self::T . "', 'ug-ops', 'g-srv')");
        $this->db->exec("INSERT INTO user_group_members VALUES ('ug-staff', 'u1'), ('ug-ops', 'u2')");
        $this->db->exec("CREATE TABLE applications (id TEXT, tenant_id TEXT, name TEXT, publisher TEXT, description TEXT, kind TEXT)");
        $this->db->exec("CREATE TABLE self_service (tenant_id TEXT, user_id TEXT, system_id TEXT, hostname TEXT, application_id TEXT)");
        $this->db->exec("CREATE TABLE app_self_installs (user_id TEXT, system_id TEXT, application_id TEXT, state TEXT)");
        $this->db->exec("INSERT INTO users (id, tenant_id, username, status, deleted_at) VALUES ('u1', '" . self::T . "', 'alice', 'active', NULL), ('u2', '" . self::T . "', 'bob', 'active', NULL), ('u3', '" . self::T . "', 'carol', 'disabled', NULL)");
        $this->db->exec("INSERT INTO applications VALUES ('" . self::GIMP . "', '" . self::T . "', 'GIMP', 'The GIMP Team', 'Image editor', 'deb'), ('" . self::INK . "', '" . self::T . "', 'Inkscape', '', '', 'deb')");
        foreach ([['u1', self::GIMP], ['u1', self::INK], ['u2', self::GIMP]] as [$u, $a]) {
            $this->db->exec("INSERT INTO self_service VALUES ('" . self::T . "', '$u', '" . self::S . "', 'ws-1', '$a')");
        }
        $this->db->exec("INSERT INTO self_service VALUES ('" . self::T . "', 'u2', 'another-system', 'ws-2', '" . self::INK . "')");
        $this->db->exec("INSERT INTO app_self_installs VALUES ('u1', '" . self::S . "', '" . self::INK . "', 'installed')");
    }

    private function system(string $status = 'active'): array
    {
        return ['id' => self::S, 'tenant_id' => self::T, 'status' => $status, 'class' => 'workstation'];
    }

    public function testEachPersonIsOfferedWhatTheyMayInstallHere(): void
    {
        $out = Companion::sync($this->db, $this->system(), ['requests' => []]);
        $offers = (array) $out['offers'];
        $this->assertSame(['alice', 'bob'], array_keys($offers));
        $this->assertSame([['id' => self::GIMP, 'name' => 'GIMP', 'publisher' => 'The GIMP Team', 'description' => 'Image editor', 'kind' => 'deb'],
            ['id' => self::INK, 'name' => 'Inkscape', 'kind' => 'deb', 'state' => 'installed']], $offers['alice']);
        $this->assertSame([self::GIMP], array_column($offers['bob'], 'id'), 'what bob is offered elsewhere is not shown here');
    }

    public function testRequestsThatCannotBeHonouredAreRefused(): void
    {
        $id = fn(int $n) => str_pad((string) $n, 24, '0', STR_PAD_LEFT);
        $out = Companion::sync($this->db, $this->system(), ['requests' => [
            ['id' => $id(1), 'user' => 'Alice; DROP', 'kind' => 'install', 'application_id' => self::GIMP],
            ['id' => $id(2), 'user' => 'alice', 'kind' => 'purge', 'application_id' => self::GIMP],
            ['id' => $id(3), 'user' => 'alice', 'kind' => 'install', 'application_id' => 'gimp'],
            ['id' => $id(4), 'user' => 'mallory', 'kind' => 'install', 'application_id' => self::GIMP],
            ['id' => $id(5), 'user' => 'carol', 'kind' => 'install', 'application_id' => self::GIMP],
            ['id' => 'not-an-id', 'user' => 'alice', 'kind' => 'install', 'application_id' => self::GIMP],
        ]]);
        $results = (array) $out['results'];
        $this->assertCount(5, $results, 'a request without a proper id cannot be answered');
        foreach ($results as $r) {
            $this->assertSame('refused', $r['outcome']);
        }
        $this->assertStringContainsString('could not be read', $results[$id(1)]['detail']);
        $this->assertStringContainsString('does not know you', $results[$id(4)]['detail']);
        $this->assertStringContainsString('does not know you', $results[$id(5)]['detail'], 'a disabled person is refused');
        $inactive = (array) Companion::sync($this->db, $this->system('pending'), ['requests' => [
            ['id' => $id(6), 'user' => 'alice', 'kind' => 'install', 'application_id' => self::GIMP]]])['results'];
        $this->assertStringContainsString('not active', $inactive[$id(6)]['detail']);
    }

    public function testHelpAndKeysNeedAnAccountHereAndAreChecked(): void
    {
        $id = fn(int $n) => str_pad((string) $n, 24, '0', STR_PAD_LEFT);
        $cred = 'dGhpcyBpcyBhIGtleSBoYW5kbGU,cGFzc3dvcmRwdWJsaWNrZXlwYXJ0,es256,+presence';
        $results = (array) Companion::sync($this->db, $this->system(), ['requests' => [
            ['id' => $id(1), 'user' => 'bob', 'kind' => 'help', 'topic' => 'working', 'message' => 'help'],
            ['id' => $id(2), 'user' => 'alice', 'kind' => 'help', 'topic' => 'lunch', 'message' => 'where?'],
            ['id' => $id(3), 'user' => 'alice', 'kind' => 'help', 'topic' => 'working', 'message' => str_repeat('é', Companion::HELP_MAX + 1)],
            ['id' => $id(4), 'user' => 'alice', 'kind' => 'help', 'topic' => 'working', 'message' => "bell\x07"],
            ['id' => $id(5), 'user' => 'alice', 'kind' => 'key', 'code' => 'ABCDEF', 'credential' => $cred],
            ['id' => $id(6), 'user' => 'alice', 'kind' => 'key', 'code' => 'ACDEFH', 'credential' => 'not a credential'],
            ['id' => $id(7), 'user' => 'alice', 'kind' => 'bribe'],
        ]])['results'];
        foreach ($results as $r) {
            $this->assertSame('refused', $r['outcome']);
        }
        $this->assertStringContainsString('account on this computer', $results[$id(1)]['detail'], 'bob has no account here');
        $this->assertStringContainsString('Choose what', $results[$id(2)]['detail']);
        $this->assertStringContainsString('2,000', $results[$id(3)]['detail']);
        $this->assertStringContainsString('2,000', $results[$id(4)]['detail']);
        $this->assertStringContainsString('could not be read', $results[$id(5)]['detail'], 'a code outside the alphabet');
        $this->assertStringContainsString('pam_u2f credential', $results[$id(6)]['detail']);
        $this->assertStringContainsString('could not be read', $results[$id(7)]['detail']);
        $this->assertNotNull(Companion::personHere($this->db, $this->system(), 'alice'));
        $this->assertNull(Companion::personHere($this->db, $this->system(), 'bob'));
    }

    public function testEachPersonSeesTheirRequestsAndKeys(): void
    {
        $this->db->exec("INSERT INTO help_requests VALUES ('r1', '" . self::S . "', 'u1', 'device', 'A headset', 'answered', 'Plug it in again', 'Sam Admin', '"
            . gmdate('Y-m-d H:i:s', time() - 3600) . "', '" . gmdate('Y-m-d H:i:s', time() - 60) . "'),
            ('r2', '" . self::S . "', 'u1', 'other', 'Long ago', 'closed', NULL, NULL, '2020-01-01 00:00:00', NULL)");
        $this->db->exec("INSERT INTO u2f_enrolments VALUES ('k1', '" . self::S . "', 'u1', 'ACDEFH', 'pending', '" . gmdate('Y-m-d H:i:s', time() - 7200)
            . "', '" . gmdate('Y-m-d H:i:s', time() - 1) . "')");
        $help = Companion::help($this->db, $this->system());
        $this->assertSame(['alice'], array_keys($help));
        $this->assertCount(1, $help['alice'], 'requests older than 30 days are not sent');
        $this->assertSame(['id' => 'r1', 'topic' => 'device', 'message' => 'A headset', 'status' => 'answered'], array_slice($help['alice'][0], 0, 4));
        $this->assertSame('Sam Admin', $help['alice'][0]['replied_by']);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $help['alice'][0]['replied_at']);
        $keys = Companion::enrolments($this->db, $this->system());
        $this->assertSame('expired', $keys['alice'][0]['state'], 'an enrolment past its time is expired, whatever the table says yet');
    }

    public function testTheBatchIsBounded(): void
    {
        $this->expectException(HttpError::class);
        Companion::sync($this->db, $this->system(), ['requests' => array_fill(0, Companion::MAX_REQUESTS + 1, [])]);
    }
}
