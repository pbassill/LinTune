<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\HttpError;
use LinTune\Domain\HelpDesk;
use PDO;
use PHPUnit\Framework\TestCase;

final class HelpDeskTest extends TestCase
{
    private PDO $db;

    protected function setUp(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            $this->markTestSkipped('pdo_sqlite is not available');
        }
        $this->db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
        $this->db->exec('CREATE TABLE help_requests (id TEXT, tenant_id TEXT, system_id TEXT, user_id TEXT, topic TEXT, message TEXT, status TEXT,
                         reply TEXT, replied_by TEXT, replied_by_name TEXT, replied_at TEXT, closed_at TEXT, created_at TEXT, updated_at TEXT)');
        $this->db->exec('CREATE TABLE users (id TEXT, username TEXT, display_name TEXT, email TEXT)');
        $this->db->exec('CREATE TABLE systems (id TEXT, hostname TEXT, class TEXT)');
        $this->db->exec("INSERT INTO users VALUES ('u1', 'alice', 'Alice Example', '')");
        $this->db->exec("INSERT INTO systems VALUES ('s1', 'ws-1', 'workstation')");
        $this->db->exec("INSERT INTO help_requests (id, tenant_id, system_id, user_id, topic, message, status, created_at, updated_at)
                         VALUES ('h1', 't1', 's1', 'u1', 'device', 'A headset', 'open', '2026-12-15 09:00:00', '2026-12-15 09:00:00')");
    }

    public function testAnswersAreChecked(): void
    {
        $desk = new HelpDesk($this->db, 't1');
        $this->assertSame(1, $desk->openCount());
        $this->assertSame('ws-1', $desk->get('h1')['hostname']);
        foreach (['', '   ', str_repeat('a', HelpDesk::REPLY_MAX + 1), "bell\x07"] as $bad) {
            try {
                $desk->act(['id' => 'a1', 'username' => 'sam'], 'h1', 'reply', $bad, '');
                $this->fail('an answer was taken: ' . json_encode($bad));
            } catch (HttpError $e) {
                $this->assertSame(400, $e->status);
            }
        }
        $this->expectException(HttpError::class);
        (new HelpDesk($this->db, 'another-tenant'))->get('h1');
    }
}
