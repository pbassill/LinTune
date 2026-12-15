<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Requests for help that people send from the desktop companion, and the
 * console's answers, which reach the person's computer at its next check-in.
 */
final class HelpDesk
{
    public const REPLY_MAX = 4000;
    public const STATUSES = ['open' => 'Waiting for an answer', 'answered' => 'Answered', 'closed' => 'Closed'];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public function openCount(): int
    {
        $st = $this->db->prepare("SELECT COUNT(*) FROM help_requests WHERE tenant_id = ? AND status = 'open'");
        $st->execute([$this->tenantId]);
        return (int) $st->fetchColumn();
    }

    /** Requests in one state, or all of them, newest first within each. */
    public function list(string $status = 'open', int $limit = 200): array
    {
        $sql = 'SELECT h.*, u.username, u.display_name, s.hostname FROM help_requests h JOIN users u ON u.id = h.user_id
                JOIN systems s ON s.id = h.system_id WHERE h.tenant_id = ?';
        $args = [$this->tenantId];
        if (isset(self::STATUSES[$status])) {
            $sql .= ' AND h.status = ?';
            $args[] = $status;
        }
        $st = $this->db->prepare($sql . " ORDER BY FIELD(h.status, 'open', 'answered', 'closed'), h.created_at DESC LIMIT " . max(1, min($limit, 500)));
        $st->execute($args);
        return $st->fetchAll();
    }

    public function get(string $id): array
    {
        $st = $this->db->prepare('SELECT h.*, u.username, u.display_name, u.email, s.hostname, s.class FROM help_requests h JOIN users u ON u.id = h.user_id
                                  JOIN systems s ON s.id = h.system_id WHERE h.id = ? AND h.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such request for help.');
    }

    /**
     * Answers a request, closes it, or opens it again. An answer replaces
     * any earlier one, and the person sees it at their computer's next
     * check-in.
     */
    public function act(array $actor, string $id, string $action, string $reply, string $ip): string
    {
        $h = $this->get($id);
        $reply = trim(str_replace("\r\n", "\n", $reply));
        $now = Util::sql();
        switch ($action) {
            case 'reply':
            case 'reply_close':
                if ($reply === '' || mb_strlen($reply) > self::REPLY_MAX || preg_match('/[\x00-\x08\x0B-\x1F\x7F]/', $reply)) {
                    throw new HttpError(400, 'Write an answer of up to 4,000 characters.');
                }
                $status = $action === 'reply_close' ? 'closed' : 'answered';
                $this->db->prepare('UPDATE help_requests SET reply = ?, replied_by = ?, replied_by_name = ?, replied_at = ?, status = ?, closed_at = ?, updated_at = ? WHERE id = ?')
                    ->execute([$reply, $actor['id'], $actor['display_name'] ?? $actor['username'], $now, $status, $status === 'closed' ? $now : null, $now, $id]);
                $what = $status === 'closed' ? 'help.answered_closed' : 'help.answered';
                break;
            case 'close':
                $this->db->prepare("UPDATE help_requests SET status = 'closed', closed_at = ?, updated_at = ? WHERE id = ?")->execute([$now, $now, $id]);
                $what = 'help.closed';
                break;
            case 'reopen':
                $this->db->prepare("UPDATE help_requests SET status = 'open', closed_at = NULL, updated_at = ? WHERE id = ?")->execute([$now, $id]);
                $what = 'help.reopened';
                break;
            default:
                throw new HttpError(400, 'Unknown action.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $what, 'help_request', $id,
            ['person' => $h['username'], 'system' => $h['system_id']], $ip);
        return $what;
    }
}
