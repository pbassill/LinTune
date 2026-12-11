<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Front controller for the administrative API. In this release it answers
// only a health check; the full API follows in a later phase.

declare(strict_types=1);

require dirname(__DIR__, 2) . '/bootstrap.php';

use LinTune\Core\Db;
use LinTune\Core\HttpError;
use LinTune\Core\Request;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Core\Valkey;

$req = Request::fromGlobals();
$r = new Router();
$r->add('GET', '/api/v1/health', function () {
    $checks = ['database' => false, 'valkey' => Valkey::instance()->available(), 'worker' => false, 'signer' => false];
    try {
        Db::connect('console')->query('SELECT 1');
        $checks['database'] = true;
    } catch (Throwable) {
    }
    // The console cannot reach the signing service; the worker, which can,
    // reports what it last saw. A heartbeat older than two minutes has expired.
    $beat = json_decode((string) Valkey::instance()->get('worker:heartbeat'), true);
    if (is_array($beat)) {
        $checks['worker'] = true;
        $checks['signer'] = ($beat['signer'] ?? false) === true;
        $checks['worker_seen_at'] = $beat['at'] ?? null;
    }
    $ok = $checks['database'] && $checks['worker'] && $checks['signer'];
    return Response::json(['status' => $ok ? 'ok' : 'degraded', 'checks' => $checks], $ok ? 200 : 503);
});
try {
    $resp = $r->dispatch($req);
} catch (HttpError $e) {
    $resp = Response::json(['error' => $e->getMessage()], $e->status);
}
$resp->send(false);
