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
// Prometheus metrics. The scraper presents a bearer token whose SHA-256 is
// configured as metrics_token_sha256; without it the endpoint does not exist.
$r->add('GET', '/api/v1/metrics', function (Request $req) {
    $want = (string) LinTune\Core\Config::get('metrics_token_sha256', '');
    // mod_php does not pass a Bearer Authorization header through $_SERVER.
    $auth = (string) ($req->server['HTTP_AUTHORIZATION'] ?? '');
    if ($auth === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            if (strcasecmp((string) $k, 'Authorization') === 0) {
                $auth = (string) $v;
            }
        }
    }
    if (!preg_match('/^[0-9a-f]{64}$/', $want) || !str_starts_with($auth, 'Bearer ')
        || !hash_equals($want, hash('sha256', substr($auth, 7)))) {
        throw new HttpError(404, 'not found');
    }
    return new Response((new LinTune\Domain\Metrics(Db::connect('console')))->render(), 200, ['Content-Type' => 'text/plain; version=0.0.4; charset=utf-8']);
});
try {
    $resp = $r->dispatch($req);
} catch (HttpError $e) {
    $resp = Response::json(['error' => $e->getMessage()], $e->status);
}
$resp->send(false);
