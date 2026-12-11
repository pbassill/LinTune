<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Front controller for the agent API. Responses are JSON; errors are {"error": "..."}.

declare(strict_types=1);

require dirname(__DIR__, 2) . '/bootstrap.php';

use LinTune\Agent\AgentApi;
use LinTune\Core\Db;
use LinTune\Core\HttpError;
use LinTune\Core\Request;
use LinTune\Core\Response;
use LinTune\Core\Signer;

$req = Request::fromGlobals();
try {
    $resp = (new AgentApi(Db::connect('agent'), new Signer()))->routes()->dispatch($req);
} catch (HttpError $e) {
    $resp = Response::json(['error' => $e->getMessage()], $e->status);
} catch (Throwable $t) {
    $ref = bin2hex(random_bytes(6));
    error_log("lintune agent API error {$ref}: " . $t->getMessage() . ' at ' . $t->getFile() . ':' . $t->getLine());
    $resp = Response::json(['error' => "internal error, reference {$ref}"], 500);
}
$resp->send(false);
