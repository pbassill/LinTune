<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Front controller for the self-service portal.

declare(strict_types=1);

require dirname(__DIR__, 2) . '/bootstrap.php';

use LinTune\Core\Db;
use LinTune\Core\HttpError;
use LinTune\Core\Request;
use LinTune\Core\Response;
use LinTune\Core\View;
use LinTune\Portal\Portal;
use LinTune\Portal\PortalRedirect;

$req = Request::fromGlobals();
View::$area = 'portal';
$error = fn(int $status, string $message) => new Response(View::render('error', ['title' => 'Error', 'status' => $status, 'message' => $message,
    'auth' => null, 'user' => null, 'csrf' => '', 'flash' => null, 'theme' => 'auto', 'variant' => 'green']), $status);
try {
    $resp = (new Portal(Db::connect('portal'), $req))->handle();
} catch (PortalRedirect $r) {
    $resp = Response::redirect($r->to);
} catch (HttpError $e) {
    $resp = $error($e->status, $e->getMessage());
} catch (Throwable $t) {
    $ref = bin2hex(random_bytes(6));
    error_log("lintune portal error {$ref}: " . $t->getMessage() . ' at ' . $t->getFile() . ':' . $t->getLine());
    $resp = $error(500, "Something went wrong. The error has been logged with reference {$ref}.");
}
$resp->send();
