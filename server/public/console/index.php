<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Front controller for the administrator console.

declare(strict_types=1);

require dirname(__DIR__, 2) . '/bootstrap.php';

use LinTune\Console\Console;
use LinTune\Console\Redirect;
use LinTune\Core\Db;
use LinTune\Core\HttpError;
use LinTune\Core\Request;
use LinTune\Core\Response;
use LinTune\Core\View;

$req = Request::fromGlobals();
try {
    $resp = (new Console(Db::connect('console'), $req))->handle();
} catch (Redirect $r) {
    $resp = Response::redirect($r->to);
} catch (HttpError $e) {
    $resp = new Response(View::render('error', ['title' => 'Error', 'status' => $e->status, 'message' => $e->getMessage(),
        'nav' => '', 'admin' => null, 'csrf' => '', 'flash' => null]), $e->status);
} catch (Throwable $t) {
    $ref = bin2hex(random_bytes(6));
    error_log("lintune console error {$ref}: " . $t->getMessage() . ' at ' . $t->getFile() . ':' . $t->getLine());
    $resp = new Response(View::render('error', ['title' => 'Error', 'status' => 500,
        'message' => "Something went wrong. The error has been logged with reference {$ref}.",
        'nav' => '', 'admin' => null, 'csrf' => '', 'flash' => null]), 500);
}
$resp->send();
