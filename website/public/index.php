<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The only script the web server runs; everything else is outside the
// document root.

declare(strict_types=1);

require dirname(__DIR__) . '/src/Site.php';

use LinTuneSite\Site;

ini_set('display_errors', '0');
// Forms here are small; a larger body is refused before it is read, whatever
// the server's own limit.
if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 16384) {
    http_response_code(413);
    exit;
}
$path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/';
$method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');

try {
    switch (true) {
        case $path === '/' && $method === 'GET':
            Site::render('home', ['token' => Site::formToken()]);
            break;

        case $path === '/join' && $method === 'POST':
            Site::prune();
            $post = $_POST;
            $email = Site::normaliseEmail((string) ($post['email'] ?? ''));
            $interest = (string) ($post['interest'] ?? '');
            $error = match (true) {
                // A field hidden from people; only a script fills it in.
                ($post['website'] ?? '') !== '' || !Site::checkForm($post) => 'The form had expired. Please try again.',
                $email === null => 'Enter an email address, such as name@example.org.',
                !isset(Site::INTERESTS[$interest]) => 'Choose how you would like to run LinTune.',
                ($post['consent'] ?? '') !== 'yes' => 'Tick the box to agree to hear from us about the release.',
                default => null,
            };
            if ($error === null && (!Site::within('addr|' . Site::clientAddress(), 5, 3600) || !Site::within('mail|' . $email, 3, 86400))) {
                Site::render('home', ['token' => Site::formToken(), 'error' => 'Too many requests from here. Please try again in an hour.', 'old' => $post], 429);
                break;
            }
            if ($error !== null) {
                Site::render('home', ['token' => Site::formToken(), 'error' => $error, 'old' => $post], 400);
                break;
            }
            Site::subscribe($email, $interest);
            Site::redirect('/joined');
            break;

        case $path === '/joined' && $method === 'GET':
            Site::render('message', ['title' => 'Check your inbox – LinTune', 'heading' => 'Check your inbox',
                'text' => 'If that address is not already on the list, we have sent it a link to confirm. The link works for seven days. Until it is followed, we will not write to you again.']);
            break;

        case $path === '/confirm' && $method === 'GET':
            Site::render('message', ['title' => 'Confirm – LinTune', 'heading' => 'Confirm your address',
                'text' => 'Confirm that you would like to hear when LinTune is released.',
                'action' => '/confirm', 'hidden' => ['t' => (string) ($_GET['t'] ?? '')], 'button' => 'Confirm my address']);
            break;

        case $path === '/confirm' && $method === 'POST':
            // The token in the link authorises the change; a page fetched by a mail scanner changes nothing.
            if (Site::confirm((string) ($_POST['t'] ?? ''))) {
                Site::render('message', ['title' => 'Confirmed – LinTune', 'heading' => 'You are on the list',
                    'text' => 'We will write when LinTune is ready to install and when LinTune Cloud opens. Every message has a link to leave.']);
            } else {
                Site::render('message', ['title' => 'Link expired – LinTune', 'heading' => 'This link has expired or was already used',
                    'text' => 'Links to confirm last seven days. Join again from the home page and we will send a new one.'], 410);
            }
            break;

        case $path === '/leave' && $method === 'GET':
            $id = Site::leaveId((string) ($_GET['t'] ?? ''));
            if ($id === null) {
                Site::render('message', ['title' => 'Unknown link – LinTune', 'heading' => 'This link is not recognised',
                    'text' => 'Use the link from the most recent message we sent you, or write to us at the address on the privacy page.'], 404);
                break;
            }
            Site::render('message', ['title' => 'Leave the list – LinTune', 'heading' => 'Leave the mailing list',
                'text' => 'Your address will be deleted, and we will not write to you again.',
                'action' => '/leave', 'hidden' => ['t' => (string) $_GET['t']], 'button' => 'Leave the list']);
            break;

        case $path === '/leave' && $method === 'POST':
            // Mail programs that offer one-click unsubscribe post here with the token in the address.
            $id = Site::leaveId((string) ($_POST['t'] ?? $_GET['t'] ?? ''));
            if ($id === null) {
                Site::render('message', ['title' => 'Unknown link – LinTune', 'heading' => 'This link is not recognised',
                    'text' => 'Use the link from the most recent message we sent you.'], 404);
                break;
            }
            Site::leave($id);
            Site::render('message', ['title' => 'You have left – LinTune', 'heading' => 'You have left the list',
                'text' => 'Your address has been deleted. You can join again at any time from the home page.']);
            break;

        case $path === '/privacy' && $method === 'GET':
            Site::render('privacy', ['title' => 'Privacy – LinTune']);
            break;

        default:
            Site::render('message', ['title' => 'Not found – LinTune', 'heading' => 'There is no page here',
                'text' => 'The page may have moved. The home page has everything about LinTune.'], 404);
    }
} catch (\Throwable $e) {
    error_log('lintune-website: ' . $e->getMessage());
    if (!headers_sent()) {
        Site::render('message', ['title' => 'Something went wrong – LinTune', 'heading' => 'Something went wrong on our side',
            'text' => 'Nothing you did caused this. Please try again in a few minutes.'], 500);
    }
}
