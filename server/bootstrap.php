<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Loads the LinTune server code. The code base is small and has no runtime
// dependencies, so every source file is loaded at start rather than through
// an autoloader.

declare(strict_types=1);

(static function (): void {
    $files = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(__DIR__ . '/src', FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        if ($f->getExtension() === 'php') {
            $files[] = $f->getPathname();
        }
    }
    // Traits first, as a class that uses one needs it already loaded.
    usort($files, fn($a, $b) => [!str_ends_with($a, 'Pages.php'), $a] <=> [!str_ends_with($b, 'Pages.php'), $b]);
    foreach ($files as $file) {
        require_once $file;
    }
})();

/** Escapes a value for HTML output. */
function e(mixed $v): string
{
    return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
}
