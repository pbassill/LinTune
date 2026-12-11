<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/** Renders PHP templates. Every value is escaped with e() at the point of output. */
final class View
{
    /** Which set of templates: the console's or the portal's. */
    public static string $area = 'console';

    public static function render(string $template, array $vars = [], ?string $layout = 'layout'): string
    {
        $dir = __DIR__ . '/../../templates/' . (self::$area === 'portal' ? 'portal' : 'console') . '/';
        $body = self::capture($dir . $template . '.php', $vars);
        if ($layout === null) {
            return $body;
        }
        return self::capture($dir . $layout . '.php', $vars + ['content' => $body]);
    }

    private static function capture(string $file, array $vars): string
    {
        if (!is_file($file)) {
            throw new \RuntimeException('missing template ' . basename($file));
        }
        extract($vars, EXTR_SKIP);
        ob_start();
        try {
            require $file;
        } catch (\Throwable $t) {
            ob_end_clean();
            throw $t;
        }
        return (string) ob_get_clean();
    }
}
