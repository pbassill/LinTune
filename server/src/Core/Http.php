<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/** An incoming request. */
final class Request
{
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly array $query,
        public readonly array $post,
        public readonly array $cookies,
        public readonly array $server,
        public readonly string $body,
    ) {
    }

    public static function fromGlobals(): self
    {
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
        $body = '';
        if (in_array($_SERVER['REQUEST_METHOD'] ?? 'GET', ['POST', 'PUT', 'PATCH'], true)) {
            $body = (string) file_get_contents('php://input', false, null, 0, 16 * 1024 * 1024 + 1);
        }
        return new self(strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET'), rawurldecode($path), $_GET, $_POST, $_COOKIE, $_SERVER, $body);
    }

    public function input(string $key, string $default = ''): string
    {
        $v = $this->post[$key] ?? $default;
        return is_string($v) ? trim($v) : $default;
    }

    public function q(string $key, string $default = ''): string
    {
        $v = $this->query[$key] ?? $default;
        return is_string($v) ? $v : $default;
    }

    /** Decodes a JSON body; throws HttpError(400) if it is not an object. */
    public function json(): array
    {
        if (strlen($this->body) > 16 * 1024 * 1024) {
            throw new HttpError(413, 'request too large');
        }
        try {
            $v = json_decode($this->body, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new HttpError(400, 'request body is not valid JSON');
        }
        if (!is_array($v)) {
            throw new HttpError(400, 'request body must be a JSON object');
        }
        return $v;
    }

    public function ip(): string
    {
        $remote = (string) ($this->server['REMOTE_ADDR'] ?? '');
        $trusted = (array) Config::get('trusted_proxies', []);
        if (in_array($remote, $trusted, true) && !empty($this->server['HTTP_X_FORWARDED_FOR'])) {
            $parts = array_map('trim', explode(',', (string) $this->server['HTTP_X_FORWARDED_FOR']));
            $candidate = end($parts);
            if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                return $candidate;
            }
        }
        return $remote;
    }

    public function userAgent(): string
    {
        return substr((string) ($this->server['HTTP_USER_AGENT'] ?? ''), 0, 512);
    }
}

/** An outgoing response. */
final class Response
{
    public array $headers = [];

    public function __construct(public string $body = '', public int $status = 200, array $headers = [])
    {
        $this->headers = $headers + ['Content-Type' => 'text/html; charset=utf-8'];
    }

    public static function json(mixed $data, int $status = 200): self
    {
        return new self(Util::json($data), $status, ['Content-Type' => 'application/json']);
    }

    public static function redirect(string $to): self
    {
        return new self('', 303, ['Location' => $to]);
    }

    public function send(bool $html = true): void
    {
        http_response_code($this->status);
        $security = [
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy'        => 'no-referrer',
            'Cache-Control'          => 'no-store',
            'Cross-Origin-Opener-Policy' => 'same-origin',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            'Permissions-Policy'     => 'camera=(), microphone=(), geolocation=(), usb=(), payment=()',
        ];
        if ($html) {
            $security['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
            $security['X-Frame-Options'] = 'DENY';
        }
        foreach ($security + $this->headers as $k => $v) {
            header($k . ': ' . $v);
        }
        echo $this->body;
    }
}

/** An error that maps to an HTTP status. */
final class HttpError extends \RuntimeException
{
    public function __construct(public readonly int $status, string $message)
    {
        parent::__construct($message);
    }
}

/** A small router: exact segments and {name} placeholders. */
final class Router
{
    private array $routes = [];

    public function add(string $method, string $pattern, callable $handler): void
    {
        $regex = '#^' . preg_replace('#\{([a-z_]+)\}#', '(?P<$1>[^/]+)', $pattern) . '$#';
        $this->routes[] = [$method, $regex, $handler];
    }

    public function dispatch(Request $req): Response
    {
        $allowed = false;
        foreach ($this->routes as [$method, $regex, $handler]) {
            if (preg_match($regex, $req->path, $m)) {
                if ($method !== $req->method) {
                    $allowed = true;
                    continue;
                }
                $params = array_filter($m, 'is_string', ARRAY_FILTER_USE_KEY);
                return $handler($req, $params);
            }
        }
        throw new HttpError($allowed ? 405 : 404, $allowed ? 'method not allowed' : 'not found');
    }
}
