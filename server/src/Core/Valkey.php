<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/**
 * A minimal client for Valkey (Redis protocol), written here because the
 * compiled PHP extension is not in Ubuntu's main component. Valkey holds only
 * what can be rebuilt from MySQL, so every caller tolerates its absence: when
 * Valkey cannot be reached, methods return null and callers use the database.
 */
final class Valkey
{
    private static ?self $instance = null;
    /** @var resource|null */
    private $sock = null;
    private bool $failed = false;
    private string $prefix;

    private function __construct(private array $cfg)
    {
        $this->prefix = (string) ($cfg['prefix'] ?? 'lt:');
    }

    public static function instance(): self
    {
        return self::$instance ??= new self((array) Config::get('valkey', []));
    }

    private function connect(): bool
    {
        if ($this->sock !== null) {
            return true;
        }
        if ($this->failed) {
            return false;
        }
        $target = !empty($this->cfg['socket'])
            ? 'unix://' . $this->cfg['socket']
            : (!empty($this->cfg['host']) ? 'tcp://' . $this->cfg['host'] . ':' . (int) ($this->cfg['port'] ?? 6379) : '');
        if ($target === '') {
            $this->failed = true;
            return false;
        }
        $s = @stream_socket_client($target, $errno, $errstr, 0.5);
        if ($s === false) {
            $this->failed = true;
            return false;
        }
        stream_set_timeout($s, 1);
        $this->sock = $s;
        if (!empty($this->cfg['password'])) {
            $args = !empty($this->cfg['user']) ? ['AUTH', $this->cfg['user'], $this->cfg['password']] : ['AUTH', $this->cfg['password']];
            if ($this->raw($args) !== 'OK') {
                $this->close();
                $this->failed = true;
                return false;
            }
        }
        return true;
    }

    private function close(): void
    {
        if ($this->sock !== null) {
            fclose($this->sock);
        }
        $this->sock = null;
    }

    private function raw(array $args): mixed
    {
        $cmd = '*' . count($args) . "\r\n";
        foreach ($args as $a) {
            $a = (string) $a;
            $cmd .= '$' . strlen($a) . "\r\n" . $a . "\r\n";
        }
        if (@fwrite($this->sock, $cmd) === false) {
            throw new \RuntimeException('write');
        }
        return $this->read();
    }

    private function read(): mixed
    {
        $line = fgets($this->sock);
        if ($line === false) {
            throw new \RuntimeException('read');
        }
        $type = $line[0];
        $body = substr($line, 1, -2);
        switch ($type) {
            case '+':
                return $body;
            case '-':
                throw new \RuntimeException('valkey: ' . $body);
            case ':':
                return (int) $body;
            case '$':
                $len = (int) $body;
                if ($len < 0) {
                    return null;
                }
                $data = '';
                while (strlen($data) < $len + 2) {
                    $chunk = fread($this->sock, $len + 2 - strlen($data));
                    if ($chunk === false || $chunk === '') {
                        throw new \RuntimeException('read');
                    }
                    $data .= $chunk;
                }
                return substr($data, 0, $len);
            case '*':
                $n = (int) $body;
                if ($n < 0) {
                    return null;
                }
                $out = [];
                for ($i = 0; $i < $n; $i++) {
                    $out[] = $this->read();
                }
                return $out;
        }
        throw new \RuntimeException('valkey: unexpected reply');
    }

    /** Runs a command, returning null if Valkey is unavailable. */
    public function cmd(string ...$args): mixed
    {
        if (!$this->connect()) {
            return null;
        }
        try {
            return $this->raw($args);
        } catch (\RuntimeException) {
            $this->close();
            $this->failed = true;
            return null;
        }
    }

    public function key(string $k): string
    {
        return $this->prefix . $k;
    }

    public function get(string $k): ?string
    {
        $v = $this->cmd('GET', $this->key($k));
        return is_string($v) ? $v : null;
    }

    public function setex(string $k, int $ttl, string $v): void
    {
        $this->cmd('SET', $this->key($k), $v, 'EX', (string) $ttl);
    }

    public function del(string $k): void
    {
        $this->cmd('DEL', $this->key($k));
    }

    /** Increments a counter with an expiry; returns null without Valkey. */
    public function hit(string $k, int $window): ?int
    {
        $n = $this->cmd('INCR', $this->key($k));
        if (!is_int($n)) {
            return null;
        }
        if ($n === 1) {
            $this->cmd('EXPIRE', $this->key($k), (string) $window);
        }
        return $n;
    }

    public function available(): bool
    {
        return $this->cmd('PING') === 'PONG';
    }
}
