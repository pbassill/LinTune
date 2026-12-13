<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\HttpError;
use LinTune\Domain\AppConfig;
use PHPUnit\Framework\TestCase;

final class AppConfigTest extends TestCase
{
    public function testItemsAreCheckedAsTheSigningServiceWill(): void
    {
        $ok = AppConfig::checkItems('php', [
            ['target' => 'cli-ini', 'kind' => 'set', 'key' => ['PHP', 'expose_php'], 'value' => 'Off'],
            ['target' => 'fpm-conf', 'kind' => 'template', 'name' => '99-lintune-s.ini', 'content' => "x={{secret.pw}}\r\n{{#var.hosts}}{{.}}{{/var.hosts}}"],
        ]);
        $this->assertSame("x={{secret.pw}}\n{{#var.hosts}}{{.}}{{/var.hosts}}", $ok[1]['content'], 'line endings are made plain');
        $bad = [
            'an unknown target' => ['apache2', ['target' => 'modules', 'kind' => 'file', 'name' => 'lintune-x.conf', 'content' => '']],
            'a path in the name' => ['apache2', ['target' => 'conf', 'kind' => 'file', 'name' => '../../sudoers.d/x', 'content' => '']],
            'a file not LinTune\'s' => ['apache2', ['target' => 'conf', 'kind' => 'file', 'name' => 'security.conf', 'content' => '']],
            'a secret where not allowed' => ['apache2', ['target' => 'conf', 'kind' => 'template', 'name' => 'lintune-x.conf', 'content' => '{{secret.pw}}']],
            'keys in a directory' => ['apache2', ['target' => 'conf', 'kind' => 'set', 'key' => ['a'], 'value' => 'b']],
            'a deep INI key' => ['php', ['target' => 'cli-ini', 'kind' => 'set', 'key' => ['a', 'b', 'c'], 'value' => 'd']],
            'a multi-line INI value' => ['php', ['target' => 'cli-ini', 'kind' => 'set', 'key' => ['a', 'b'], 'value' => "x\ny"]],
            'a partial' => ['apache2', ['target' => 'conf', 'kind' => 'template', 'name' => 'lintune-x.conf', 'content' => '{{> x}}']],
            'an unclosed section' => ['apache2', ['target' => 'conf', 'kind' => 'template', 'name' => 'lintune-x.conf', 'content' => '{{#var.a}}']],
            'a bare name outside a section' => ['apache2', ['target' => 'conf', 'kind' => 'template', 'name' => 'lintune-x.conf', 'content' => '{{name}}']],
            'an unknown fact' => ['apache2', ['target' => 'conf', 'kind' => 'template', 'name' => 'lintune-x.conf', 'content' => '{{fact.serial}}']],
            'a policy file not JSON' => ['chromium', ['target' => 'managed', 'kind' => 'file', 'name' => 'lintune-x.json', 'content' => '{']],
            'an attribute alone' => ['wazuh-agent', ['target' => 'ossec', 'kind' => 'set', 'key' => ['@a'], 'value' => 'x']],
            'TOML with nothing' => ['containerd', ['target' => 'config', 'kind' => 'set', 'key' => ['a'], 'value' => null]],
        ];
        foreach ($bad as $why => [$app, $item]) {
            try {
                AppConfig::checkItems($app, [$item]);
                $this->fail("accepted {$why}");
            } catch (HttpError $e) {
                $this->assertStringStartsWith('Item 1:', $e->getMessage(), $why);
            }
        }
        $this->expectException(HttpError::class);
        AppConfig::checkItems('docker', [['target' => 'daemon', 'kind' => 'file', 'content' => '{}'], ['target' => 'daemon', 'kind' => 'set', 'key' => ['a'], 'value' => 1]]);
    }

    public function testTheFormIsRead(): void
    {
        $items = AppConfig::itemsFrom('docker', ['item' => [
            1 => ['target' => 'daemon', 'kind' => 'set', 'key' => 'log-opts / max-size', 'value' => '"10m"'],
            2 => ['target' => 'daemon', 'kind' => 'set', 'key' => 'live-restore', 'value' => 'true'],
            3 => ['target' => 'daemon', 'kind' => 'set', 'key' => 'dns', 'value' => 'not json'],
            4 => ['target' => 'daemon', 'kind' => 'set', 'key' => 'debug', 'remove' => '1'],
            5 => ['target' => 'daemon', 'kind' => 'set', 'key' => 'gone', 'value' => '1', 'delete' => '1'],
            6 => ['target' => 'daemon', 'kind' => 'set', 'key' => '', 'value' => ''],
        ]]);
        $this->assertSame([['target' => 'daemon', 'kind' => 'set', 'key' => ['log-opts', 'max-size'], 'value' => '10m'],
            ['target' => 'daemon', 'kind' => 'set', 'key' => ['live-restore'], 'value' => true],
            ['target' => 'daemon', 'kind' => 'set', 'key' => ['dns'], 'value' => 'not json'],
            ['target' => 'daemon', 'kind' => 'set', 'key' => ['debug'], 'remove' => true]], $items);
        $ini = AppConfig::itemsFrom('php', ['item' => [1 => ['target' => 'cli-ini', 'kind' => 'set', 'key' => 'PHP / memory_limit', 'value' => '256']]]);
        $this->assertSame('256', $ini[0]['value'], 'an INI value stays text');
        $file = AppConfig::itemsFrom('apache2', ['item' => [1 => ['target' => 'conf', 'kind' => 'file', 'key' => 'lintune-a.conf', 'name' => '', 'content' => 'x']]]);
        $this->assertSame('lintune-a.conf', $file[0]['name'], 'the one field carries a file name');
        $this->assertSame(['a/b', 'c~'], AppConfig::parseKey('a~1b / c~0'));
        $this->assertSame('a~1b / c~0', AppConfig::keyText(['a/b', 'c~']));
    }

    public function testVariables(): void
    {
        $this->assertSame(['10.0.0.1', '10.0.0.2'], AppConfig::parseValue('lines', "10.0.0.1\r\n\n10.0.0.2\n"));
        $this->assertSame([['name' => 'a', 'port' => 1]], AppConfig::parseValue('json', '[{"name":"a","port":1}]'));
        $this->assertSame(8443, AppConfig::parseValue('number', '8443'));
        $this->assertTrue(AppConfig::parseValue('bool', 'on'));
        $this->assertSame("a\nb\n", AppConfig::parseValue('block', "a\r\nb"));
        foreach ([['text', "a\nb"], ['json', '{"a":1}'], ['json', '[{"A":"x"}]'], ['json', '[["x"]]'], ['number', 'x']] as [$type, $raw]) {
            try {
                AppConfig::parseValue($type, $raw);
                $this->fail("accepted {$type} {$raw}");
            } catch (HttpError) {
            }
        }
    }

    private function tenant(): array
    {
        $profile = fn(string $name, string $app, array $items) => ['name' => $name, 'app' => $app, 'items' => $items];
        return [
            'profiles' => [
                'base' => $profile('Base', 'php', [['target' => 'cli-ini', 'kind' => 'set', 'key' => ['PHP', 'expose_php'], 'value' => 'Off'],
                    ['target' => 'apache2-conf', 'kind' => 'template', 'name' => '99-lintune-sessions.ini', 'content' => "save_path={{var.cache}}?auth={{secret.cache_pw}}\n"]]),
                'web' => $profile('Web servers', 'php', [['target' => 'cli-ini', 'kind' => 'set', 'key' => ['PHP', 'expose_php'], 'value' => 'On']]),
                'ssh' => $profile('SSH', 'openssh-client', [['target' => 'config', 'kind' => 'template', 'name' => 'lintune-a.conf', 'content' => "# {{fact.hostname}}\n"]]),
            ],
            'assignments' => [
                ['id' => 'a1', 'profile_id' => 'base', 'target_type' => 'tenant', 'target_id' => null, 'mode' => 'enforce', 'exclusion_ids' => []],
                ['id' => 'a2', 'profile_id' => 'web', 'target_type' => 'group', 'target_id' => 'g-web', 'mode' => 'audit', 'exclusion_ids' => []],
                ['id' => 'a3', 'profile_id' => 'ssh', 'target_type' => 'group', 'target_id' => 'g-web', 'mode' => 'enforce', 'exclusion_ids' => ['g-kiosk']],
            ],
            'priority' => ['g-web' => 2],
            'variables' => [
                ['id' => 'v1', 'scope_type' => 'tenant', 'scope_id' => '', 'name' => 'cache', 'kind' => 'value', 'value' => 'tcp://cache-a:6379', 'sealed' => null, 'version' => 1],
                ['id' => 'v2', 'scope_type' => 'group', 'scope_id' => 'g-web', 'name' => 'cache', 'kind' => 'value', 'value' => 'tcp://cache-b:6379', 'sealed' => null, 'version' => 1],
                ['id' => 'v3', 'scope_type' => 'system', 'scope_id' => 's1', 'name' => 'cache', 'kind' => 'value', 'value' => 'tcp://cache-c:6379', 'sealed' => null, 'version' => 1],
                ['id' => 'v4', 'scope_type' => 'tenant', 'scope_id' => '', 'name' => 'cache_pw', 'kind' => 'secret', 'value' => null, 'sealed' => 'c2VhbGVk', 'version' => 3],
                ['id' => 'v5', 'scope_type' => 'tenant', 'scope_id' => '', 'name' => 'unused', 'kind' => 'value', 'value' => 'x', 'sealed' => null, 'version' => 1],
            ],
        ];
    }

    public function testResolutionAndTheResource(): void
    {
        $t = $this->tenant();
        $r = AppConfig::resolve($t, 's2', ['g-web']);
        $slot = $r['php']["cli-ini\0" . json_encode(['PHP', 'expose_php'])];
        $this->assertSame('Web servers', $slot['winner']['profile'], 'a group outranks every system');
        $this->assertTrue($slot['others'][0]['conflict']);
        $this->assertArrayNotHasKey('openssh-client', AppConfig::resolve($t, 's3', ['g-web', 'g-kiosk']), 'an exclusion keeps the profile off');

        $vars = AppConfig::resolveVariables($t, 's1', ['g-web']);
        $this->assertSame('tcp://cache-c:6379', $vars['value.cache']['value'], 'a system outranks its group');
        $this->assertSame('tcp://cache-b:6379', AppConfig::resolveVariables($t, 's2', ['g-web'])['value.cache']['value']);

        $key = base64_encode(str_repeat("\x02", 32));
        $asked = [];
        $seal = function (array $secrets) use (&$asked) {
            $asked = $secrets;
            return array_map(fn($v) => 'for-the-system-' . $v['version'], $secrets);
        };
        $facts = AppConfig::facts(['id' => 's2', 'hostname' => 'web2.example.org', 'class' => 'server', 'os_version' => '24.04'], 'acme',
            ['interfaces' => [['up' => true, 'addresses' => ['fe80::1/64', '10.1.2.3/24', '2001:db8::5/64']]]]);
        $this->assertSame(['hostname' => 'web2.example.org', 'system_id' => 's2', 'tenant' => 'acme', 'class' => 'server', 'os_release' => '24.04',
            'fqdn' => 'web2.example.org', 'address' => '10.1.2.3', 'address6' => '2001:db8::5'], $facts);
        $res = AppConfig::build($t, ['id' => 's2', 'secrets_key' => $key], ['g-web'], $facts, $seal);
        $this->assertSame(['openssh-client', 'php'], array_column($res, 'id'));
        $php = $res[1]['spec'];
        $this->assertSame(['cache' => 'tcp://cache-b:6379'], $php['vars'], 'only what the items use is sent');
        $this->assertSame(['cache_pw' => 'for-the-system-3'], $php['secrets']);
        $this->assertSame($key, $php['secrets_key']);
        $this->assertSame(['cache_pw'], array_keys($asked));
        $this->assertArrayNotHasKey('facts', $php, 'facts go only where they are used');
        $this->assertSame($facts, $res[0]['spec']['facts']);
        $this->assertSame('audit', $php['items'][1]['mode']);

        $noKey = AppConfig::build($t, ['id' => 's2', 'secrets_key' => null], ['g-web'], $facts, $seal);
        $this->assertArrayNotHasKey('secrets', $noKey[1]['spec'], 'nothing is sealed until the system has given its key');
    }
}
