<?php
// SPDX-License-Identifier: Apache-2.0

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\Protocol;
use PHPUnit\Framework\TestCase;

/**
 * Runs the PHP verifier against the published protocol conformance vectors,
 * so that it and the Go reference implementation give the same answers.
 */
final class ConformanceTest extends TestCase
{
    public function testEveryVector(): void
    {
        $suite = json_decode((string) file_get_contents(__DIR__ . '/../../core/conformance/vectors.json'), true, 64, JSON_THROW_ON_ERROR);
        $p = new Protocol($suite['roots']);
        $this->assertGreaterThanOrEqual(25, count($suite['vectors']));
        foreach ($suite['vectors'] as $v) {
            $now = Protocol::time($v['now']);
            try {
                match ($v['kind']) {
                    'manifest' => $p->verifyManifest($v['input'], $v['tenant'], $v['system_id'], (int) ($v['last_generation'] ?? 0), $now),
                    'keycert' => $p->verifyKeyCert($v['input'], $v['purpose'], $v['tenant'], $now),
                    'trust' => $p->verifyTrustStatement($v['input'], $now),
                };
                $outcome = 'accept';
            } catch (\DomainException $e) {
                $outcome = 'reject';
            }
            $this->assertSame($v['expect'], $outcome, $v['name'] . ': ' . $v['why']);
        }
    }
}
