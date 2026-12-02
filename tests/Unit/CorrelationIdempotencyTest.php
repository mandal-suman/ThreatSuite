<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\MigrationRunner;
use ThreatSuite\Modules\Correlations\CorrelationRepository;

final class CorrelationIdempotencyTest extends TestCase
{
    public function testCorrelationKeyIsIdempotentAndTenantScoped(): void
    {
        $k1 = CorrelationRepository::buildCorrelationKey(1, 10, 5, 'envelopex', 'domain', 'evil.example', 'ioc_vault', 22, null);
        $k2 = CorrelationRepository::buildCorrelationKey(1, 10, 5, 'envelopex', 'domain', 'evil.example', 'ioc_vault', 22, null);
        $kOtherOrg = CorrelationRepository::buildCorrelationKey(2, 10, 5, 'envelopex', 'domain', 'evil.example', 'ioc_vault', 22, null);

        $this->assertSame($k1, $k2);
        $this->assertNotSame($k1, $kOtherOrg);
        $this->assertSame(64, strlen($k1));
    }

    public function testAllSqlMigrationsSplitCleanly(): void
    {
        $runner = new MigrationRunner($this->createStub(Database::class), dirname(__DIR__, 2) . '/database/migrations');
        $files = glob(dirname(__DIR__, 2) . '/database/migrations/*.sql') ?: [];
        $this->assertCount(12, $files);
        foreach ($files as $file) {
            $sql = file_get_contents($file);
            $this->assertIsString($sql);
            $this->assertNotEmpty($runner->splitStatements($sql), basename($file));
        }
    }
}
