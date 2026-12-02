<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Integration;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\MigrationRunner;
use ThreatSuite\Modules\Rbac\RbacRepository;

final class MySqlFoundationTest extends TestCase
{
    public function testMigrationsAndSeedExecuteAgainstMysqlWhenConfigured(): void
    {
        $user = (string) ($_ENV['TEST_DB_USERNAME'] ?? getenv('TEST_DB_USERNAME') ?: '');
        $pass = (string) ($_ENV['TEST_DB_PASSWORD'] ?? getenv('TEST_DB_PASSWORD') ?: '');
        $dbName = (string) ($_ENV['TEST_DB_DATABASE'] ?? getenv('TEST_DB_DATABASE') ?: 'threatsuite_test');

        if ($user === '') {
            $this->markTestSkipped('MySQL integration test skipped: set TEST_DB_USERNAME / TEST_DB_PASSWORD in environment or .env to run against MariaDB/MySQL.');
        }

        $root = dirname(__DIR__, 2);
        $config = new Config($root);
        $db = new Database([
            'host' => (string) ($_ENV['TEST_DB_HOST'] ?? getenv('TEST_DB_HOST') ?: '127.0.0.1'),
            'port' => (int) ($_ENV['TEST_DB_PORT'] ?? getenv('TEST_DB_PORT') ?: 3306),
            'database' => $dbName,
            'username' => $user,
            'password' => $pass,
            'charset' => 'utf8mb4',
        ]);

        $runner = new MigrationRunner($db, $root . '/database/migrations');
        $runner->migrate();

        $rbac = new RbacRepository($db);
        $rbac->seedSystemPermissionsAndRoles();

        $roles = $db->fetchAll('SELECT role_key FROM roles WHERE is_system = 1');
        $roleKeys = array_column($roles, 'role_key');
        $this->assertContains('org_admin', $roleKeys);
        $this->assertContains('soc_lead', $roleKeys);
        $this->assertContains('analyst', $roleKeys);
        $this->assertContains('auditor', $roleKeys);
    }
}
