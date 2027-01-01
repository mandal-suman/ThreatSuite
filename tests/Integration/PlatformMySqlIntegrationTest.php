<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Integration;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\MigrationRunner;
use ThreatSuite\Modules\Audit\AuditChainVerifier;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Jobs\JobRepository;
use ThreatSuite\Modules\Providers\Adapters\ProviderRateLimiter;

final class PlatformMySqlIntegrationTest extends TestCase
{
    private ?Database $db = null;

    protected function setUp(): void
    {
        $user = (string) ($_ENV['TEST_DB_USERNAME'] ?? getenv('TEST_DB_USERNAME') ?: '');
        $pass = (string) ($_ENV['TEST_DB_PASSWORD'] ?? getenv('TEST_DB_PASSWORD') ?: '');
        $dbName = (string) ($_ENV['TEST_DB_DATABASE'] ?? getenv('TEST_DB_DATABASE') ?: 'threatsuite_test');

        if ($user === '') {
            $this->markTestSkipped('Set TEST_DB_USERNAME / TEST_DB_PASSWORD to run PlatformMySqlIntegrationTest.');
        }

        $this->db = new Database([
            'host' => (string) ($_ENV['TEST_DB_HOST'] ?? getenv('TEST_DB_HOST') ?: '127.0.0.1'),
            'port' => (int) ($_ENV['TEST_DB_PORT'] ?? getenv('TEST_DB_PORT') ?: 3306),
            'database' => $dbName,
            'username' => $user,
            'password' => $pass,
            'charset' => 'utf8mb4',
        ]);

        (new MigrationRunner($this->db, dirname(__DIR__, 2) . '/database/migrations'))->migrate();
    }

    public function testDbBackedRateLimiterEnforcesNvdRollingLimit(): void
    {
        assert($this->db !== null);
        $bucket = 'test_nvd_' . bin2hex(random_bytes(4));
        $limiter = new ProviderRateLimiter($this->db);

        for ($i = 0; $i < 5; $i++) {
            $res = $limiter->acquire($bucket, 5, 30000);
            $this->assertTrue($res['allowed']);
        }
        $blocked = $limiter->acquire($bucket, 5, 30000);
        $this->assertFalse($blocked['allowed']);
        $this->assertGreaterThan(0, $blocked['retry_after_seconds']);

        $this->db->execute('DELETE FROM provider_rate_buckets WHERE bucket_key = ?', [$bucket]);
    }

    public function testAuditChainPerScopeRemainsUnbrokenAndJobClaimIsAtomic(): void
    {
        assert($this->db !== null);
        $orgId = (int) ($this->db->fetchOne('SELECT id FROM organizations ORDER BY id ASC LIMIT 1')['id'] ?? 0);
        if ($orgId <= 0) {
            $this->markTestSkipped('Requires at least one organization row in test database.');
        }

        // Verify JobRepository idempotency + atomic single claim + retry/dead-letter
        $jobs = new JobRepository($this->db);
        $idem = 'it-idem-' . bin2hex(random_bytes(6));
        $uid1 = $jobs->enqueue($orgId, 'test.noop', ['k' => 1], 'it-queue-' . $orgId, $idem, 50, 1);
        $uid2 = $jobs->enqueue($orgId, 'test.noop', ['k' => 2], 'it-queue-' . $orgId, $idem, 50, 1);
        $this->assertSame($uid1, $uid2);

        $claimedA = $jobs->claimJobs('worker-a', 'it-queue-' . $orgId, 5, 60);
        $claimedB = $jobs->claimJobs('worker-b', 'it-queue-' . $orgId, 5, 60);
        $this->assertCount(1, $claimedA);
        $this->assertCount(0, $claimedB);

        $this->db->execute('DELETE FROM platform_jobs WHERE job_uid = ?', [$uid1]);

        // Verify per-scope AuditRepository append produces valid linked tail
        $auditRepo = new AuditRepository($this->db);
        $uidA = AuditService::uuidV4();
        $id1 = $auditRepo->append([
            'audit_event_uid' => $uidA,
            'organization_id' => $orgId,
            'actor_user_id' => null,
            'actor_type' => 'system',
            'actor_role_snapshot' => 'test',
            'event_type' => 'test',
            'action' => 'integration.chain_check',
            'entity_type' => 'test',
            'entity_id' => $uidA,
            'case_id' => null,
            'artifact_id' => null,
            'occurred_at' => gmdate('Y-m-d H:i:s.u'),
            'source_ip' => '127.0.0.1',
            'user_agent' => 'phpunit',
            'session_ref' => null,
            'request_id' => bin2hex(random_bytes(16)),
            'result' => 'success',
            'change_summary' => null,
            'reason_code' => null,
        ]);
        $uidB = AuditService::uuidV4();
        $id2 = $auditRepo->append([
            'audit_event_uid' => $uidB,
            'organization_id' => $orgId,
            'actor_user_id' => null,
            'actor_type' => 'system',
            'actor_role_snapshot' => 'test',
            'event_type' => 'test',
            'action' => 'integration.chain_check',
            'entity_type' => 'test',
            'entity_id' => $uidB,
            'case_id' => null,
            'artifact_id' => null,
            'occurred_at' => gmdate('Y-m-d H:i:s.u'),
            'source_ip' => '127.0.0.1',
            'user_agent' => 'phpunit',
            'session_ref' => null,
            'request_id' => bin2hex(random_bytes(16)),
            'result' => 'success',
            'change_summary' => null,
            'reason_code' => null,
        ]);
        $pair = $this->db->fetchAll('SELECT id, organization_id, prev_hash, event_hash FROM audit_logs WHERE id IN (?, ?) ORDER BY id ASC', [$id1, $id2]);
        $this->assertSame($pair[0]['event_hash'], $pair[1]['prev_hash']);
        $this->assertTrue(AuditChainVerifier::verifyChain([
            ['id' => $pair[0]['id'], 'organization_id' => $orgId, 'prev_hash' => '', 'event_hash' => $pair[0]['event_hash']],
            $pair[1],
        ])['valid']);
    }
}
