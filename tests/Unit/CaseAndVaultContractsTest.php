<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Contracts\IocSightingDto;
use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ParserResult;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Core\CsrfProtection;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\AuthorizationException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Logger;
use ThreatSuite\Core\MigrationRunner;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacDefinitions;
use ThreatSuite\Modules\Rbac\RbacRepository;
use ThreatSuite\Modules\Rbac\RbacService;

final class CaseAndVaultContractsTest extends TestCase
{
    public function testClosingCaseRequiresSummary(): void
    {
        $caseRepo = $this->createStub(CaseRepository::class);
        $caseRepo->method('findByIdForOrg')->willReturn([
            'id' => 12,
            'organization_id' => 1,
            'case_key' => 'TS-2026-0012',
            'status' => 'investigating',
            'access_policy' => 'organization',
            'lead_analyst_id' => 7,
            'created_by' => 7,
        ]);

        $db = $this->createStub(Database::class);
        $audit = new AuditService($this->createStub(AuditRepository::class), new Logger(sys_get_temp_dir()));
        $rbac = new RbacService($this->createStub(RbacRepository::class), $audit, $db);
        $service = new CaseService($caseRepo, $this->createStub(UserRepository::class), $rbac, $audit);

        $ctx = new AuthContext(
            userId: 7,
            userUid: 'u-7',
            email: 'lead@example.org',
            fullName: 'SOC Lead',
            isPlatformOwner: false,
            organizationId: 1,
            organizationName: 'Acme',
            organizationSlug: 'acme',
            organizationTimezone: 'UTC',
            organizationStatus: 'active',
            membershipId: 1,
            roleKeys: ['soc_lead'],
            roleNames: ['SOC Lead'],
            permissions: RbacDefinitions::systemRoles()['soc_lead']['permissions'],
            sessionRef: 'sess123456789012'
        );

        $this->expectException(ValidationException::class);
        $service->changeStatus($ctx, 12, 'closed', 'too short', new Request([], [], ['REMOTE_ADDR' => '127.0.0.1']));
    }

    public function testCsrfVerificationRejectsMissingOrInvalidToken(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            ini_set('session.use_cookies', '0');
            ini_set('session.use_only_cookies', '0');
            session_cache_limiter('');
            session_save_path(sys_get_temp_dir());
            @session_start();
        }
        $csrf = new CsrfProtection();
        $validToken = $csrf->token();
        $this->assertSame(64, strlen($validToken));

        $validReq = new Request([], ['_csrf_token' => $validToken], ['REQUEST_METHOD' => 'POST']);
        $csrf->verifyRequest($validReq);

        $invalidReq = new Request([], ['_csrf_token' => 'wrong-token'], ['REQUEST_METHOD' => 'POST']);
        $this->expectException(AuthorizationException::class);
        $csrf->verifyRequest($invalidReq);
    }

    public function testSharedContractsAndMigrations(): void
    {
        $sighting = new IocSightingDto(
            organizationId: 1,
            caseId: 12,
            artifactId: 3,
            sourceModule: 'envelopex',
            indicatorType: 'domain',
            originalValue: 'Phish.Example.COM.',
            normalizedValue: 'phish.example.com',
            fieldContext: 'From header domain',
            observedAtUtc: '2026-12-01 10:00:00'
        );
        $parserResult = new ParserResult('envelopex', '1.0.0', 'completed', ['headers' => []], [$sighting]);
        $err = new ProviderError(ProviderError::TIMEOUT, 'Provider timed out', '2026-12-01 10:00:00', true, 30);
        $enrich = new NormalizedEnrichmentResult(1, 'abuseipdb', 'ipv4', '203.0.113.5', 'check', 'timeout', error: $err);

        $this->assertSame('phish.example.com', $parserResult->sightings[0]->normalizedValue);
        $this->assertSame(ProviderError::TIMEOUT, $enrich->error?->errorClass);

        $runner = new MigrationRunner($this->createStub(Database::class), dirname(__DIR__, 2) . '/database/migrations');
        $files = glob(dirname(__DIR__, 2) . '/database/migrations/*.sql') ?: [];
        $this->assertCount(12, $files);
        foreach ($files as $file) {
            $sql = file_get_contents($file);
            $this->assertIsString($sql);
            $stmts = $runner->splitStatements($sql);
            $this->assertNotEmpty($stmts, 'Migration file produced no SQL statements: ' . basename($file));
        }
    }
}
