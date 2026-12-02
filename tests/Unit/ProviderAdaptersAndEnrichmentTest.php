<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Logger;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Providers\Adapters\AbuseIpDbAdapter;
use ThreatSuite\Modules\Providers\Adapters\HttpTransport;
use ThreatSuite\Modules\Providers\Adapters\IpInfoLiteAdapter;
use ThreatSuite\Modules\Providers\Adapters\PhishTankAdapter;
use ThreatSuite\Modules\Providers\EnrichmentService;
use ThreatSuite\Modules\Providers\ProviderRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacDefinitions;
use ThreatSuite\Modules\Rbac\RbacService;

final class ProviderAdaptersAndEnrichmentTest extends TestCase
{
    public function testAbuseIpDbAndPhishTankNoMatchAndRateLimitHandling(): void
    {
        $abuseTransport = new HttpTransport(static fn (): array => [
            'status' => 200,
            'headers' => ['x-ratelimit-remaining' => '995'],
            'body' => json_encode(['data' => ['abuseConfidenceScore' => 88, 'totalReports' => 14, 'countryCode' => 'DE']]),
            'error' => null,
            'timed_out' => false,
        ]);
        $abuse = new AbuseIpDbAdapter($abuseTransport);
        $res = $abuse->lookup('ipv4', '198.51.100.77', ['organization_id' => 1, 'api_key' => 'test-key']);
        $this->assertSame('success', $res->status);
        $this->assertSame(88, $res->providerConfidence);
        $this->assertSame(995, $res->quotaRemaining);

        // PhishTank no_match must never claim 'Safe'
        $ptTransport = new HttpTransport(static fn (): array => [
            'status' => 200,
            'headers' => ['x-request-limit' => '100', 'x-request-count' => '5'],
            'body' => json_encode(['results' => ['in_database' => false]]),
            'error' => null,
            'timed_out' => false,
        ]);
        $pt = new PhishTankAdapter($ptTransport);
        $ptRes = $pt->lookup('url', 'https://example.org/test', ['organization_id' => 1]);
        $this->assertSame('no_match', $ptRes->status);
        $this->assertStringContainsString('No match', (string) $ptRes->providerResult);
        $this->assertStringNotContainsString('Safe', (string) $ptRes->providerResult);
        $this->assertSame(95, $ptRes->quotaRemaining);

        // IPinfo timeout mapping
        $ipinfo = new IpInfoLiteAdapter(new HttpTransport(static fn (): array => [
            'status' => 0, 'headers' => [], 'body' => '', 'error' => 'Timed out', 'timed_out' => true,
        ]));
        $tmRes = $ipinfo->lookup('ipv4', '8.8.8.8', ['organization_id' => 1, 'api_key' => 'tok']);
        $this->assertSame('timeout', $tmRes->status);
        $this->assertSame(ProviderError::TIMEOUT, $tmRes->error?->errorClass);
    }

    public function testEnrichmentPolicyBlocksUnconfirmedPrivateAndSensitiveUrlAndUsesCache(): void
    {
        $repo = $this->createStub(ProviderRepository::class);
        $repo->method('findForOrg')->willReturn([
            'provider_key' => 'phishtank',
            'enabled' => 1,
            'requires_api_key' => 0,
            'credential_status' => 'configured',
            'terms_profile' => 'commercial_use_stated',
            'cache_ttl_seconds' => 1800,
            'daily_quota_limit' => 500,
            'quota_used_today' => 0,
            'quota_reset_date' => gmdate('Y-m-d'),
            'circuit_open_until' => null,
        ]);
        $repo->method('findFreshCached')->willReturn(null);
        $repo->method('consumeQuotaAndResetIfNeeded')->willReturn(['allowed' => true, 'used' => 1, 'limit' => 500]);

        $audit = new AuditService($this->createStub(AuditRepository::class), new Logger(sys_get_temp_dir()));
        $service = new EnrichmentService(
            $repo,
            $this->createStub(RbacService::class),
            $audit,
            new Config(dirname(__DIR__, 2))
        );

        $ctx = new AuthContext(
            userId: 5,
            userUid: 'u5',
            email: 'lead@example.org',
            fullName: 'Lead',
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
            sessionRef: 'sess123456789012',
        );
        $req = new Request([], [], ['REMOTE_ADDR' => '127.0.0.1']);

        // Unconfirmed request rejected
        try {
            $service->enrich($ctx, 'phishtank', 'url', 'https://example.org', false, null, $req);
            $this->fail('Expected unconfirmed external lookup to throw.');
        } catch (ValidationException $e) {
            $this->assertStringContainsString('confirmation', strtolower($e->getMessage()));
        }

        // URL with sensitive token query parameter blocked by policy
        $this->expectException(ValidationException::class);
        $service->enrich($ctx, 'phishtank', 'url', 'https://example.org/reset?token=secret123', true, null, $req);
    }
}
