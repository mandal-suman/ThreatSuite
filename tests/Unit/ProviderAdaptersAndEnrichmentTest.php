<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Contracts\NormalizedEnrichmentResult;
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
use ThreatSuite\Modules\Providers\Adapters\MalwareBazaarAdapter;
use ThreatSuite\Modules\Providers\Adapters\PhishTankAdapter;
use ThreatSuite\Modules\Providers\Adapters\ThreatFoxAdapter;
use ThreatSuite\Modules\Providers\Adapters\UrlhausAdapter;
use ThreatSuite\Modules\Providers\EnrichmentService;
use ThreatSuite\Modules\Providers\ProviderRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacDefinitions;
use ThreatSuite\Modules\Rbac\RbacService;

final class ProviderAdaptersAndEnrichmentTest extends TestCase
{
    public function testDeprecatedAdaptersFailClosedWithZeroNetworkCalls(): void
    {
        $called = false;
        $trap = new HttpTransport(static function () use (&$called): array {
            $called = true;
            return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => null, 'timed_out' => false];
        });

        $adapters = [
            [new AbuseIpDbAdapter($trap), 'ipv4', '198.51.100.77'],
            [new UrlhausAdapter($trap), 'url', 'https://example.org/x'],
            [new ThreatFoxAdapter($trap), 'domain', 'example.org'],
            [new MalwareBazaarAdapter($trap), 'sha256', str_repeat('a', 64)],
        ];

        foreach ($adapters as [$adapter, $type, $val]) {
            $this->assertFalse($adapter->validateConfiguration(['api_key' => 'k']));
            $this->assertFalse($adapter->healthCheck(['api_key' => 'k']));
            $res = $adapter->lookup($type, $val, ['organization_id' => 1, 'api_key' => 'k']);
            $this->assertSame(NormalizedEnrichmentResult::STATUS_DISABLED, $res->status);
            $this->assertTrue($res->isHistorical);
            $this->assertSame(ProviderError::DISABLED_PROVIDER, $res->error?->errorClass);
            $this->assertStringContainsString('Historical', (string) $res->providerResult);
        }

        $this->assertFalse($called, 'Deprecated adapters must never invoke outbound HTTP transport.');
    }

    public function testPhishTankNoMatchAndRateLimitAndFragmentStrip(): void
    {
        $capturedBody = '';
        $capturedHeaders = [];
        $ptTransport = new HttpTransport(static function (string $m, string $u, array $h, ?string $b) use (&$capturedBody, &$capturedHeaders): array {
            $capturedBody = (string) $b;
            $capturedHeaders = $h;
            return [
                'status' => 200,
                'headers' => ['x-request-limit' => '100', 'x-request-count' => '5'],
                'body' => json_encode(['results' => ['in_database' => false]]),
                'error' => null,
                'timed_out' => false,
            ];
        });
        $pt = new PhishTankAdapter($ptTransport);
        $ptRes = $pt->lookup('url', 'https://example.org/test#frag', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_NOT_FOUND, $ptRes->status);
        $this->assertStringContainsString('No match', (string) $ptRes->providerResult);
        $this->assertStringNotContainsString('#frag', $capturedBody);
        $this->assertStringContainsString('User-Agent: ThreatSuite/', implode("\n", $capturedHeaders));
        $this->assertSame(95, $ptRes->quotaRemaining);

        // HTTP 509 maps to rate_limited
        $limitTransport = new HttpTransport(static fn (): array => [
            'status' => 509, 'headers' => ['x-request-limit' => '50', 'x-request-count' => '50'], 'body' => '', 'error' => null, 'timed_out' => false,
        ]);
        $limRes = (new PhishTankAdapter($limitTransport))->lookup('url', 'https://example.org/check', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_RATE_LIMITED, $limRes->status);
        $this->assertSame(ProviderError::RATE_LIMITED, $limRes->error?->errorClass);

        // IPinfo timeout mapping
        $ipinfo = new IpInfoLiteAdapter(new HttpTransport(static fn (): array => [
            'status' => 0, 'headers' => [], 'body' => '', 'error' => 'Timed out', 'timed_out' => true,
        ]));
        $tmRes = $ipinfo->lookup('ipv4', '8.8.8.8', ['organization_id' => 1, 'api_key' => 'tok']);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_TIMEOUT, $tmRes->status);
        $this->assertSame(ProviderError::TIMEOUT, $tmRes->error?->errorClass);
    }

    public function testEnrichmentPolicyBlocksDeprecatedConditionalUnconfirmedAndSensitiveUrl(): void
    {
        $repo = $this->createStub(ProviderRepository::class);
        $repo->method('findForOrg')->willReturn([
            'provider_key' => 'phishtank',
            'enabled' => 1,
            'lifecycle_state' => 'conditional',
            'requires_api_key' => 1,
            'credential_status' => 'configured',
            'terms_profile' => 'conditional_cisco_eula_review',
            'cache_ttl_seconds' => 1800,
            'daily_quota_limit' => 500,
            'internal_quota_limit' => 500,
            'quota_used_today' => 0,
            'quota_reset_date' => gmdate('Y-m-d'),
            'circuit_open_until' => null,
        ]);
        $audit = new AuditService($this->createStub(AuditRepository::class), new Logger(sys_get_temp_dir()));
        $service = new EnrichmentService($repo, $this->createStub(RbacService::class), $audit, new Config(dirname(__DIR__, 2)));
        $ctx = new AuthContext(5, 'u5', 'lead@example.org', 'Lead', false, 1, 'Acme', 'acme', 'UTC', 'active', 1, ['soc_lead'], ['SOC Lead'], RbacDefinitions::systemRoles()['soc_lead']['permissions'], 'sess123456789012');
        $req = new Request([], [], ['REMOTE_ADDR' => '127.0.0.1']);

        // Deprecated provider returns disabled without throwing
        $depRes = $service->enrich($ctx, 'abuseipdb', 'ipv4', '198.51.100.1', true, null, $req);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_DISABLED, $depRes->status);
        $this->assertTrue($depRes->isHistorical);

        // Unconfirmed rejected
        try {
            $service->enrich($ctx, 'phishtank', 'url', 'https://example.org', false, null, $req);
            $this->fail('Expected unconfirmed external lookup to throw.');
        } catch (ValidationException $e) {
            $this->assertStringContainsString('confirmation', strtolower($e->getMessage()));
        }

        // Conditional terms gate blocks lookup
        $this->expectException(ValidationException::class);
        $service->enrich($ctx, 'phishtank', 'url', 'https://example.org/login', true, null, $req);
    }
}
