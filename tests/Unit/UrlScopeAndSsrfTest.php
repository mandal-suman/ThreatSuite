<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\URLScope\SsrfGuard;
use ThreatSuite\Modules\URLScope\UrlLexicalAnalyzer;

final class UrlScopeAndSsrfTest extends TestCase
{
    public function testSsrfGuardBlocksPrivateLoopbackMetadataAndIpv4MappedIpv6(): void
    {
        $guard = new SsrfGuard(static fn (string $host): array => ['93.184.216.34']);

        $blockedUrls = [
            'http://127.0.0.1/admin',
            'http://10.0.0.5/internal',
            'http://172.16.4.1/',
            'http://192.168.1.1/',
            'http://169.254.169.254/latest/meta-data/',
            'http://[::1]/',
            'http://[::ffff:127.0.0.1]/',
            'http://[::ffff:169.254.169.254]/',
            'http://localhost:8080/',
            'http://metadata.google.internal/computeMetadata/v1/',
            'http://intranet.local/',
            'file:///etc/passwd',
            'https://example.com:22/',
            'https://user:pass@example.com/',
        ];

        foreach ($blockedUrls as $url) {
            try {
                $guard->validateAndResolveUrl($url);
                $this->fail("Expected SSRF policy to block: {$url}");
            } catch (ValidationException $e) {
                $this->assertStringContainsString('SSRF', $e->getMessage());
            }
        }
    }

    public function testSsrfGuardBlocksDomainResolvingToPrivateIp(): void
    {
        $guard = new SsrfGuard(static fn (string $host): array => ['10.20.30.40']);

        $this->expectException(ValidationException::class);
        $guard->validateAndResolveUrl('https://rebind-test.example/path');
    }

    public function testSsrfGuardAllowsValidPublicDestination(): void
    {
        $guard = new SsrfGuard(static fn (string $host): array => ['93.184.216.34']);
        $res = $guard->validateAndResolveUrl('https://example.com/login');

        $this->assertSame('https', $res['scheme']);
        $this->assertSame('example.com', $res['host']);
        $this->assertSame(443, $res['port']);
        $this->assertSame('93.184.216.34', $res['resolved_ip']);
    }

    public function testLexicalAnalyzerDetectsSignalsAndRedactsQueryTokens(): void
    {
        $res = UrlLexicalAnalyzer::analyze('hxxps://microsoft-verify.login.evil.example:8443/signin/reset.exe?token=SecretTok99&page=1');

        $this->assertTrue($res['has_sensitive_query_or_userinfo']);
        $this->assertStringContainsString('token=[REDACTED]', $res['redacted_url']);
        $this->assertStringNotContainsString('SecretTok99', $res['redacted_url']);

        $codes = array_column($res['signals'], 'code');
        $this->assertContains('excessive_subdomains', $codes);
        $this->assertContains('unusual_port', $codes);
        $this->assertContains('suspicious_file_extension', $codes);
        $this->assertContains('credential_brand_lure_pattern', $codes);
        $this->assertContains('sensitive_query_or_token', $codes);
    }
}
