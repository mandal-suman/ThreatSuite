<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Logger;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\IOCVault\IocVaultService;
use ThreatSuite\Modules\Rbac\RbacService;

final class IocNormalizerAndVaultTest extends TestCase
{
    public function testNormalizesIndicatorsWhilePreservingOriginalAndUrlCase(): void
    {
        $url = IocNormalizer::normalize('url', 'hxxps://Evil.Example.COM:443/Reset?Token=AbC123');
        $this->assertSame('https://evil.example.com/Reset?Token=AbC123', $url['normalized']);
        $this->assertSame('hxxps://Evil.Example.COM:443/Reset?Token=AbC123', $url['original']);

        $dom = IocNormalizer::normalize('domain', 'SUB.Example.ORG.');
        $this->assertSame('sub.example.org', $dom['normalized']);

        $ipv6 = IocNormalizer::normalize('ipv6', '2001:0db8:0000:0000:0000:0000:0000:0001');
        $this->assertSame('2001:db8::1', $ipv6['normalized']);

        $priv = IocNormalizer::normalize('ipv4', '10.20.30.40');
        $this->assertTrue($priv['is_private_or_reserved']);

        $pub = IocNormalizer::normalize('ipv4', '203.0.113.42');
        $this->assertTrue($pub['is_private_or_reserved']); // TEST-NET-3 is reserved RFC 5737

        $realPub = IocNormalizer::normalize('ipv4', '8.8.8.8');
        $this->assertFalse($realPub['is_private_or_reserved']);

        $sha = IocNormalizer::normalize('sha256', strtoupper(str_repeat('a1', 32)));
        $this->assertSame(str_repeat('a1', 32), $sha['normalized']);
    }

    public function testRejectsMalformedHashAndUnsupportedUrlScheme(): void
    {
        try {
            IocNormalizer::normalize('sha256', 'deadbeef');
            $this->fail('Expected short sha256 to throw.');
        } catch (ValidationException $e) {
            $this->assertStringContainsString('64', $e->getMessage());
        }

        $this->expectException(ValidationException::class);
        IocNormalizer::normalize('url', 'javascript:alert(1)');
    }

    public function testDryRunCsvPreviewValidatesRejectsAndPreservesTimestamps(): void
    {
        $repo = $this->createStub(IocRepository::class);
        $repo->method('findByTypeAndNormalized')->willReturn(null);

        $audit = new AuditService($this->createStub(AuditRepository::class), new Logger(sys_get_temp_dir()));
        $service = new IocVaultService(
            $repo,
            $this->createStub(CaseService::class),
            $this->createStub(RbacService::class),
            $audit
        );

        $csv = "indicator_type,value,threat_level,confidence,tlp,first_seen,tags\n"
            . "domain,phish-lure.example,high,85,TLP:AMBER,2025-05-01 12:00:00,phishing;lure\n"
            . "md5,not-a-valid-md5,low,20,TLP:GREEN,,bad\n";

        $preview = $service->previewImport(1, 'csv', $csv, 'TLP:AMBER');
        $this->assertSame(2, $preview['total_rows']);
        $this->assertCount(1, $preview['valid_rows']);
        $this->assertCount(1, $preview['rejected_rows']);
        $this->assertSame('2025-05-01 12:00:00', $preview['valid_rows'][0]['first_seen_at']);
        $this->assertSame(['phishing', 'lure'], $preview['valid_rows'][0]['tags']);
    }
}
