<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Modules\DNSScope\DnsResolverService;
use ThreatSuite\Modules\EnvelopeX\EmailHistoryService;
use ThreatSuite\Modules\URLScope\PublicSuffixHelper;

final class Phase3WorkbenchHardeningTest extends TestCase
{
    public function testPublicSuffixHelperHandlesMultiLabelAndSubdomains(): void
    {
        $uk = PublicSuffixHelper::parse('login.secure.example.co.uk');
        $this->assertSame('co.uk', $uk['public_suffix']);
        $this->assertSame('example.co.uk', $uk['registrable_domain']);
        $this->assertSame('login.secure', $uk['subdomain']);

        $std = PublicSuffixHelper::parse('MAIL.EXAMPLE.COM.');
        $this->assertSame('com', $std['public_suffix']);
        $this->assertSame('example.com', $std['registrable_domain']);
        $this->assertSame('mail', $std['subdomain']);

        $ip = PublicSuffixHelper::parse('192.0.2.10');
        $this->assertNull($ip['registrable_domain']);
    }

    public function testDnsResolverIncludesCaaAndSrvRecordTypes(): void
    {
        $this->assertContains('CAA', DnsResolverService::RECORD_TYPES);
        $this->assertContains('SRV', DnsResolverService::RECORD_TYPES);
    }

    public function testEmailThreadGroupingTagsForgeryWarning(): void
    {
        $threads = EmailHistoryService::groupByThread([
            ['submission_uid' => 's1', 'message_id' => '<m1@example.com>', 'in_reply_to' => null, 'references_header' => null],
            ['submission_uid' => 's2', 'message_id' => '<m2@example.com>', 'in_reply_to' => '<m1@example.com>', 'references_header' => '<m1@example.com>'],
            ['submission_uid' => 's3', 'message_id' => '<m3@other.com>', 'in_reply_to' => null, 'references_header' => null],
        ]);
        $this->assertCount(2, $threads);
        $this->assertCount(2, $threads[0]['messages']);
        $this->assertStringContainsString('forged', strtolower($threads[0]['trust_warning']));
    }
}
