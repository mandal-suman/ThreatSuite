<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\DNSScope\DnsPolicyParser;
use ThreatSuite\Modules\DNSScope\DnsResolverService;

final class DnsScopePolicyTest extends TestCase
{
    public function testParsesSpfAndFlagsLookupLimitAndPermissiveAll(): void
    {
        $spf = DnsPolicyParser::parseSpf(
            'v=spf1 include:a.ex include:b.ex include:c.ex include:d.ex include:e.ex include:f.ex include:g.ex include:h.ex include:i.ex include:j.ex mx +all'
        );
        $this->assertTrue($spf['present']);
        $this->assertSame(11, $spf['dns_lookup_count']);
        $this->assertSame('+all', $spf['all_qualifier']);
        $this->assertNotEmpty($spf['issues']);
    }

    public function testParsesDmarcAndRevokedDkim(): void
    {
        $dmarc = DnsPolicyParser::parseDmarc('v=DMARC1; p=none; pct=50; adkim=s; aspf=r; rua=mailto:dmarc@example.com');
        $this->assertTrue($dmarc['present']);
        $this->assertSame('none', $dmarc['policy']);
        $this->assertSame(50, $dmarc['pct']);
        $this->assertCount(2, $dmarc['issues']);

        $dkim = DnsPolicyParser::parseDkimTxt('v=DKIM1; k=rsa; p=', 'sel1');
        $this->assertTrue($dkim['revoked']);
    }

    public function testHeuristicsFlagEntropyAndLowTtlWithCaveats(): void
    {
        $heuristics = DnsPolicyParser::buildHeuristics('x9k4q2m8z1p7v3.example', [
            ['type' => 'A', 'ttl' => 30],
        ]);
        $codes = array_column($heuristics, 'code');
        $this->assertContains('high_label_entropy', $codes);
        $this->assertContains('low_ttl_observed', $codes);
    }

    public function testIpToPtrAndBlocksInternalDomainOnExternalDoh(): void
    {
        $this->assertSame('42.113.0.203.in-addr.arpa', DnsResolverService::ipToPtrName('203.0.113.42'));
        $resolver = new DnsResolverService();
        $this->expectException(ValidationException::class);
        $resolver->resolve('printer.corp.local', ['A'], 'google_doh');
    }
}
