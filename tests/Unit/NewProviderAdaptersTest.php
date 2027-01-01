<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Modules\Providers\Adapters\CirclHashlookupAdapter;
use ThreatSuite\Modules\Providers\Adapters\FirstEpssAdapter;
use ThreatSuite\Modules\Providers\Adapters\HttpTransport;
use ThreatSuite\Modules\Providers\Adapters\IpInfoLiteAdapter;
use ThreatSuite\Modules\Providers\Adapters\NvdCveAdapter;
use ThreatSuite\Modules\Providers\Adapters\PhishTankAdapter;
use ThreatSuite\Modules\Providers\Adapters\ProviderRateLimiter;
use ThreatSuite\Modules\Providers\Adapters\RdapAdapter;
use ThreatSuite\Modules\Providers\ProviderRegistry;

final class NewProviderAdaptersTest extends TestCase
{
    public function testCirclHashlookupValidationMatchNotFoundAnd400(): void
    {
        $called = 0;
        $adapter = new CirclHashlookupAdapter(new HttpTransport(static function (string $m, string $url) use (&$called): array {
            $called++;
            if (str_contains($url, '/lookup/md5/')) {
                return ['status' => 404, 'headers' => [], 'body' => '', 'error' => null, 'timed_out' => false];
            }
            if (str_contains($url, '/lookup/sha1/')) {
                return ['status' => 400, 'headers' => [], 'body' => '', 'error' => null, 'timed_out' => false];
            }
            return [
                'status' => 200,
                'headers' => [],
                'body' => json_encode([
                    'source' => 'NSRL',
                    'FileName' => 'notepad.exe',
                    'FileSize' => 12345,
                    'hashlookup:trust' => 95,
                    'SHA-256' => str_repeat('a', 64),
                ]),
                'error' => null,
                'timed_out' => false,
            ];
        }));

        // Invalid hash rejected before HTTP
        $bad = $adapter->lookup('sha256', 'not-a-hash', ['organization_id' => 1]);
        $this->assertSame(0, $called);
        $this->assertSame(ProviderError::INVALID_INDICATOR, $bad->error?->errorClass);

        // 200 match keeps known-file wording without maliciousness verdict
        $ok = $adapter->lookup('sha256', str_repeat('A', 64), ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_MATCH, $ok->status);
        $this->assertNull($ok->providerConfidence);
        $this->assertStringContainsString('Known-file database match', (string) $ok->providerResult);
        $this->assertStringContainsString('CIRCL Hashlookup', (string) $ok->attributionText);

        // 404 -> not_found
        $nf = $adapter->lookup('md5', str_repeat('b', 32), ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_NOT_FOUND, $nf->status);

        // 400 -> error (NOT not_found)
        $e400 = $adapter->lookup('sha1', str_repeat('c', 40), ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_ERROR, $e400->status);
        $this->assertSame(ProviderError::INVALID_INDICATOR, $e400->error?->errorClass);
    }

    public function testIpInfoLiteBlocksPrivateIpsAndParsesLiteFieldsOnly(): void
    {
        $called = false;
        $adapter = new IpInfoLiteAdapter(new HttpTransport(static function (string $m, string $url) use (&$called): array {
            $called = true;
            return [
                'status' => 200,
                'headers' => [],
                'body' => json_encode([
                    'ip' => '8.8.8.8',
                    'asn' => 'AS15169',
                    'as_name' => 'Google LLC',
                    'as_domain' => 'google.com',
                    'country_code' => 'US',
                    'country' => 'United States',
                    'continent_code' => 'NA',
                    'continent' => 'North America',
                    'city' => 'SHOULD_NOT_BE_MAPPED',
                ]),
                'error' => null,
                'timed_out' => false,
            ];
        }));

        foreach (['127.0.0.1', '10.0.0.1', '192.168.1.5', '169.254.169.254', '::ffff:127.0.0.1'] as $priv) {
            $res = $adapter->lookup('ipv4', $priv, ['organization_id' => 1, 'api_key' => 'secret-tok']);
            $this->assertSame(NormalizedEnrichmentResult::STATUS_BLOCKED_SENSITIVE, $res->status);
            $this->assertFalse($called, "Private IP {$priv} must not reach HTTP transport.");
        }

        $res = $adapter->lookup('ipv4', '8.8.8.8', ['organization_id' => 1, 'api_key' => 'secret-tok']);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_MATCH, $res->status);
        $this->assertSame('AS15169', $res->responseSummary['asn']);
        $this->assertArrayNotHasKey('city', $res->responseSummary);
        $this->assertStringContainsString('CC BY-SA 4.0', (string) $res->attributionText);
        $this->assertStringNotContainsString('secret-tok', json_encode($res->responseSummary) ?: '');
    }

    public function testRdapBootstrapSelectionIdnPiiStrippingAndRateLimit(): void
    {
        $nowMs = 1_000_000;
        $limiter = new ProviderRateLimiter(null, static function () use (&$nowMs): int {
            return $nowMs;
        });

        $adapter = new RdapAdapter(new HttpTransport(static function (string $m, string $url): array {
            if ($url === RdapAdapter::BOOTSTRAP_URL) {
                return [
                    'status' => 200,
                    'headers' => [],
                    'body' => json_encode([
                        'services' => [
                            [['com'], ['https://rdap.verisign.com/com/v1/']],
                        ],
                    ]),
                    'error' => null,
                    'timed_out' => false,
                ];
            }
            return [
                'status' => 200,
                'headers' => [],
                'body' => json_encode([
                    'handle' => 'DOM-1',
                    'ldhName' => 'EXAMPLE.COM',
                    'status' => ['client transfer prohibited'],
                    'events' => [
                        ['eventAction' => 'registration', 'eventDate' => '2020-01-02T03:04:05Z'],
                    ],
                    'nameservers' => [['ldhName' => 'NS1.EXAMPLE.COM']],
                    'entities' => [
                        [
                            'roles' => ['registrar'],
                            'vcardArray' => ['vcard', [['fn', [], 'text', 'Example Registrar Inc']]],
                        ],
                        [
                            'roles' => ['registrant'],
                            'vcardArray' => ['vcard', [
                                ['fn', [], 'text', 'John Secret Doe'],
                                ['email', [], 'text', 'john@private.example'],
                                ['tel', [], 'uri', 'tel:+15551234567'],
                            ]],
                        ],
                    ],
                ]),
                'error' => null,
                'timed_out' => false,
            ];
        }), $limiter);

        // Internal host blocked
        $intRes = $adapter->lookup('domain', 'intranet.local', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_BLOCKED_SENSITIVE, $intRes->status);

        // Successful lookup strips registrant PII
        $res = $adapter->lookup('domain', 'example.com', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_MATCH, $res->status);
        $this->assertSame('Example Registrar Inc', $res->responseSummary['registrar']);
        $encoded = json_encode($res->responseSummary) ?: '';
        $this->assertStringNotContainsString('John Secret Doe', $encoded);
        $this->assertStringNotContainsString('john@private.example', $encoded);

        // Immediate second request to same RDAP host hits 1 req/s courtesy limiter
        $rl = $adapter->lookup('domain', 'another.com', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_RATE_LIMITED, $rl->status);

        // Uncovered TLD returns not_found distinct from error
        $nowMs += 2000;
        $noCov = $adapter->lookup('domain', 'example.unknowntld', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_NOT_FOUND, $noCov->status);
    }

    public function testFirstEpssAndNvdRateLimitAndDisclaimer(): void
    {
        $epss = new FirstEpssAdapter(new HttpTransport(static fn (): array => [
            'status' => 200,
            'headers' => [],
            'body' => json_encode(['data' => [['cve' => 'CVE-2021-44228', 'epss' => '0.943', 'percentile' => '0.999', 'date' => '2027-01-01']]]),
            'error' => null,
            'timed_out' => false,
        ]));
        $badCve = $epss->lookup('cve', 'NOT-A-CVE', ['organization_id' => 1]);
        $this->assertSame(ProviderError::INVALID_INDICATOR, $badCve->error?->errorClass);

        $epssRes = $epss->lookup('cve', 'cve-2021-44228', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_MATCH, $epssRes->status);
        $this->assertSame('2027-01-01', $epssRes->responseSummary['score_date']);
        $this->assertStringContainsString('FIRST', (string) $epssRes->attributionText);

        // NVD 5 req / rolling 30s limiter
        $nowMs = 5_000_000;
        $limiter = new ProviderRateLimiter(null, static function () use (&$nowMs): int {
            return $nowMs;
        });
        $nvd = new NvdCveAdapter(new HttpTransport(static fn (): array => [
            'status' => 200,
            'headers' => [],
            'body' => json_encode([
                'vulnerabilities' => [[
                    'cve' => [
                        'id' => 'CVE-2021-44228',
                        'published' => '2021-12-10T10:15:09.143',
                        'lastModified' => '2024-01-01T00:00:00.000',
                        'descriptions' => [['lang' => 'en', 'value' => 'Log4j JNDI flaw']],
                        'metrics' => [
                            'cvssMetricV31' => [[
                                'cvssData' => ['version' => '3.1', 'vectorString' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'baseScore' => 10.0, 'baseSeverity' => 'CRITICAL'],
                            ]],
                        ],
                    ],
                ]],
            ]),
            'error' => null,
            'timed_out' => false,
        ]), $limiter);

        for ($i = 0; $i < 5; $i++) {
            $r = $nvd->lookup('cve', 'CVE-2021-44228', ['organization_id' => 1]);
            $this->assertSame(NormalizedEnrichmentResult::STATUS_MATCH, $r->status);
            $this->assertStringContainsString('not endorsed or certified by the NVD', (string) $r->attributionText);
            $this->assertSame('3.1', $r->responseSummary['cvss_metrics'][0]['version']);
        }
        $sixth = $nvd->lookup('cve', 'CVE-2021-44228', ['organization_id' => 1]);
        $this->assertSame(NormalizedEnrichmentResult::STATUS_RATE_LIMITED, $sixth->status);
        $this->assertSame(ProviderError::RATE_LIMITED, $sixth->error?->errorClass);
    }

    public function testPhishTankBlocksSensitiveUrlsAndCatalogueMetadata(): void
    {
        $this->assertNotNull(PhishTankAdapter::checkSensitiveOrInternalUrl('https://user:pass@example.org/'));
        $this->assertNotNull(PhishTankAdapter::checkSensitiveOrInternalUrl('https://example.org/reset?token=abc123'));
        $this->assertNotNull(PhishTankAdapter::checkSensitiveOrInternalUrl('http://127.0.0.1/admin'));
        $this->assertNull(PhishTankAdapter::checkSensitiveOrInternalUrl('https://example.org/public-page'));

        $defs = ProviderRegistry::definitions();
        $this->assertSame(ProviderRegistry::LIFECYCLE_DEPRECATED, $defs['abuseipdb']['lifecycle_state']);
        $this->assertSame(ProviderRegistry::LIFECYCLE_CONDITIONAL, $defs['phishtank']['lifecycle_state']);
        $this->assertSame(ProviderRegistry::LIFECYCLE_ACTIVE, $defs['circl_hashlookup']['lifecycle_state']);
        $this->assertFalse($defs['nvd_cve']['credential_required']);
    }
}
