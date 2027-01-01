<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Contracts\InvestigationContext;
use ThreatSuite\Contracts\OperationalState;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Audit\AuditChainVerifier;
use ThreatSuite\Modules\Dashboard\SavedSearchService;
use ThreatSuite\Modules\Evidence\EvidenceManifestVerifier;
use ThreatSuite\Modules\IOCVault\Stix21Converter;
use ThreatSuite\Modules\Jobs\JobDispatcher;
use ThreatSuite\Modules\Jobs\JobRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rules\MitreAttackCatalogue;
use ThreatSuite\Modules\Rules\RuleRegistry;
use ThreatSuite\Modules\Rules\SafeRuleEvaluator;

final class PlatformEngineeringTest extends TestCase
{
    public function testOperationalStateAndInvestigationContext(): void
    {
        $this->assertSame(OperationalState::NO_MATCH, OperationalState::fromProviderStatus('not_found'));
        $this->assertSame(OperationalState::DENIED, OperationalState::fromProviderStatus('blocked_sensitive'));
        $this->assertSame(OperationalState::RATE_LIMITED, OperationalState::fromProviderStatus('rate_limited'));

        $auth = new AuthContext(1, 'u1', 'a@example.org', 'Analyst', false, 42, 'Org', 'org', 'UTC', 'active', 1, ['analyst'], ['Analyst'], ['cases.read'], 'sess');
        $ctx = InvestigationContext::fromAuth($auth, 'req12345', 99, 'case_restricted');
        $this->assertSame(42, $ctx->organizationId);
        $this->assertSame(99, $ctx->caseId);
        $this->assertSame('case_restricted', $ctx->caseAccessScope);
    }

    public function testJobDispatcherRejectsSecretKeysInPayload(): void
    {
        $dispatcher = new JobDispatcher($this->createStub(JobRepository::class));
        $this->expectException(\InvalidArgumentException::class);
        $dispatcher->dispatch(1, 'enrich', ['api_key' => 'super-secret']);
    }

    public function testSafeRuleEvaluatorAndMitreCatalogueAndSavedSearchValidation(): void
    {
        $rule = RuleRegistry::get('LS-HTTP-003');
        $this->assertNotNull($rule);
        $res = SafeRuleEvaluator::dryRun($rule['conditions'], [
            ['http_method' => 'GET'],
            ['http_method' => 'DELETE'],
            ['http_method' => 'TRACE'],
        ]);
        $this->assertSame(2, $res['matched']);
        $this->assertSame([1, 2], $res['matched_indices']);

        // Reject ReDoS nested quantifier
        try {
            SafeRuleEvaluator::safeRegexMatch('(a+)+$', 'aaaa');
            $this->fail('Expected ReDoS regex rejection.');
        } catch (ValidationException $e) {
            $this->assertStringContainsString('ReDoS', $e->getMessage());
        }

        // MITRE ATT&CK offline reference
        $tech = MitreAttackCatalogue::find('T1566.002');
        $this->assertSame('Spearphishing Link', $tech['name'] ?? null);

        // Saved search rejects disallowed fields
        $clean = SavedSearchService::validateDefinition([
            ['field' => 'severity', 'op' => 'eq', 'value' => 'high'],
        ]);
        $this->assertCount(1, $clean);
        $this->expectException(ValidationException::class);
        SavedSearchService::validateDefinition([
            ['field' => 'raw_sql_drop', 'op' => 'eq', 'value' => 'x'],
        ]);
    }

    public function testStix21ImportPreviewAndExportPreserveTlp(): void
    {
        $bundleJson = json_encode([
            'type' => 'bundle',
            'id' => 'bundle--test',
            'objects' => [
                [
                    'type' => 'indicator',
                    'id' => 'indicator--1',
                    'pattern' => "[ipv4-addr:value = '198.51.100.10']",
                    'object_marking_refs' => [Stix21Converter::TLP_MARKING_IDS['TLP:RED']],
                ],
                [
                    'type' => 'file',
                    'id' => 'file--1',
                    'hashes' => ['SHA-256' => str_repeat('a', 64)],
                ],
                [
                    'type' => 'malware',
                    'id' => 'malware--unsupported',
                    'name' => 'TestMalware',
                ],
            ],
        ]);
        $preview = Stix21Converter::previewImport((string) $bundleJson);
        $this->assertCount(2, $preview['supported']);
        $this->assertCount(1, $preview['unsupported']);
        $this->assertSame('TLP:RED', $preview['supported'][0]['tlp']);
        $this->assertSame('TLP:AMBER', $preview['supported'][1]['tlp']); // Default conservative

        $exported = Stix21Converter::exportBundle([
            ['indicator_type' => 'domain', 'normalized_value' => 'evil.example', 'tlp' => 'TLP:GREEN', 'threat_level' => 'high', 'confidence' => 80],
        ]);
        $this->assertSame('bundle', $exported['type']);
        $this->assertCount(2, $exported['objects']); // 1 indicator + 1 marking-definition
    }

    public function testEvidenceManifestVerifierAndAuditChainVerifier(): void
    {
        $tmp = tempnam(sys_get_temp_dir(), 'ts_evd_');
        $this->assertIsString($tmp);
        file_put_contents($tmp, 'evidence-bytes');
        $goodHash = hash_file('sha256', $tmp);

        $ok = EvidenceManifestVerifier::verify(['artifacts' => [['artifact_uid' => 'a1', 'sha256_hash' => $goodHash]]], ['a1' => $tmp]);
        $this->assertTrue($ok['valid']);

        $bad = EvidenceManifestVerifier::verify(['artifacts' => [['artifact_uid' => 'a1', 'sha256_hash' => str_repeat('0', 64)]]], ['a1' => $tmp]);
        $this->assertFalse($bad['valid']);
        $this->assertCount(1, $bad['mismatches']);
        @unlink($tmp);

        // Audit hash chain verification
        $h1 = hash('sha256', 'e1');
        $h2 = hash('sha256', 'e2');
        $validChain = AuditChainVerifier::verifyChain([
            ['id' => 1, 'organization_id' => 1, 'prev_hash' => str_repeat('0', 64), 'event_hash' => $h1],
            ['id' => 2, 'organization_id' => 1, 'prev_hash' => $h1, 'event_hash' => $h2],
        ]);
        $this->assertTrue($validChain['valid']);

        $brokenChain = AuditChainVerifier::verifyChain([
            ['id' => 1, 'organization_id' => 1, 'prev_hash' => str_repeat('0', 64), 'event_hash' => $h1],
            ['id' => 2, 'organization_id' => 1, 'prev_hash' => str_repeat('f', 64), 'event_hash' => $h2],
        ]);
        $this->assertFalse($brokenChain['valid']);
        $this->assertCount(1, $brokenChain['errors']);
    }
}
