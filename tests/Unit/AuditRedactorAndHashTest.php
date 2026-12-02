<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Modules\Audit\AuditRedactor;
use ThreatSuite\Modules\Audit\AuditRepository;

final class AuditRedactorAndHashTest extends TestCase
{
    public function testRedactsSensitiveKeysAndUrlTokens(): void
    {
        $input = [
            'username' => 'alice',
            'password' => 'SuperSecret123!',
            'nested' => [
                'api_key' => 'vt-key-12345',
                'totp_secret' => 'ABCDEF',
                'url' => 'https://example.org/reset?token=secret999&view=1',
            ],
        ];

        $redacted = AuditRedactor::redact($input);
        $this->assertSame('alice', $redacted['username']);
        $this->assertSame('[REDACTED]', $redacted['password']);
        $this->assertSame('[REDACTED]', $redacted['nested']['api_key']);
        $this->assertSame('[REDACTED]', $redacted['nested']['totp_secret']);
        $this->assertSame('https://example.org/reset?token=[REDACTED]&view=1', $redacted['nested']['url']);
    }

    public function testNeutralizesCsvFormulaInjection(): void
    {
        $this->assertSame("'=cmd|' /C calc'!A0", AuditRedactor::safeCsvCell("=cmd|' /C calc'!A0"));
        $this->assertSame("'+1+1", AuditRedactor::safeCsvCell('+1+1'));
        $this->assertSame("'-2+3", AuditRedactor::safeCsvCell('-2+3'));
        $this->assertSame("'@SUM(A1:A2)", AuditRedactor::safeCsvCell('@SUM(A1:A2)'));
        $this->assertSame('normal_action', AuditRedactor::safeCsvCell('normal_action'));
    }

    public function testAuditHashChainIsDeterministicAndDetectsModification(): void
    {
        $h1 = AuditRepository::computeEventHash(
            AuditRepository::GENESIS_HASH,
            '11111111-1111-4111-8111-111111111111',
            1,
            10,
            'artifact.upload',
            '2026-12-01 10:00:00.000000',
            'success',
            '{"sha256":"abc"}'
        );

        $h1Again = AuditRepository::computeEventHash(
            AuditRepository::GENESIS_HASH,
            '11111111-1111-4111-8111-111111111111',
            1,
            10,
            'artifact.upload',
            '2026-12-01 10:00:00.000000',
            'success',
            '{"sha256":"abc"}'
        );

        $tampered = AuditRepository::computeEventHash(
            AuditRepository::GENESIS_HASH,
            '11111111-1111-4111-8111-111111111111',
            1,
            10,
            'artifact.delete',
            '2026-12-01 10:00:00.000000',
            'success',
            '{"sha256":"abc"}'
        );

        $this->assertSame($h1, $h1Again);
        $this->assertNotSame($h1, $tampered);
    }
}
