<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Modules\Reports\ReportRedactor;
use ThreatSuite\Modules\Reports\SimplePdfWriter;

final class ReportSnapshotAndPdfTest extends TestCase
{
    public function testReportRedactorMasksEmailsIpsAndUrlQueries(): void
    {
        $text = 'Victim alice@corp.example clicked https://phish.example/auth?token=abc123 from 198.51.100.44';
        $redacted = ReportRedactor::redactText($text, [
            'redact_emails' => true,
            'redact_ips' => true,
            'redact_url_queries' => true,
        ]);

        $this->assertStringNotContainsString('alice@', $redacted);
        $this->assertStringContainsString('[EMAIL_REDACTED]@corp.example', $redacted);
        $this->assertStringNotContainsString('198.51.100.44', $redacted);
        $this->assertStringContainsString('[IP_REDACTED]', $redacted);
        $this->assertStringNotContainsString('token=abc123', $redacted);
        $this->assertStringContainsString('?[QUERY_REDACTED]', $redacted);
    }

    public function testSimplePdfWriterProducesValidMultiPagePdfStructure(): void
    {
        $pdf = new SimplePdfWriter();
        $pdf->addHeading('ThreatSuite Case Report (Test)');
        $pdf->addKeyValue('Case', 'TS-2026-0001 (parens \\ escaped)');
        for ($i = 0; $i < 80; $i++) {
            $pdf->addParagraph("Line {$i}: SHA-256 verification passed for quarantined artifact.");
        }
        $bytes = $pdf->output();

        $this->assertStringStartsWith("%PDF-1.4\n", $bytes);
        $this->assertStringContainsString("xref\n", $bytes);
        $this->assertStringContainsString("startxref\n", $bytes);
        $this->assertStringEndsWith("%%EOF\n", $bytes);
        $this->assertStringContainsString('\\\\ escaped', $bytes);
    }
}
