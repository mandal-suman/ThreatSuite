<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\EnvelopeX\AttachmentAnalysisService;
use ThreatSuite\Modules\EnvelopeX\AuthenticationService;
use ThreatSuite\Modules\EnvelopeX\BodyAnalysisService;
use ThreatSuite\Modules\EnvelopeX\ClassificationService;
use ThreatSuite\Modules\EnvelopeX\EmailParserService;
use ThreatSuite\Modules\EnvelopeX\HeaderAnalysisService;
use ThreatSuite\Modules\EnvelopeX\IndicatorExtractionService;
use ThreatSuite\Modules\EnvelopeX\SMTPTraceService;
use ThreatSuite\Modules\EnvelopeX\StaticInspectionService;
use ThreatSuite\Modules\EnvelopeX\URLExtractionService;
use ThreatSuite\Modules\EnvelopeX\WebhookService;
use ThreatSuite\Modules\EnvelopeX\XHeaderAnalysisService;
use ThreatSuite\Modules\Providers\Adapters\HttpTransport;
use ThreatSuite\Modules\Providers\Adapters\MalwareBazaarAdapter;
use ThreatSuite\Modules\Providers\Adapters\ThreatFoxAdapter;
use ThreatSuite\Modules\Providers\Adapters\UrlhausAdapter;
use ZipArchive;

final class EnvelopeXWorkbenchTest extends TestCase
{
    public function testMimeParsingHandlesMultipartQuotedPrintableNonAsciiAndNestedRfc822(): void
    {
        $innerEml = "From: inner@nested.example\r\nSubject: Forwarded Notice\r\n\r\nSee http://nested-link.example/check";
        $raw = implode("\r\n", [
            'From: =?UTF-8?B?QWRtaW4gU3VwcG9ydA==?= <spoof@paypa1.com>',
            'Reply-To: trap@collector.example',
            'Return-Path: <bounce@mailer-infra.example>',
            'To: victim@corp.example',
            'Subject: =?UTF-8?B?VXJnZW50OiBWZXJpZnkgQWNjb3VudA==?=',
            'Subject: Duplicate Subject Header',
            'Date: Tue, 01 Dec 2026 10:00:00 +0000',
            'Message-ID: <abc123@other-host.example>',
            'X-Spam-Flag: YES',
            'X-Custom-Header: custom-val',
            'MIME-Version: 1.0',
            'Content-Type: multipart/mixed; boundary="OUTER"',
            '',
            '--OUTER',
            'Content-Type: text/plain; charset=ISO-8859-1',
            'Content-Transfer-Encoding: quoted-printable',
            '',
            'Caf=E9 notice: visit hxxps://evil[.]example/login?token=secret123',
            '--OUTER',
            'Content-Type: text/html; charset=utf-8',
            '',
            '<html><body><script>alert(1)</script><form action="http://evil.example/post"><input type="password"></form><div style="display:none">hidden</div><img src="https://track.example/p.gif"><a href="http://198.51.100.5/auth" onclick="steal()">https://paypal.com/login</a></body></html>',
            '--OUTER',
            'Content-Type: message/rfc822',
            '',
            $innerEml,
            '--OUTER',
            'Content-Type: text/plain; name="note.txt"',
            'Content-Disposition: inline; filename="note.txt"',
            'Content-ID: <cid-note-1>',
            '',
            'Inline note attachment bytes',
            '--OUTER--',
        ]);

        $parser = new EmailParserService();
        $parsed = $parser->parseRaw($raw);

        $this->assertContains($parsed->status, ['completed', 'partial']);
        $this->assertNotEmpty($parsed->headers);
        $this->assertStringContainsString('Café notice', (string) $parsed->plainBody);
        $this->assertStringContainsString('<script>alert(1)</script>', (string) $parsed->htmlBody);

        $hdrAnalyzer = new HeaderAnalysisService();
        $ident = $hdrAnalyzer->analyze($parsed);
        $this->assertSame('spoof@paypa1.com', $ident['from']['email']);
        $this->assertContains('subject', $ident['duplicate_headers']);
        $findingCodes = array_column($ident['findings'], 'code');
        $this->assertContains('duplicate_singleton_headers', $findingCodes);
        $this->assertContains('suspicious_reply_to', $findingCodes);
        $this->assertContains('lookalike_sender_domain', $findingCodes);

        $xRes = (new XHeaderAnalysisService())->analyze($parsed->headers);
        $this->assertNotEmpty($xRes['findings']);
        $xNames = array_column(array_filter($xRes['annotated_headers'], static fn ($h) => $h['is_x_header']), 'name_lower');
        $this->assertContains('x-custom-header', $xNames);

        $bodyRes = (new BodyAnalysisService())->analyze($parsed->plainBody, $parsed->htmlBody);
        $this->assertGreaterThan(0, $bodyRes['script_tags_removed']);
        $this->assertSame(1, $bodyRes['form_count']);
        $this->assertSame(1, $bodyRes['hidden_elements_count']);
        $this->assertSame(['https://track.example/p.gif'], $bodyRes['blocked_external_images']);
        $this->assertStringNotContainsString('<script', $bodyRes['sanitized_html_fragment']);
        $this->assertStringNotContainsString('onclick', $bodyRes['sanitized_html_fragment']);

        $urlRes = (new URLExtractionService())->extractAndAnalyze($parsed->plainBody, $parsed->htmlBody, $parsed->mimeParts);
        $hosts = array_column($urlRes['urls'], 'host');
        $this->assertContains('evil.example', $hosts);
        $this->assertContains('198.51.100.5', $hosts);
        $this->assertContains('nested-link.example', $hosts);
    }

    public function testCryptographicDkimSpfDmarcAndArcVerification(): void
    {
        // Generate ephemeral RSA keypair to verify genuine OpenSSL DKIM signature validation
        $resKey = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->assertNotFalse($resKey);
        openssl_pkey_export($resKey, $privPem);
        $pubDetails = openssl_pkey_get_details($resKey);
        $pubPem = (string) $pubDetails['key'];
        $pubB64 = preg_replace('/-----(BEGIN|END) PUBLIC KEY-----|\s+/', '', $pubPem);

        $body = "Hello ThreatSuite verification.\r\n";
        $bh = base64_encode(hash('sha256', $body, true));
        $fromVal = 'sender@trusted.example';
        $subjVal = 'Signed Message';
        $sigPrefix = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=trusted.example; s=sel1; h=from:subject; bh={$bh}; b=";
        $signingInput = "from:{$fromVal}\r\nsubject:{$subjVal}\r\ndkim-signature:{$sigPrefix}";
        openssl_sign($signingInput, $rawSig, $privPem, OPENSSL_ALGO_SHA256);
        $dkimHeader = $sigPrefix . base64_encode($rawSig);

        $eml = "From: {$fromVal}\r\nSubject: {$subjVal}\r\nDKIM-Signature: {$dkimHeader}\r\nARC-Seal: i=1; a=rsa-sha256; cv=pass; d=relay.example;\r\nARC-Message-Signature: i=1; a=rsa-sha256; d=relay.example;\r\nARC-Authentication-Results: i=1; mx.relay.example; dkim=pass\r\nReceived: from mail.trusted.example (93.184.216.34) by mx.corp.example; Tue, 01 Dec 2026 11:00:00 +0000\r\n\r\n{$body}";

        $parsed = (new EmailParserService())->parseRaw($eml);
        $identity = (new HeaderAnalysisService())->analyze($parsed);
        $smtp = (new SMTPTraceService())->analyze($parsed->headers);

        $dnsMock = static function (string $name, string $type) use ($pubB64): array {
            if ($name === 'trusted.example' && $type === 'TXT') {
                return ['status' => 'ok', 'records' => ['v=spf1 ip4:93.184.216.0/24 -all']];
            }
            if ($name === 'sel1._domainkey.trusted.example' && $type === 'TXT') {
                return ['status' => 'ok', 'records' => ["v=DKIM1; k=rsa; p={$pubB64}"]];
            }
            if ($name === '_dmarc.trusted.example' && $type === 'TXT') {
                return ['status' => 'ok', 'records' => ['v=DMARC1; p=reject; adkim=r; aspf=r;']];
            }
            return ['status' => 'nxdomain', 'records' => []];
        };

        $authSvc = new AuthenticationService($dnsMock);
        $authOut = $authSvc->evaluate($parsed, $identity, $smtp['originating_ip'], $eml, true);
        $byMech = [];
        foreach ($authOut['results'] as $r) {
            $byMech[$r['mechanism']] = $r;
        }

        $this->assertSame('pass', $byMech['spf']['verdict']);
        $this->assertSame('live_dns_policy', $byMech['spf']['evidence_source']);
        $this->assertSame('pass', $byMech['dkim']['verdict']);
        $this->assertSame('live_dns_crypto', $byMech['dkim']['evidence_source']);
        $this->assertSame('pass', $byMech['dmarc']['verdict']);
        $this->assertSame('pass', $byMech['arc']['verdict']);

        // Tamper body byte and confirm cryptographic failure
        $tamperedEml = str_replace('verification.', 'tampered.', $eml);
        $tamperedOut = $authSvc->evaluate($parsed, $identity, $smtp['originating_ip'], $tamperedEml, true);
        $tamperedDkim = array_values(array_filter($tamperedOut['results'], static fn ($r) => $r['mechanism'] === 'dkim'))[0];
        $this->assertSame('fail', $tamperedDkim['verdict']);
    }

    public function testSmtpTraceTrustAndClockSkewDetection(): void
    {
        $headers = [
            ['order' => 1, 'name' => 'Received', 'name_lower' => 'received', 'raw_value' => 'from edge.corp.example (93.184.216.34) by mx.corp.example with ESMTPS (TLSv1.3); Tue, 01 Dec 2026 10:00:00 +0000', 'decoded_value' => ''],
            ['order' => 2, 'name' => 'Received', 'name_lower' => 'received', 'raw_value' => 'from fake.origin (10.0.0.99) by edge.corp.example with SMTP; Tue, 01 Dec 2026 11:00:00 +0000', 'decoded_value' => ''],
        ];
        $relays = [
            ['label' => 'Corp Edge', 'match_type' => 'ip_cidr', 'match_pattern' => '93.184.216.0/24'],
        ];

        $res = (new SMTPTraceService())->analyze($headers, $relays);
        $this->assertSame('trusted_infra', $res['hops'][0]['trust_level']);
        $this->assertSame('untrusted_origin', $res['hops'][1]['trust_level']);
        $this->assertTrue($res['hops'][0]['clock_skew_warning']);
        $this->assertSame('93.184.216.34', $res['originating_ip']);
    }

    public function testAttachmentStaticInspectionDetectsPdfJsPeAndZipTraversal(): void
    {
        $inspector = new StaticInspectionService();

        // 1. PDF with /JavaScript and /Info metadata
        $pdfBytes = "%PDF-1.7\n1 0 obj << /Type /Page /Author (PhishAuthor) /Producer (TestGen) /JavaScript (app.alert(1)) /URI (https://pdf-lure.example/dl) >> endobj";
        $pdfRes = $inspector->inspectBytes($pdfBytes, 'invoice.pdf', 'application/pdf');
        $this->assertSame('pdf', $pdfRes['category']);
        $this->assertSame('PhishAuthor', $pdfRes['metadata']['info']['Author']);
        $this->assertContains('pdf_embedded_javascript', $pdfRes['risk_signals']);
        $this->assertContains('https://pdf-lure.example/dl', $pdfRes['extracted_iocs']['urls']);

        // 2. Minimal PE header (MZ + e_lfanew=0x40 + PE\0\0 + Machine=0x8664 AMD64)
        $peBytes = 'MZ' . str_repeat("\x00", 58) . pack('V', 0x40)
            . "PE\x00\x00" . pack('vvVVVvv', 0x8664, 1, 1700000000, 0, 0, 0, 0)
            . str_pad('.text', 8, "\x00") . str_repeat("\x00", 32);
        $peRes = $inspector->inspectBytes($peBytes, 'doc.pdf.exe', 'application/x-dosexec');
        $this->assertSame('pe_executable', $peRes['category']);
        $this->assertTrue($peRes['metadata']['valid_pe_header']);
        $this->assertSame('x64 (AMD64)', $peRes['metadata']['architecture']);

        // 3. Zip Archive with path-traversal and executable inside
        $tmpZip = tempnam(sys_get_temp_dir(), 'ts_ztest_');
        $zip = new ZipArchive();
        $zip->open($tmpZip, ZipArchive::OVERWRITE);
        $zip->addFromString('../../evil.ps1', 'powershell -EncodedCommand ZQBjAGgAbwA=');
        $zip->close();
        $zipBytes = (string) file_get_contents($tmpZip);
        @unlink($tmpZip);

        $zipRes = $inspector->inspectBytes($zipBytes, 'bundle.zip', 'application/zip');
        $this->assertSame('archive_zip', $zipRes['category']);
        $this->assertContains('archive_path_traversal', $zipRes['risk_signals']);
        $this->assertContains('archive_contains_executable_or_script', $zipRes['risk_signals']);
    }

    public function testQuarantinePipelineAdaptersRiskAndWebhookSsrf(): void
    {
        // Retired community adapters fail closed with disabled status and zero network calls
        $mb = new MalwareBazaarAdapter(new HttpTransport(static fn () => [
            'status' => 200, 'headers' => [], 'body' => json_encode(['query_status' => 'hash_not_found']), 'error' => null, 'timed_out' => false,
        ]));
        $mbRes = $mb->lookup('sha256', str_repeat('a', 64), ['organization_id' => 1, 'api_key' => 'k']);
        $this->assertSame('disabled', $mbRes->status);
        $this->assertTrue($mbRes->isHistorical);

        $tf = new ThreatFoxAdapter(new HttpTransport(static fn () => [
            'status' => 200, 'headers' => [], 'body' => json_encode(['query_status' => 'ok', 'data' => [['id' => '99', 'malware_printable' => 'LummaStealer', 'confidence_level' => 95]]]), 'error' => null, 'timed_out' => false,
        ]));
        $tfRes = $tf->lookup('domain', 'c2.example', ['organization_id' => 1, 'api_key' => 'k']);
        $this->assertSame('disabled', $tfRes->status);
        $tfHist = $tf->normalizeResponse(['query_status' => 'ok', 'data' => [['id' => '99', 'malware_printable' => 'LummaStealer', 'confidence_level' => 95]]], 'domain', 'c2.example');
        $this->assertSame('success', $tfHist->status);
        $this->assertTrue($tfHist->isHistorical);

        $uh = new UrlhausAdapter(new HttpTransport(static fn () => [
            'status' => 503, 'headers' => [], 'body' => '', 'error' => null, 'timed_out' => false,
        ]));
        $uhRes = $uh->lookup('url', 'http://bad.example/a.exe', ['organization_id' => 1, 'api_key' => 'k']);
        $this->assertSame('disabled', $uhRes->status);

        // Explainable classification score
        $classifier = new ClassificationService($this->createStub(Database::class));
        $risk = $classifier->assessExplainableRisk([
            ['category' => 'authentication', 'title' => 'SPF fail', 'risk_points' => 20],
            ['category' => 'url', 'title' => 'IP-literal URL', 'risk_points' => 15],
        ]);
        $this->assertSame(35, $risk['total_score']);
        $this->assertSame('medium', $risk['advisory_severity']);

        // Webhook SSRF block on loopback target
        $wh = new WebhookService($this->createStub(Database::class), new Config(dirname(__DIR__, 2)));
        $this->expectException(ValidationException::class);
        $wh->registerWebhook(1, 1, 'Internal Trap', 'https://127.0.0.1/hook', ['verdict.malicious'], 'supersecretkey123');
    }
}
