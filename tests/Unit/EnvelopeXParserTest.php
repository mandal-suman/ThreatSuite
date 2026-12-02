<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXParser;

final class EnvelopeXParserTest extends TestCase
{
    public function testParsesMultipartEmlExtractsUrlsAttachmentsAndFindings(): void
    {
        $eml = implode("\r\n", [
            'From: "PayPal Support <security@paypal.com>" <spoof@attacker-mail.example>',
            'Reply-To: collector@reply-trap.example',
            'Return-Path: <bounce@mailer-infra.example>',
            'To: victim@corp.example',
            'Subject: Urgent Account Verification',
            'Date: Tue, 01 Dec 2026 09:30:00 +0000',
            'Message-ID: <msg-123@attacker-mail.example>',
            'Received: from relay2.attacker-mail.example (198.51.100.77) by mx.corp.example; Tue, 01 Dec 2026 09:30:05 +0000',
            'Received: from internal (10.0.0.5) by relay2.attacker-mail.example; Tue, 01 Dec 2026 09:29:50 +0000',
            'Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=bounce@mailer-infra.example; dkim=none; dmarc=fail',
            'MIME-Version: 1.0',
            'Content-Type: multipart/mixed; boundary="BOUND123"',
            '',
            '--BOUND123',
            'Content-Type: text/html; charset=utf-8',
            'Content-Transfer-Encoding: 7bit',
            '',
            '<html><body><p>Click <a href="http://198.51.100.88/login?id=99">https://paypal.com/verify</a></p></body></html>',
            '--BOUND123',
            'Content-Type: application/octet-stream; name="invoice.txt"',
            'Content-Disposition: attachment; filename="invoice.txt"',
            'Content-Transfer-Encoding: base64',
            '',
            base64_encode('Invoice payload sample'),
            '--BOUND123--',
        ]);

        $parser = new EnvelopeXParser();
        $result = $parser->parseRawContent($eml, ['organization_id' => 1, 'case_id' => 4, 'artifact_id' => 9]);

        $this->assertSame('completed', $result->status);
        $data = $result->structuredData;

        $this->assertSame('spoof@attacker-mail.example', $data['from']['email']);
        $this->assertSame('fail', $data['auth_summary']['spf']['verdict']);
        $this->assertSame('fail', $data['auth_summary']['dmarc']['verdict']);
        $this->assertCount(2, $data['received_hops']);
        $this->assertCount(2, $data['ips']);
        $this->assertCount(1, $data['urls']);
        $this->assertSame('http://198.51.100.88/login?id=99', $data['urls'][0]['url']);
        $this->assertContains('ip_literal_host', $data['urls'][0]['signals']);
        $this->assertContains('anchor_text_domain_mismatch', $data['urls'][0]['signals']);

        $this->assertCount(1, $data['attachments']);
        $this->assertSame('invoice.txt', $data['attachments'][0]['filename']);
        $this->assertSame(hash('sha256', 'Invoice payload sample'), $data['attachments'][0]['sha256']);

        $findingCodes = array_column($result->findings, 'code');
        $this->assertContains('sender_return_path_mismatch', $findingCodes);
        $this->assertContains('suspicious_reply_to', $findingCodes);
        $this->assertContains('display_name_email_spoof', $findingCodes);
        $this->assertContains('auth_spf_failure', $findingCodes);
        $this->assertContains('auth_dmarc_failure', $findingCodes);
        $this->assertContains('url_obfuscation_signals', $findingCodes);
        $this->assertContains('attachment_present', $findingCodes);
    }
}
