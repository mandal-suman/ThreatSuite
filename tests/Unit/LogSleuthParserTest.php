<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\LogSleuth\LogSleuthParser;
use ThreatSuite\Modules\LogSleuth\LogSleuthRepository;

final class LogSleuthParserTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/ts_ls_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0750, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }

    public function testParsesLinuxAuthLogDetectsBruteForceAndNormalizesTimezoneToUtc(): void
    {
        $log = implode("\n", [
            'Dec  1 10:00:00 bastion sshd[1201]: Failed password for invalid user admin from 203.0.113.55 port 51200 ssh2',
            'Dec  1 10:00:10 bastion sshd[1202]: Failed password for invalid user admin from 203.0.113.55 port 51201 ssh2',
            'Dec  1 10:00:20 bastion sshd[1203]: Failed password for root from 203.0.113.55 port 51202 ssh2',
            'Dec  1 10:00:30 bastion sshd[1204]: Failed password for root from 203.0.113.55 port 51203 ssh2',
            'Dec  1 10:00:40 bastion sshd[1205]: Failed password for deploy from 203.0.113.55 port 51204 ssh2',
            'Dec  1 10:01:00 bastion sshd[1206]: Accepted publickey for ops from 198.51.100.12 port 40000 ssh2',
            'MALFORMED_UNPARSEABLE_LINE',
        ]);
        $file = $this->tmpDir . '/auth.log';
        file_put_contents($file, $log);

        $parser = new LogSleuthParser();
        $res = $parser->parseFile($file, [
            'organization_id' => 1,
            'case_id' => 2,
            'artifact_id' => 3,
            'format' => 'auto',
            'assumed_timezone' => 'Asia/Kolkata', // +05:30 -> 10:00:00 IST == 04:30:00 UTC
            'auth_fail_threshold' => 5,
            'auth_fail_window_seconds' => 300,
        ]);

        $this->assertSame('partial', $res->status);
        $data = $res->structuredData;
        $this->assertSame('linux_auth', $data['parser_format']);
        $this->assertSame(7, $data['total_lines']);
        $this->assertSame(6, $data['parsed_lines']);
        $this->assertSame(1, $data['skipped_lines']);
        $this->assertCount(1, $data['sample_errors']);
        $this->assertSame(7, $data['sample_errors'][0]['line_number']);

        // Verify UTC conversion from Asia/Kolkata (-05:30)
        $this->assertStringEndsWith('04:30:00', $data['events'][0]['occurred_at_utc']);

        $rules = array_column($data['detections'], 'rule');
        $this->assertContains('auth_failure_burst_by_ip', $rules);
    }

    public function testParsesNginxAccessAndDetectsAutomationAndErrorSpikes(): void
    {
        $lines = [];
        for ($i = 1; $i <= 11; $i++) {
            $lines[] = sprintf(
                '198.51.100.99 - - [01/Dec/2026:11:00:%02d +0000] "GET /admin/login HTTP/1.1" 404 153 "-" "sqlmap/1.8"',
                $i
            );
        }
        $lines[] = '198.51.100.99 - - [01/Dec/2026:11:01:00 +0000] "DELETE /api/item HTTP/1.1" 403 120 "-" "Mozilla/5.0"';

        $file = $this->tmpDir . '/nginx.log';
        file_put_contents($file, implode("\n", $lines));

        $parser = new LogSleuthParser();
        $res = $parser->parseFile($file, ['format' => 'nginx_access']);

        $this->assertSame('completed', $res->status);
        $rules = array_column($res->structuredData['detections'], 'rule');
        $this->assertContains('http_4xx_5xx_spike', $rules);
        $this->assertContains('unusual_http_methods', $rules);
        $this->assertContains('known_automation_user_agent', $rules);
    }

    public function testBoundedRegexRejectsCatastrophicBacktrackingPattern(): void
    {
        $this->expectException(ValidationException::class);
        LogSleuthRepository::validateBoundedRegex('(a+)+b');
    }
}
