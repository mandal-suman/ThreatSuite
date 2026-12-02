<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Evidence\EvidenceValidator;

final class EvidenceValidatorTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/ts_evd_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0750, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }

    public function testSanitizesPathTraversalFilename(): void
    {
        $clean = EvidenceValidator::sanitizeOriginalFilename('../../../etc/passwd.log');
        $this->assertStringNotContainsString('..', $clean);
        $this->assertStringNotContainsString('/', $clean);
        $this->assertStringEndsWith('.log', $clean);
    }

    public function testAcceptsValidEmlFile(): void
    {
        $file = $this->tmpDir . '/sample.eml';
        file_put_contents($file, "From: sender@example.com\r\nTo: target@example.org\r\nSubject: Test\r\n\r\nHello world\r\n");

        $validator = new EvidenceValidator();
        $res = $validator->validateFile(
            'suspicious.eml',
            $file,
            filesize($file),
            10485760,
            ['eml', 'log', 'txt', 'csv', 'json'],
            ['text/plain', 'message/rfc822']
        );

        $this->assertSame('suspicious.eml', $res['original_filename']);
        $this->assertSame('eml', $res['extension']);
    }

    public function testRejectsPhpScriptDisguisedAsTxt(): void
    {
        $file = $this->tmpDir . '/evil.txt';
        file_put_contents($file, "<?php system(\$_GET['cmd']); ?>");

        $validator = new EvidenceValidator();
        $this->expectException(ValidationException::class);
        $validator->validateFile(
            'notes.txt',
            $file,
            filesize($file),
            10485760,
            ['eml', 'log', 'txt'],
            ['text/plain', 'text/x-php']
        );
    }

    public function testRejectsElfBinaryDisguisedAsLog(): void
    {
        $file = $this->tmpDir . '/elf.log';
        file_put_contents($file, "\x7fELF\x02\x01\x01\x00" . str_repeat("\x00", 32));

        $validator = new EvidenceValidator();
        $this->expectException(ValidationException::class);
        $validator->validateFile(
            'auth.log',
            $file,
            filesize($file),
            10485760,
            ['eml', 'log', 'txt'],
            ['text/plain', 'application/octet-stream']
        );
    }

    public function testRejectsExecutableExtensionAndCompoundExtension(): void
    {
        $file = $this->tmpDir . '/plain.txt';
        file_put_contents($file, "normal text content\n");

        $validator = new EvidenceValidator();
        try {
            $validator->validateFile('shell.php', $file, filesize($file), 10485760, ['eml', 'log', 'txt'], ['text/plain']);
            $this->fail('Expected .php extension to be rejected.');
        } catch (ValidationException $e) {
            $this->assertStringContainsString('blocked', strtolower($e->getMessage()));
        }

        $this->expectException(ValidationException::class);
        $validator->validateFile('payload.php.txt', $file, filesize($file), 10485760, ['eml', 'log', 'txt'], ['text/plain']);
    }
}
