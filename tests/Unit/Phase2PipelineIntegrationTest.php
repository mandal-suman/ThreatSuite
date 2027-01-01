<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Modules\EnvelopeX\EmailIngestionService;
use ThreatSuite\Modules\Evidence\EvidenceIntegrityService;
use ThreatSuite\Modules\Jobs\Handlers\EnvelopeXProcessJobHandler;
use ThreatSuite\Modules\Jobs\Handlers\EvidenceIntegrityJobHandler;

final class Phase2PipelineIntegrationTest extends TestCase
{
    public function testEnvelopeXJobHandlerValidatesRequiredIdentifiers(): void
    {
        $handler = new EnvelopeXProcessJobHandler($this->createStub(EmailIngestionService::class));
        $this->assertSame('envelopex.process', $handler->jobType());

        $this->expectException(\InvalidArgumentException::class);
        $handler->handle(['organization_id' => 0, 'job_uid' => 'j1'], ['submission_id' => 5]);
    }

    public function testEvidenceIntegrityJobHandlerExposesType(): void
    {
        $audit = new \ThreatSuite\Modules\Audit\AuditService(
            $this->createStub(\ThreatSuite\Modules\Audit\AuditRepository::class),
            new \ThreatSuite\Core\Logger(sys_get_temp_dir())
        );
        $integrity = new EvidenceIntegrityService(
            $this->createStub(\ThreatSuite\Core\Database::class),
            new \ThreatSuite\Core\Config(dirname(__DIR__, 2)),
            $audit
        );
        $handler = new EvidenceIntegrityJobHandler($integrity);
        $this->assertSame('evidence.verify_batch', $handler->jobType());
    }
}
