<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Modules\Reports\ReportService;

final class Phase4ReportAssuranceTest extends TestCase
{
    public function testSourceAttributionsIncludeRequiredVendorNotices(): void
    {
        $joined = implode("\n", ReportService::sourceAttributions());
        $this->assertStringContainsString('not endorsed or certified by the NVD', $joined);
        $this->assertStringContainsString('IPinfo Lite', $joined);
        $this->assertStringContainsString('CC BY-SA 4.0', $joined);
        $this->assertStringContainsString('CIRCL Hashlookup', $joined);
        $this->assertStringContainsString('FIRST', $joined);
        $this->assertStringContainsString('Historical — provider retired', $joined);
    }
}
