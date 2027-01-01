<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Dashboard;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Jobs\JobRepository;

/**
 * Safe, bounded operational health check service distinguishing:
 * healthy | degraded | unhealthy | not_configured.
 * External provider outages never mark the local platform unhealthy.
 */
final class HealthService
{
    public const HEALTHY = 'healthy';
    public const DEGRADED = 'degraded';
    public const UNHEALTHY = 'unhealthy';
    public const NOT_CONFIGURED = 'not_configured';

    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
        private readonly JobRepository $jobs
    ) {
    }

    /** @return array{overall: string, checked_at_utc: string, checks: list<array{name: string, status: string, detail: string}>} */
    public function evaluate(?int $organizationId = null): array
    {
        $checks = [];
        $hasUnhealthy = false;
        $hasDegraded = false;

        // 1. Database & latest migration
        try {
            $this->db->fetchOne('SELECT 1 AS ok');
            $mig = $this->db->fetchOne('SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1');
            $checks[] = [
                'name' => 'Database & Schema',
                'status' => self::HEALTHY,
                'detail' => 'Connected. Latest migration: ' . ($mig['version'] ?? 'none'),
            ];
        } catch (\Throwable) {
            $hasUnhealthy = true;
            $checks[] = ['name' => 'Database & Schema', 'status' => self::UNHEALTHY, 'detail' => 'Database connectivity check failed.'];
        }

        // 2. Quarantine storage availability & free space
        $quarantine = $this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine'));
        if (!is_dir($quarantine) || !is_writable($quarantine)) {
            $hasUnhealthy = true;
            $checks[] = ['name' => 'Quarantine Storage', 'status' => self::UNHEALTHY, 'detail' => 'Quarantine directory is missing or not writable.'];
        } else {
            $freeBytes = @disk_free_space($quarantine);
            $freeMb = $freeBytes !== false ? (int) floor($freeBytes / 1048576) : -1;
            $status = ($freeMb >= 0 && $freeMb < 256) ? self::DEGRADED : self::HEALTHY;
            if ($status === self::DEGRADED) {
                $hasDegraded = true;
            }
            $checks[] = [
                'name' => 'Quarantine Storage',
                'status' => $status,
                'detail' => $freeMb >= 0 ? sprintf('Writable. Free space: %d MB', $freeMb) : 'Writable (free space unavailable).',
            ];
        }

        // 3. Job queue & dead letters
        try {
            $q = $this->jobs->getQueueStats($organizationId);
            $dead = (int) ($q['counts']['dead_letter'] ?? 0);
            $queued = (int) ($q['counts']['queued'] ?? 0);
            $qStatus = $dead > 0 ? self::DEGRADED : self::HEALTHY;
            if ($qStatus === self::DEGRADED) {
                $hasDegraded = true;
            }
            $checks[] = [
                'name' => 'Background Job Queue',
                'status' => $qStatus,
                'detail' => sprintf('Queued: %d · Running: %d · Dead-letter: %d', $queued, (int) ($q['counts']['running'] ?? 0), $dead),
            ];
        } catch (\Throwable) {
            $checks[] = ['name' => 'Background Job Queue', 'status' => self::NOT_CONFIGURED, 'detail' => 'Run migration 014 to enable unified queue telemetry.'];
        }

        // 4. Worker heartbeat
        try {
            $workers = $this->jobs->listWorkers();
            if ($workers === []) {
                $checks[] = ['name' => 'Worker Heartbeat', 'status' => self::NOT_CONFIGURED, 'detail' => 'No worker heartbeats recorded yet. Run php bin/worker.php.'];
            } else {
                $latestTs = strtotime((string) $workers[0]['last_heartbeat_at'] . ' UTC') ?: 0;
                $ageSec = max(0, time() - $latestTs);
                $wStatus = $ageSec > 600 ? self::DEGRADED : self::HEALTHY;
                if ($wStatus === self::DEGRADED) {
                    $hasDegraded = true;
                }
                $checks[] = [
                    'name' => 'Worker Heartbeat',
                    'status' => $wStatus,
                    'detail' => sprintf('%d worker(s) tracked; latest heartbeat %ds ago.', count($workers), $ageSec),
                ];
            }
        } catch (\Throwable) {
            $checks[] = ['name' => 'Worker Heartbeat', 'status' => self::NOT_CONFIGURED, 'detail' => 'Heartbeat table not available yet.'];
        }

        // 5. External provider circuit state (never degrades core local platform to unhealthy)
        if ($organizationId !== null) {
            try {
                $openRow = $this->db->fetchOne(
                    'SELECT COUNT(*) AS cnt FROM external_providers WHERE organization_id = ? AND circuit_open_until IS NOT NULL AND circuit_open_until > ?',
                    [$organizationId, gmdate('Y-m-d H:i:s')]
                );
                $openCount = (int) ($openRow['cnt'] ?? 0);
                if ($openCount > 0) {
                    $hasDegraded = true;
                }
                $checks[] = [
                    'name' => 'External Intelligence Providers',
                    'status' => $openCount > 0 ? self::DEGRADED : self::HEALTHY,
                    'detail' => $openCount > 0 ? "{$openCount} provider circuit breaker(s) open (local investigation remains operational)." : 'No provider circuit breakers open.',
                ];
            } catch (\Throwable) {
                $checks[] = ['name' => 'External Intelligence Providers', 'status' => self::NOT_CONFIGURED, 'detail' => 'Provider telemetry unavailable.'];
            }
        }

        $overall = $hasUnhealthy ? self::UNHEALTHY : ($hasDegraded ? self::DEGRADED : self::HEALTHY);
        return [
            'overall' => $overall,
            'checked_at_utc' => gmdate('Y-m-d H:i:s'),
            'checks' => $checks,
        ];
    }
}
