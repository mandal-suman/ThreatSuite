<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\IOCVault;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Local tenant-scoped IOC watchlist monitoring new ThreatSuite observations only.
 * Does NOT perform continuous external lookups or imply global Internet monitoring.
 */
final class IocWatchlistService
{
    public function __construct(private readonly Database $db)
    {
    }

    public function add(int $organizationId, string $indicatorType, string $rawValue, string $label, ?string $reason, string $expiresAtUtc, int $actorUserId): string
    {
        $norm = IocNormalizer::normalize($indicatorType, $rawValue);
        $expiresTs = strtotime($expiresAtUtc . ' UTC');
        if ($expiresTs === false || $expiresTs <= time()) {
            throw new ValidationException('Watchlist expiry must be a valid future UTC timestamp.');
        }

        $uid = AuditService::uuidV4();
        $this->db->execute(
            'INSERT INTO ioc_watchlists (
                watchlist_uid, organization_id, indicator_type, normalized_value,
                label, reason, created_by, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uid, $organizationId, $norm['type'], $norm['normalized'],
                mb_substr(trim($label) ?: $norm['normalized'], 0, 160),
                $reason !== null ? mb_substr(trim($reason), 0, 500) : null,
                $actorUserId, gmdate('Y-m-d H:i:s', $expiresTs), gmdate('Y-m-d H:i:s'),
            ]
        );
        return $uid;
    }

    /** @return list<array<string, mixed>> */
    public function matchActive(int $organizationId, string $indicatorType, string $normalizedValue): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $rows = $this->db->fetchAll(
            'SELECT * FROM ioc_watchlists
             WHERE organization_id = ? AND indicator_type = ? AND normalized_value = ? AND expires_at > ?',
            [$organizationId, $indicatorType, $normalizedValue, $now]
        );
        foreach ($rows as $r) {
            $this->db->execute(
                'UPDATE ioc_watchlists SET match_count = match_count + 1, last_matched_at = ? WHERE id = ?',
                [$now, (int) $r['id']]
            );
        }
        return $rows;
    }
}
