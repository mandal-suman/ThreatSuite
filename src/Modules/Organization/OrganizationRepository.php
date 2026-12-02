<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Organization;

use ThreatSuite\Core\Database;

class OrganizationRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    public function countOrganizations(): int
    {
        $row = $this->db->fetchOne('SELECT COUNT(*) AS cnt FROM organizations');
        return (int) ($row['cnt'] ?? 0);
    }

    /** @return list<array<string, mixed>> */
    public function listAll(): array
    {
        return $this->db->fetchAll('SELECT * FROM organizations ORDER BY created_at DESC');
    }

    /** @return array<string, mixed>|null */
    public function findById(int $id): ?array
    {
        return $this->db->fetchOne('SELECT * FROM organizations WHERE id = ? LIMIT 1', [$id]);
    }

    /** @return array<string, mixed>|null */
    public function findBySlug(string $slug): ?array
    {
        return $this->db->fetchOne('SELECT * FROM organizations WHERE slug = ? LIMIT 1', [$slug]);
    }

    /** @param array<string, mixed> $data */
    public function create(array $data): int
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO organizations (org_uid, name, slug, contact_email, website, timezone, locale, status, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $data['org_uid'],
                $data['name'],
                $data['slug'],
                $data['contact_email'],
                $data['website'],
                $data['timezone'],
                $data['locale'],
                $data['status'] ?? 'active',
                $now,
                $now,
            ]
        );
        return (int) $this->db->lastInsertId();
    }

    /** @param array<string, mixed> $data */
    public function updateProfile(int $id, array $data): void
    {
        $this->db->execute(
            'UPDATE organizations SET name = ?, contact_email = ?, website = ?, timezone = ?, locale = ?, updated_at = ? WHERE id = ?',
            [
                $data['name'],
                $data['contact_email'],
                $data['website'],
                $data['timezone'],
                $data['locale'],
                gmdate('Y-m-d H:i:s'),
                $id,
            ]
        );
    }

    public function updateLogo(int $id, string $storageKey, string $mimeType): void
    {
        $this->db->execute(
            'UPDATE organizations SET logo_storage_key = ?, logo_mime_type = ?, updated_at = ? WHERE id = ?',
            [$storageKey, $mimeType, gmdate('Y-m-d H:i:s'), $id]
        );
    }

    public function updateStatus(int $id, string $status): void
    {
        $this->db->execute(
            'UPDATE organizations SET status = ?, updated_at = ? WHERE id = ?',
            [$status, gmdate('Y-m-d H:i:s'), $id]
        );
    }

    /** @return array<string, string> */
    public function getSettings(int $organizationId): array
    {
        $rows = $this->db->fetchAll(
            'SELECT setting_key, setting_value FROM organization_settings WHERE organization_id = ?',
            [$organizationId]
        );
        $settings = [];
        foreach ($rows as $row) {
            $settings[(string) $row['setting_key']] = (string) $row['setting_value'];
        }
        return $settings;
    }

    public function upsertSetting(int $organizationId, string $key, string $value, ?int $actorUserId): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $existing = $this->db->fetchOne(
            'SELECT id, setting_value FROM organization_settings WHERE organization_id = ? AND setting_key = ?',
            [$organizationId, $key]
        );
        $prevValue = $existing !== null ? (string) $existing['setting_value'] : null;

        if ($prevValue === $value) {
            return;
        }

        if ($existing === null) {
            $this->db->execute(
                'INSERT INTO organization_settings (organization_id, setting_key, setting_value, updated_by, updated_at)
                 VALUES (?, ?, ?, ?, ?)',
                [$organizationId, $key, $value, $actorUserId, $now]
            );
        } else {
            $this->db->execute(
                'UPDATE organization_settings SET setting_value = ?, updated_by = ?, updated_at = ? WHERE id = ?',
                [$value, $actorUserId, $now, (int) $existing['id']]
            );
        }

        $this->db->execute(
            'INSERT INTO organization_settings_history (organization_id, setting_key, previous_value, new_value, changed_by, changed_at)
             VALUES (?, ?, ?, ?, ?, ?)',
            [$organizationId, $key, $prevValue, $value, $actorUserId, $now]
        );
    }

    /** @return list<array<string, mixed>> */
    public function getSettingsHistory(int $organizationId, int $limit = 50): array
    {
        return $this->db->fetchAll(
            'SELECT h.*, u.full_name AS actor_name
             FROM organization_settings_history h
             LEFT JOIN users u ON u.id = h.changed_by
             WHERE h.organization_id = ?
             ORDER BY h.changed_at DESC, h.id DESC
             LIMIT ?',
            [$organizationId, $limit]
        );
    }
}
