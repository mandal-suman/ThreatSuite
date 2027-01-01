<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Dashboard;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Saved searches and investigation views storing versioned allowlisted JSON definitions (never raw SQL).
 * Execution always re-evaluates the caller's current tenant & RBAC permissions.
 */
final class SavedSearchService
{
    public const SCOPES = ['cases', 'artifacts', 'findings', 'iocs', 'correlations', 'reports', 'logsleuth'];
    public const ALLOWED_OPERATORS = ['eq', 'neq', 'contains', 'in', 'gte', 'lte'];
    public const ALLOWED_FIELDS = [
        'q', 'status', 'severity', 'source_module', 'source_kind', 'disposition',
        'indicator_type', 'threat_level', 'tlp', 'case_id', 'date_from', 'date_to',
        'src_ip', 'username', 'http_method', 'http_status',
    ];

    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $definition */
    public function save(int $organizationId, int $ownerUserId, string $name, string $scopeType, string $visibility, array $definition): string
    {
        $cleanName = trim($name);
        if (strlen($cleanName) < 2) {
            throw new ValidationException('Saved search name must be at least 2 characters.');
        }
        if (!in_array($scopeType, self::SCOPES, true)) {
            throw new ValidationException("Unsupported saved search scope '{$scopeType}'.");
        }
        $vis = in_array($visibility, ['private', 'organization'], true) ? $visibility : 'private';
        $sanitized = self::validateDefinition($definition);

        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO saved_searches (
                search_uid, organization_id, owner_user_id, name, scope_type, visibility,
                query_version, query_definition_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, \'1.0\', ?, ?, ?)',
            [$uid, $organizationId, $ownerUserId, mb_substr($cleanName, 0, 120), $scopeType, $vis, json_encode($sanitized, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), $now, $now]
        );
        return $uid;
    }

    /** @return list<array<string, mixed>> */
    public function listAccessible(int $organizationId, int $userId, ?string $scopeType = null): array
    {
        if ($scopeType !== null && in_array($scopeType, self::SCOPES, true)) {
            return $this->db->fetchAll(
                "SELECT * FROM saved_searches
                 WHERE organization_id = ? AND scope_type = ? AND (owner_user_id = ? OR visibility = 'organization')
                 ORDER BY name ASC",
                [$organizationId, $scopeType, $userId]
            );
        }
        return $this->db->fetchAll(
            "SELECT * FROM saved_searches
             WHERE organization_id = ? AND (owner_user_id = ? OR visibility = 'organization')
             ORDER BY scope_type ASC, name ASC",
            [$organizationId, $userId]
        );
    }

    /**
     * Validate filter definitions strictly against allowlisted fields and operators.
     *
     * @param array<string, mixed> $definition
     * @return list<array{field: string, op: string, value: string}>
     */
    public static function validateDefinition(array $definition): array
    {
        $clean = [];
        foreach (array_slice($definition, 0, 20) as $key => $item) {
            if (is_array($item) && isset($item['field'], $item['op'], $item['value'])) {
                $field = (string) $item['field'];
                $op = (string) $item['op'];
                $val = (string) $item['value'];
            } elseif (is_string($key) && (is_string($item) || is_numeric($item))) {
                $field = $key;
                $op = 'eq';
                $val = (string) $item;
            } else {
                throw new ValidationException('Invalid saved search filter entry.');
            }

            if (!in_array($field, self::ALLOWED_FIELDS, true)) {
                throw new ValidationException("Disallowed filter field '{$field}'.");
            }
            if (!in_array($op, self::ALLOWED_OPERATORS, true)) {
                throw new ValidationException("Disallowed filter operator '{$op}'.");
            }
            $clean[] = ['field' => $field, 'op' => $op, 'value' => mb_substr(trim($val), 0, 256)];
        }
        return $clean;
    }
}
