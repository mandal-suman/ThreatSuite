<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\LogSleuth;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;

class LogSleuthRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $analysisData
     *  @param list<array<string, mixed>> $events
     */
    public function saveAnalysisWithEvents(array $analysisData, array $events): int
    {
        return $this->db->transaction(function (Database $db) use ($analysisData, $events): int {
            $db->execute(
                'INSERT INTO logsleuth_analyses (
                    analysis_uid, organization_id, case_id, artifact_id, parser_format, parser_version, assumed_timezone,
                    total_lines, parsed_lines, skipped_lines, summary_json, detections_json,
                    extracted_indicators_json, sample_errors_json, analyzed_by, analyzed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $analysisData['analysis_uid'],
                    $analysisData['organization_id'],
                    $analysisData['case_id'],
                    $analysisData['artifact_id'],
                    $analysisData['parser_format'],
                    $analysisData['parser_version'],
                    $analysisData['assumed_timezone'],
                    $analysisData['total_lines'],
                    $analysisData['parsed_lines'],
                    $analysisData['skipped_lines'],
                    json_encode($analysisData['summary'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                    json_encode($analysisData['detections'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                    json_encode($analysisData['extracted_indicators'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                    json_encode($analysisData['sample_errors'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                    $analysisData['analyzed_by'],
                    $analysisData['analyzed_at'],
                ]
            );
            $analysisId = (int) $db->lastInsertId();

            $stmt = $db->pdo()->prepare(
                'INSERT INTO logsleuth_events (
                    organization_id, analysis_id, case_id, artifact_id, line_number,
                    raw_timestamp, occurred_at_utc, event_type, source_ip, username,
                    http_method, uri_path, http_status, user_agent, outcome, raw_line, fields_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );

            foreach ($events as $ev) {
                $stmt->execute([
                    $analysisData['organization_id'],
                    $analysisId,
                    $analysisData['case_id'],
                    $analysisData['artifact_id'],
                    $ev['line_number'],
                    $ev['raw_timestamp'],
                    $ev['occurred_at_utc'],
                    $ev['event_type'],
                    $ev['source_ip'],
                    $ev['username'],
                    $ev['http_method'],
                    $ev['uri_path'],
                    $ev['http_status'],
                    $ev['user_agent'],
                    $ev['outcome'],
                    $ev['raw_line'],
                    json_encode($ev['fields'] ?? [], JSON_UNESCAPED_SLASHES),
                ]);
            }

            return $analysisId;
        });
    }

    /** @return list<array<string, mixed>> */
    public function listForOrg(int $organizationId, int $limit = 25): array
    {
        return $this->db->fetchAll(
            'SELECT l.*, c.case_key, c.title AS case_title, a.original_filename, a.sha256_hash, u.full_name AS analyst_name
             FROM logsleuth_analyses l
             INNER JOIN cases c ON c.id = l.case_id AND c.organization_id = l.organization_id
             INNER JOIN artifacts a ON a.id = l.artifact_id AND a.organization_id = l.organization_id
             LEFT JOIN users u ON u.id = l.analyzed_by
             WHERE l.organization_id = ?
             ORDER BY l.analyzed_at DESC, l.id DESC
             LIMIT ?',
            [$organizationId, $limit]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT l.*, c.case_key, c.title AS case_title, a.artifact_uid, a.original_filename, a.sha256_hash, u.full_name AS analyst_name
             FROM logsleuth_analyses l
             INNER JOIN cases c ON c.id = l.case_id AND c.organization_id = l.organization_id
             INNER JOIN artifacts a ON a.id = l.artifact_id AND a.organization_id = l.organization_id
             LEFT JOIN users u ON u.id = l.analyzed_by
             WHERE l.analysis_uid = ? AND l.organization_id = ? LIMIT 1',
            [$uid, $organizationId]
        );
    }

    /**
     * Filter parsed log events with bounded regex support (LS-06, LS-07).
     *
     * @param array<string, string> $filters
     * @return array{items: list<array<string, mixed>>, total: int, regex_error: ?string}
     */
    public function searchEvents(int $organizationId, int $analysisId, array $filters, int $limit = 50, int $offset = 0): array
    {
        $where = ['organization_id = ?', 'analysis_id = ?'];
        $params = [$organizationId, $analysisId];

        if (!empty($filters['source_ip'])) {
            $where[] = 'source_ip = ?';
            $params[] = $filters['source_ip'];
        }
        if (!empty($filters['username'])) {
            $where[] = 'username LIKE ?';
            $params[] = '%' . $filters['username'] . '%';
        }
        if (!empty($filters['http_method'])) {
            $where[] = 'http_method = ?';
            $params[] = strtoupper($filters['http_method']);
        }
        if (!empty($filters['http_status'])) {
            $where[] = 'http_status = ?';
            $params[] = (int) $filters['http_status'];
        }
        if (!empty($filters['outcome'])) {
            $where[] = 'outcome = ?';
            $params[] = $filters['outcome'];
        }
        if (!empty($filters['uri_path'])) {
            $where[] = 'uri_path LIKE ?';
            $params[] = '%' . $filters['uri_path'] . '%';
        }
        if (!empty($filters['q'])) {
            $where[] = 'raw_line LIKE ?';
            $params[] = '%' . $filters['q'] . '%';
        }

        $whereSql = implode(' AND ', $where);
        $regex = trim((string) ($filters['regex'] ?? ''));

        if ($regex === '') {
            $countRow = $this->db->fetchOne("SELECT COUNT(*) AS cnt FROM logsleuth_events WHERE {$whereSql}", $params);
            $total = (int) ($countRow['cnt'] ?? 0);
            $items = $this->db->fetchAll(
                "SELECT * FROM logsleuth_events WHERE {$whereSql} ORDER BY line_number ASC LIMIT ? OFFSET ?",
                array_merge($params, [$limit, $offset])
            );
            return ['items' => $items, 'total' => $total, 'regex_error' => null];
        }

        // Bounded regex execution in PHP with backtrack limit protection (never DB REGEXP ReDoS or shell grep)
        self::validateBoundedRegex($regex);
        $prevLimit = ini_set('pcre.backtrack_limit', '10000');
        $compiled = '~' . str_replace('~', '\~', $regex) . '~i';

        $candidates = $this->db->fetchAll(
            "SELECT * FROM logsleuth_events WHERE {$whereSql} ORDER BY line_number ASC LIMIT 10000",
            $params
        );

        $matched = [];
        $regexError = null;
        foreach ($candidates as $row) {
            $res = @preg_match($compiled, (string) $row['raw_line']);
            if ($res === false) {
                $regexError = 'Regex execution aborted due to invalid pattern or backtrack limit.';
                break;
            }
            if ($res === 1) {
                $matched[] = $row;
            }
        }
        if ($prevLimit !== false) {
            ini_set('pcre.backtrack_limit', $prevLimit);
        }

        return [
            'items' => array_slice($matched, $offset, $limit),
            'total' => count($matched),
            'regex_error' => $regexError,
        ];
    }

    public static function validateBoundedRegex(string $pattern): void
    {
        if (mb_strlen($pattern) > 150) {
            throw new ValidationException('Regular expression must not exceed 150 characters.');
        }
        // Reject catastrophic nested quantifiers e.g. (a+)+ or (.*)*
        if (preg_match('/\([^)]*[+*][^)]*\)[+*{]/', $pattern) === 1) {
            throw new ValidationException('Potentially catastrophic nested quantifier rejected by regex safety policy.');
        }
        $compiled = '~' . str_replace('~', '\~', $pattern) . '~i';
        if (@preg_match($compiled, '') === false) {
            throw new ValidationException('Invalid regular expression syntax.');
        }
    }
}
