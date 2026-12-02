<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\IOCVault;

use ThreatSuite\Contracts\IocSightingDto;
use ThreatSuite\Contracts\IocSightingRecorderInterface;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditRedactor;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class IocVaultService implements IocSightingRecorderInterface
{
    public function __construct(
        private readonly IocRepository $repo,
        private readonly CaseService $caseService,
        private readonly RbacService $rbac,
        private readonly AuditService $audit
    ) {
    }

    /** @param array<string, mixed> $input
     *  @return array{ioc_id: int, ioc_uid: string, created: bool}
     */
    public function createOrUpdateManual(AuthContext $ctx, array $input, Request $request): array
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'ioc');
        $orgId = (int) $ctx->organizationId;

        $normalized = IocNormalizer::normalize(
            (string) ($input['indicator_type'] ?? ''),
            (string) ($input['value'] ?? '')
        );

        $threatLevel = strtolower(trim((string) ($input['threat_level'] ?? 'medium')));
        $confidence = max(0, min(100, (int) ($input['confidence'] ?? 50)));
        $tlp = strtoupper(trim((string) ($input['tlp'] ?? 'TLP:AMBER')));
        $sourceProvider = trim((string) ($input['source_provider'] ?? 'local_analyst'));
        $sourceRef = trim((string) ($input['source_reference'] ?? ''));
        $notes = trim((string) ($input['analyst_notes'] ?? ''));
        $rawTags = trim((string) ($input['tags'] ?? ''));
        $tags = array_values(array_filter(array_map('trim', explode(',', $rawTags))));

        if (!in_array($threatLevel, IocNormalizer::THREAT_LEVELS, true)) {
            throw new ValidationException('Invalid threat level.', ['threat_level' => 'Select a valid threat level.']);
        }
        if (!in_array($tlp, IocNormalizer::TLP_LEVELS, true)) {
            throw new ValidationException('Invalid TLP marking.', ['tlp' => 'Select a valid TLP marking.']);
        }

        $caseId = !empty($input['case_id']) ? (int) $input['case_id'] : null;
        if ($caseId !== null) {
            $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        }

        $now = gmdate('Y-m-d H:i:s');
        $res = $this->repo->upsertCanonicalIoc([
            'organization_id' => $orgId,
            'indicator_type' => $normalized['type'],
            'original_value' => $normalized['original'],
            'normalized_value' => $normalized['normalized'],
            'is_private_or_reserved' => $normalized['is_private_or_reserved'],
            'threat_level' => $threatLevel,
            'confidence' => $confidence,
            'tlp' => $tlp,
            'disposition' => 'active',
            'tags' => $tags,
            'source_provider' => $sourceProvider !== '' ? mb_substr($sourceProvider, 0, 100) : 'local_analyst',
            'source_reference' => $sourceRef !== '' ? mb_substr($sourceRef, 0, 255) : null,
            'ingestion_method' => 'manual',
            'first_seen_at' => $now,
            'last_seen_at' => $now,
            'analyst_notes' => $notes !== '' ? $notes : null,
            'actor_user_id' => $ctx->userId,
        ]);

        if ($caseId !== null) {
            $this->repo->recordSightingIdempotent(
                $orgId,
                $res['ioc_id'],
                $caseId,
                null,
                'iocvault',
                $normalized['original'],
                $normalized['normalized'],
                'manual_case_link',
                null,
                $now,
                $ctx->userId
            );
        }

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'ioc_vault',
            $res['created'] ? 'ioc.create' : 'ioc.sighting_merge',
            'success',
            $request,
            'ioc',
            $res['ioc_uid'],
            $caseId,
            null,
            [
                'type' => $normalized['type'],
                'normalized_value' => $normalized['normalized'],
                'tlp' => $tlp,
                'threat_level' => $threatLevel,
            ],
            null,
            $ctx->sessionRef
        );

        return $res;
    }

    /** @param list<IocSightingDto> $sightings */
    public function recordSightings(array $sightings, int $actorUserId): int
    {
        $count = 0;
        foreach ($sightings as $s) {
            $norm = IocNormalizer::normalize($s->indicatorType, $s->originalValue);
            $res = $this->repo->upsertCanonicalIoc([
                'organization_id' => $s->organizationId,
                'indicator_type' => $norm['type'],
                'original_value' => $s->originalValue,
                'normalized_value' => $norm['normalized'],
                'is_private_or_reserved' => $norm['is_private_or_reserved'],
                'threat_level' => 'info',
                'confidence' => 40,
                'tlp' => 'TLP:AMBER',
                'disposition' => 'active',
                'source_provider' => $s->sourceModule,
                'ingestion_method' => in_array($s->sourceModule, ['envelopex', 'logsleuth'], true) ? $s->sourceModule : 'manual',
                'first_seen_at' => $s->observedAtUtc,
                'last_seen_at' => $s->observedAtUtc,
                'actor_user_id' => $actorUserId,
            ]);
            if ($this->repo->recordSightingIdempotent(
                $s->organizationId,
                $res['ioc_id'],
                $s->caseId,
                $s->artifactId,
                $s->sourceModule,
                $s->originalValue,
                $norm['normalized'],
                $s->fieldContext,
                $s->lineReference,
                $s->observedAtUtc,
                $actorUserId
            )) {
                $count++;
            }
        }
        return $count;
    }

    /**
     * Dry-run preview of CSV or JSON import (IOC-09).
     *
     * @return array{
     *   total_rows: int,
     *   valid_rows: list<array<string, mixed>>,
     *   rejected_rows: list<array{row_num: int, raw: string, reason: string}>,
     *   existing_duplicates: int,
     *   new_count: int
     * }
     */
    public function previewImport(int $organizationId, string $format, string $rawContent, string $defaultTlp = 'TLP:AMBER'): array
    {
        $format = strtolower(trim($format));
        if (!in_array($format, ['csv', 'json'], true)) {
            throw new ValidationException('Supported import formats are CSV and JSON.');
        }
        if (!in_array($defaultTlp, IocNormalizer::TLP_LEVELS, true)) {
            $defaultTlp = 'TLP:AMBER';
        }

        $parsedRows = $format === 'csv'
            ? $this->parseCsvRows($rawContent)
            : $this->parseJsonRows($rawContent);

        $valid = [];
        $rejected = [];
        $seenInBatch = [];
        $existingDupes = 0;

        foreach ($parsedRows as $idx => $row) {
            $rowNum = $idx + 1;
            $type = strtolower(trim((string) ($row['indicator_type'] ?? $row['type'] ?? '')));
            $value = trim((string) ($row['value'] ?? $row['indicator'] ?? ''));

            try {
                $norm = IocNormalizer::normalize($type, $value);
                $batchKey = $norm['type'] . '|' . $norm['normalized'];
                if (isset($seenInBatch[$batchKey])) {
                    $existingDupes++;
                    continue;
                }
                $seenInBatch[$batchKey] = true;

                $existing = $this->repo->findByTypeAndNormalized($organizationId, $norm['type'], $norm['normalized']);
                if ($existing !== null) {
                    $existingDupes++;
                }

                $threat = strtolower(trim((string) ($row['threat_level'] ?? $row['severity'] ?? 'medium')));
                if (!in_array($threat, IocNormalizer::THREAT_LEVELS, true)) {
                    $threat = 'medium';
                }
                $confidence = isset($row['confidence']) ? max(0, min(100, (int) $row['confidence'])) : 50;
                $tlp = strtoupper(trim((string) ($row['tlp'] ?? $defaultTlp)));
                if (!in_array($tlp, IocNormalizer::TLP_LEVELS, true)) {
                    $tlp = $defaultTlp;
                }

                $firstSeen = $this->parseOptionalUtcDate((string) ($row['first_seen'] ?? $row['first_seen_at'] ?? '')) ?? gmdate('Y-m-d H:i:s');
                $lastSeen = $this->parseOptionalUtcDate((string) ($row['last_seen'] ?? $row['last_seen_at'] ?? '')) ?? $firstSeen;
                if (strcmp($lastSeen, $firstSeen) < 0) {
                    $lastSeen = $firstSeen;
                }

                $tagsRaw = $row['tags'] ?? '';
                $tags = is_array($tagsRaw)
                    ? array_values(array_filter(array_map('strval', $tagsRaw)))
                    : array_values(array_filter(array_map('trim', explode(';', str_replace(',', ';', (string) $tagsRaw)))));

                $valid[] = [
                    'indicator_type' => $norm['type'],
                    'original_value' => $norm['original'],
                    'normalized_value' => $norm['normalized'],
                    'is_private_or_reserved' => $norm['is_private_or_reserved'],
                    'threat_level' => $threat,
                    'confidence' => $confidence,
                    'tlp' => $tlp,
                    'tags' => $tags,
                    'source_provider' => mb_substr(trim((string) ($row['source'] ?? $row['source_provider'] ?? $format . '_import')), 0, 100),
                    'source_reference' => mb_substr(trim((string) ($row['reference'] ?? $row['source_reference'] ?? '')), 0, 255) ?: null,
                    'first_seen_at' => $firstSeen,
                    'last_seen_at' => $lastSeen,
                    'is_existing' => $existing !== null,
                ];
            } catch (ValidationException $e) {
                $rejected[] = [
                    'row_num' => $rowNum,
                    'raw' => mb_substr($type . ': ' . $value, 0, 140),
                    'reason' => $e->getMessage(),
                ];
            }
        }

        return [
            'total_rows' => count($parsedRows),
            'valid_rows' => $valid,
            'rejected_rows' => $rejected,
            'existing_duplicates' => $existingDupes,
            'new_count' => count(array_filter($valid, static fn (array $r): bool => !$r['is_existing'])),
        ];
    }

    /** @return array{batch_uid: string, imported: int, updated: int, rejected: int} */
    public function commitImport(AuthContext $ctx, string $format, string $rawContent, string $defaultTlp, Request $request): array
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'ioc_import');
        $orgId = (int) $ctx->organizationId;
        $preview = $this->previewImport($orgId, $format, $rawContent, $defaultTlp);

        $batchUid = AuditService::uuidV4();
        $imported = 0;
        $updated = 0;

        foreach ($preview['valid_rows'] as $row) {
            $res = $this->repo->upsertCanonicalIoc([
                'organization_id' => $orgId,
                'indicator_type' => $row['indicator_type'],
                'original_value' => $row['original_value'],
                'normalized_value' => $row['normalized_value'],
                'is_private_or_reserved' => $row['is_private_or_reserved'],
                'threat_level' => $row['threat_level'],
                'confidence' => $row['confidence'],
                'tlp' => $row['tlp'],
                'tags' => $row['tags'],
                'source_provider' => $row['source_provider'],
                'source_reference' => $row['source_reference'],
                'ingestion_method' => $format === 'csv' ? 'csv_import' : 'json_import',
                'import_batch_uid' => $batchUid,
                'first_seen_at' => $row['first_seen_at'],
                'last_seen_at' => $row['last_seen_at'],
                'actor_user_id' => $ctx->userId,
            ]);
            if ($res['created']) {
                $imported++;
            } else {
                $updated++;
            }
        }

        $rejectedCount = count($preview['rejected_rows']);
        $this->repo->recordImportBatch($batchUid, $orgId, $format, $preview['total_rows'], $imported, $updated, $rejectedCount, $ctx->userId);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'ioc_vault',
            'ioc.bulk_import',
            'success',
            $request,
            'ioc_import_batch',
            $batchUid,
            null,
            null,
            ['format' => $format, 'imported' => $imported, 'updated' => $updated, 'rejected' => $rejectedCount],
            null,
            $ctx->sessionRef
        );

        return [
            'batch_uid' => $batchUid,
            'imported' => $imported,
            'updated' => $updated,
            'rejected' => $rejectedCount,
        ];
    }

    /** @param array<string, mixed> $filters */
    public function exportForOrg(AuthContext $ctx, array $filters, string $format, bool $includeTlpRed, Request $request): string
    {
        $this->rbac->requirePermission($ctx, 'iocs.export', $request, 'ioc');
        $orgId = (int) $ctx->organizationId;
        if (!$includeTlpRed) {
            $filters['exclude_tlp_red'] = true;
        }

        $items = $this->repo->searchForOrg($orgId, $filters, 5000, 0)['items'];

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'ioc_vault',
            'ioc.export',
            'success',
            $request,
            'ioc',
            null,
            null,
            null,
            ['format' => $format, 'count' => count($items), 'include_tlp_red' => $includeTlpRed],
            null,
            $ctx->sessionRef
        );

        if ($format === 'csv') {
            $fh = fopen('php://temp', 'r+');
            fputcsv($fh, ['ioc_uid', 'indicator_type', 'normalized_value', 'original_value', 'threat_level', 'confidence', 'tlp', 'disposition', 'source_provider', 'first_seen_at_utc', 'last_seen_at_utc', 'tags'], ',', '"', '');
            foreach ($items as $row) {
                $tags = json_decode((string) ($row['tags_json'] ?? '[]'), true);
                fputcsv($fh, [
                    AuditRedactor::safeCsvCell($row['ioc_uid']),
                    AuditRedactor::safeCsvCell($row['indicator_type']),
                    AuditRedactor::safeCsvCell($row['normalized_value']),
                    AuditRedactor::safeCsvCell($row['original_value']),
                    AuditRedactor::safeCsvCell($row['threat_level']),
                    AuditRedactor::safeCsvCell($row['confidence']),
                    AuditRedactor::safeCsvCell($row['tlp']),
                    AuditRedactor::safeCsvCell($row['disposition']),
                    AuditRedactor::safeCsvCell($row['source_provider']),
                    AuditRedactor::safeCsvCell($row['first_seen_at']),
                    AuditRedactor::safeCsvCell($row['last_seen_at']),
                    AuditRedactor::safeCsvCell(is_array($tags) ? implode(';', $tags) : ''),
                ], ',', '"', '');
            }
            rewind($fh);
            $csv = stream_get_contents($fh) ?: '';
            fclose($fh);
            return $csv;
        }

        return json_encode([
            'exported_at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
            'organization_id' => $orgId,
            'include_tlp_red' => $includeTlpRed,
            'count' => count($items),
            'iocs' => $items,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    /** @param array<string, mixed> $input */
    public function updateAssessment(AuthContext $ctx, string $iocUid, array $input, Request $request): void
    {
        $this->rbac->requirePermission($ctx, 'iocs.update', $request, 'ioc', $iocUid);
        $orgId = (int) $ctx->organizationId;
        $ioc = $this->repo->findByUidForOrg($iocUid, $orgId);
        if ($ioc === null) {
            throw new NotFoundException('IOC record not found.');
        }

        $threatLevel = strtolower(trim((string) ($input['threat_level'] ?? $ioc['threat_level'])));
        $confidence = max(0, min(100, (int) ($input['confidence'] ?? $ioc['confidence'])));
        $tlp = strtoupper(trim((string) ($input['tlp'] ?? $ioc['tlp'])));
        $disposition = strtolower(trim((string) ($input['disposition'] ?? $ioc['disposition'])));
        $reason = trim((string) ($input['disposition_reason'] ?? ''));
        $notes = trim((string) ($input['analyst_notes'] ?? ''));

        if (!in_array($threatLevel, IocNormalizer::THREAT_LEVELS, true) ||
            !in_array($tlp, IocNormalizer::TLP_LEVELS, true) ||
            !in_array($disposition, IocNormalizer::DISPOSITIONS, true)) {
            throw new ValidationException('Invalid IOC assessment field.');
        }

        $this->repo->updateAssessment((int) $ioc['id'], $orgId, $threatLevel, $confidence, $tlp, $disposition, $reason, $notes, $ctx->userId);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'ioc_vault',
            'ioc.update',
            'success',
            $request,
            'ioc',
            $iocUid,
            null,
            null,
            [
                'before' => ['threat_level' => $ioc['threat_level'], 'confidence' => $ioc['confidence'], 'disposition' => $ioc['disposition']],
                'after' => ['threat_level' => $threatLevel, 'confidence' => $confidence, 'disposition' => $disposition, 'reason' => $reason],
            ],
            null,
            $ctx->sessionRef
        );
    }

    /** @return list<array<string, mixed>> */
    private function parseCsvRows(string $rawCsv): array
    {
        $fh = fopen('php://temp', 'r+');
        fwrite($fh, $rawCsv);
        rewind($fh);

        $header = fgetcsv($fh, 0, ',', '"', '');
        if (!is_array($header) || $header === []) {
            fclose($fh);
            throw new ValidationException('CSV import requires a header row.');
        }
        $normalizedHeaders = array_map(static fn ($h): string => strtolower(trim((string) $h)), $header);

        $rows = [];
        while (($line = fgetcsv($fh, 0, ',', '"', '')) !== false) {
            if ($line === [null] || $line === []) {
                continue;
            }
            $assoc = [];
            foreach ($normalizedHeaders as $idx => $col) {
                if ($col !== '') {
                    $assoc[$col] = $line[$idx] ?? '';
                }
            }
            $rows[] = $assoc;
            if (count($rows) >= 2000) {
                break;
            }
        }
        fclose($fh);
        return $rows;
    }

    /** @return list<array<string, mixed>> */
    private function parseJsonRows(string $rawJson): array
    {
        $decoded = json_decode($rawJson, true);
        if (!is_array($decoded)) {
            throw new ValidationException('Invalid JSON import payload.');
        }
        if (isset($decoded['iocs']) && is_array($decoded['iocs'])) {
            $decoded = $decoded['iocs'];
        }
        $rows = [];
        foreach ($decoded as $item) {
            if (is_array($item)) {
                $rows[] = $item;
            }
            if (count($rows) >= 2000) {
                break;
            }
        }
        return $rows;
    }

    private function parseOptionalUtcDate(string $raw): ?string
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return null;
        }
        try {
            $dt = new \DateTimeImmutable($trimmed, new \DateTimeZone('UTC'));
            return $dt->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        } catch (\Throwable) {
            return null;
        }
    }
}
