<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use finfo;
use ThreatSuite\Core\Config;
use ThreatSuite\Modules\Audit\AuditService;

class AttachmentAnalysisService
{
    private const DANGEROUS_EXTENSIONS = [
        'exe', 'dll', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'hta', 'lnk', 'iso', 'img', 'msi', 'docm', 'xlsm', 'pptm', 'html', 'htm', 'svg',
    ];

    public function __construct(
        private readonly StaticInspectionService $inspector,
        private readonly Config $config
    ) {
    }

    /**
     * Quarantine extracted attachments outside webroot with SHA-256/SHA-1/MD5 digests, MIME sniffing, and static inspection.
     *
     * @param list<array{part_index: int, filename: string, declared_mime_type: string, disposition: ?string, content_id: ?string, is_inline: bool, bytes: string}> $rawAttachments
     * @return array{
     *   attachments: list<array<string, mixed>>,
     *   findings: list<array<string, mixed>>
     * }
     */
    public function processAndQuarantine(
        int $organizationId,
        string $orgUid,
        array $rawAttachments
    ): array {
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $quarantineRoot = $this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine'));
        $subDir = sprintf('envelopex_attachments/%s/%s/%s', preg_replace('/[^a-zA-Z0-9_-]/', '_', $orgUid), gmdate('Y'), gmdate('m'));
        $targetDir = $quarantineRoot . '/' . $subDir;
        if (!is_dir($targetDir)) {
            @mkdir($targetDir, 0750, true);
        }

        $processed = [];
        $findings = [];

        foreach ($rawAttachments as $raw) {
            $bytes = $raw['bytes'];
            $safeName = $this->sanitizeFilename($raw['filename']);
            $ext = strtolower(pathinfo($safeName, PATHINFO_EXTENSION));
            $declared = strtolower((string) $raw['declared_mime_type']);
            $detected = (string) ($finfo->buffer($bytes) ?: 'application/octet-stream');

            $sha256 = hash('sha256', $bytes);
            $sha1 = hash('sha1', $bytes);
            $md5 = hash('md5', $bytes);

            $mimeMismatch = $this->isMimeMismatch($ext, $declared, $detected);
            $storageKey = $subDir . '/' . AuditService::uuidV4() . '.bin';
            $destPath = $quarantineRoot . '/' . $storageKey;
            if (@file_put_contents($destPath, $bytes) !== false) {
                @chmod($destPath, 0640);
            } else {
                $storageKey = null;
            }

            $static = $this->inspector->inspectBytes($bytes, $safeName, $detected);
            $signals = $static['risk_signals'];
            if ($mimeMismatch) {
                $signals[] = 'mime_extension_mismatch';
            }
            if (in_array($ext, self::DANGEROUS_EXTENSIONS, true)) {
                $signals[] = 'high_risk_extension';
            }

            $processed[] = [
                'part_index' => $raw['part_index'],
                'filename' => $safeName,
                'extension' => $ext !== '' ? $ext : null,
                'declared_mime_type' => $declared,
                'detected_mime_type' => $detected,
                'mime_mismatch' => $mimeMismatch,
                'size_bytes' => strlen($bytes),
                'content_disposition' => $raw['disposition'],
                'content_id' => $raw['content_id'],
                'is_inline' => $raw['is_inline'],
                'sha256' => $sha256,
                'sha1' => $sha1,
                'md5' => $md5,
                'quarantine_storage_key' => $storageKey,
                'static_analysis' => $static,
            ];

            if ($mimeMismatch) {
                $findings[] = $this->attFinding(
                    'attachment_mime_mismatch',
                    "Attachment MIME/extension mismatch: {$safeName}",
                    "{$ext} / {$detected}",
                    "Attachment: {$safeName}",
                    "Attachment '{$safeName}' claims MIME '{$declared}' (extension '.{$ext}') but magic bytes indicate '{$detected}'.",
                    'high',
                    20,
                    $sha256
                );
            }

            if (in_array($ext, self::DANGEROUS_EXTENSIONS, true) || in_array('pe_executable_attachment', $signals, true) || in_array('office_vba_macros_present', $signals, true) || in_array('pdf_embedded_javascript', $signals, true)) {
                $findings[] = $this->attFinding(
                    'attachment_high_risk_content',
                    "Potentially dangerous attachment artifact: {$safeName}",
                    implode(', ', $signals),
                    "Attachment: {$safeName}",
                    "Attachment '{$safeName}' exhibits elevated static indicators: " . implode(', ', $signals) . '.',
                    'high',
                    24,
                    $sha256
                );
            }
        }

        if ($processed !== [] && $findings === []) {
            $findings[] = $this->attFinding(
                'attachment_present',
                count($processed) . ' attachment(s) quarantined, hashed, and statically inspected',
                count($processed) . ' attachment(s)',
                'attachments',
                'Attachments were stored in non-executable quarantine storage with SHA-256/SHA-1/MD5 digests and inspected passively.',
                'informational',
                2,
                null
            );
        }

        return ['attachments' => $processed, 'findings' => $findings];
    }

    private function sanitizeFilename(string $name): string
    {
        $base = basename(str_replace('\\', '/', trim($name)));
        $clean = preg_replace('/[^\w.\- ()]/u', '_', $base) ?? 'attachment.bin';
        return mb_substr(ltrim($clean, '.'), 0, 240) ?: 'attachment.bin';
    }

    private function isMimeMismatch(string $ext, string $declared, string $detected): bool
    {
        if (in_array($detected, ['application/x-dosexec', 'application/x-executable', 'application/x-elf'], true)
            && !in_array($ext, ['exe', 'dll', 'scr', 'bin'], true)) {
            return true;
        }
        if ($ext === 'pdf' && $detected !== 'application/pdf' && $detected !== 'application/octet-stream') {
            return true;
        }
        if (in_array($ext, ['txt', 'log', 'csv'], true) && !str_starts_with($detected, 'text/') && $detected !== 'application/csv' && $detected !== 'application/octet-stream') {
            return true;
        }
        return false;
    }

    /** @return array<string, mixed> */
    private function attFinding(string $code, string $title, string $observed, string $location, string $explanation, string $severity, int $points, ?string $ref): array
    {
        return [
            'category' => 'attachment',
            'code' => $code,
            'title' => $title,
            'observed_value' => $observed,
            'normalized_value' => strtolower($observed),
            'source_location' => $location,
            'technical_result' => $title,
            'severity' => $severity,
            'confidence' => 80,
            'evidence_ref' => $ref ?? $location,
            'explanation' => $explanation,
            'risk_points' => $points,
            'analyzer_version' => StaticInspectionService::VERSION,
        ];
    }
}
