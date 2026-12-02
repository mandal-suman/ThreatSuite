<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

use ThreatSuite\Core\Exceptions\ValidationException;

final class EvidenceValidator
{
    private const BLOCKED_EXTENSIONS = [
        'php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8',
        'exe', 'dll', 'so', 'bin', 'sh', 'bash', 'zsh', 'bat', 'cmd', 'ps1',
        'js', 'mjs', 'cjs', 'html', 'htm', 'svg', 'xml', 'jsp', 'asp', 'aspx', 'py', 'rb', 'pl',
    ];

    /**
     * Validate uploaded evidence file metadata and raw bytes.
     *
     * @param list<string> $orgAllowedExtensions
     * @param list<string> $allowedMimeTypes
     * @return array{original_filename: string, extension: string, mime_type: string, file_size: int}
     */
    public function validateFile(
        string $submittedFilename,
        string $tmpFilePath,
        int $fileSize,
        int $maxBytes,
        array $orgAllowedExtensions,
        array $allowedMimeTypes
    ): array {
        if (!is_file($tmpFilePath) || !is_readable($tmpFilePath)) {
            throw new ValidationException('Uploaded file is missing or unreadable.', ['artifact' => 'Upload failed.']);
        }

        if ($fileSize <= 0) {
            throw new ValidationException('Evidence file cannot be empty.', ['artifact' => 'Empty files are not accepted.']);
        }
        if ($fileSize > $maxBytes) {
            $maxMb = round($maxBytes / 1048576, 1);
            throw new ValidationException("Evidence file exceeds the organization limit ({$maxMb} MB).", ['artifact' => "Maximum upload size is {$maxMb} MB."]);
        }

        $safeFilename = self::sanitizeOriginalFilename($submittedFilename);
        $ext = strtolower(pathinfo($safeFilename, PATHINFO_EXTENSION));

        if ($ext === '' || in_array($ext, self::BLOCKED_EXTENSIONS, true)) {
            throw new ValidationException('This file extension is blocked by ThreatSuite security policy.', ['artifact' => 'Disallowed or executable file extension.']);
        }

        // Reject double-extension executable tricks such as payload.php.txt or evil.exe.log?
        // Actually check if any intermediate segment is php/phtml/phar/exe!
        $parts = explode('.', strtolower($safeFilename));
        if (count($parts) > 2) {
            foreach (array_slice($parts, 1, -1) as $midPart) {
                if (in_array($midPart, ['php', 'phtml', 'phar', 'exe', 'sh'], true)) {
                    throw new ValidationException('Suspicious multi-extension filename rejected.', ['artifact' => 'Executable compound extension rejected.']);
                }
            }
        }

        $normalizedAllowedExts = array_map('strtolower', $orgAllowedExtensions);
        if (!in_array($ext, $normalizedAllowedExts, true)) {
            throw new ValidationException(
                'File type .' . $ext . ' is not enabled in organization policy (' . implode(', ', $normalizedAllowedExts) . ').',
                ['artifact' => 'Extension .' . $ext . ' is not permitted by organization policy.']
            );
        }

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $detectedMime = (string) $finfo->file($tmpFilePath);
        if (!in_array($detectedMime, $allowedMimeTypes, true)) {
            throw new ValidationException(
                "Detected content type ({$detectedMime}) is not permitted for evidence intake.",
                ['artifact' => "Unsupported detected MIME type: {$detectedMime}."]
            );
        }

        $head = file_get_contents($tmpFilePath, false, null, 0, 4096);
        if ($head === false) {
            throw new ValidationException('Unable to inspect file signature.');
        }

        if (self::containsBlockedSignature($head)) {
            throw new ValidationException(
                'Uploaded content contains an executable or active script signature and was rejected.',
                ['artifact' => 'Executable or server-script signature detected.']
            );
        }

        return [
            'original_filename' => $safeFilename,
            'extension' => $ext,
            'mime_type' => $detectedMime,
            'file_size' => $fileSize,
        ];
    }

    public static function sanitizeOriginalFilename(string $rawFilename): string
    {
        $replaced = str_replace(["\0", '\\', '/'], '_', $rawFilename);
        // Strip leading dots and path traversal segments
        $replaced = preg_replace('/\.{2,}/', '.', $replaced) ?? $replaced;
        $replaced = ltrim($replaced, '.');
        $clean = preg_replace('/[^\w.\- ()]/u', '_', $replaced) ?? 'artifact.bin';
        $clean = trim($clean);
        if ($clean === '') {
            $clean = 'artifact.bin';
        }
        return mb_substr($clean, 0, 200);
    }

    public static function containsBlockedSignature(string $bytes): bool
    {
        // ELF binary
        if (str_starts_with($bytes, "\x7fELF")) {
            return true;
        }
        // Windows PE / MZ executable
        if (str_starts_with($bytes, 'MZ')) {
            return true;
        }
        // Mach-O binaries
        $machO = ["\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe"];
        foreach ($machO as $magic) {
            if (str_starts_with($bytes, $magic)) {
                return true;
            }
        }
        // ZIP / Office macro / JAR archive
        if (str_starts_with($bytes, "PK\x03\x04")) {
            return true;
        }
        // PHP tags in first 4KB
        if (preg_match('/<\?(?:php|=)/i', $bytes) === 1) {
            return true;
        }
        return false;
    }
}
