<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ZipArchive;

class StaticInspectionService
{
    public const VERSION = '1.0.0';
    private const MAX_ARCHIVE_ENTRIES = 250;
    private const MAX_ARCHIVE_UNCOMPRESSED_BYTES = 52428800; // 50 MB bomb limit
    private const MAX_RATIO = 100.0;

    /**
     * Perform safe, non-executing static analysis based on detected MIME/signature and extension.
     *
     * @return array{
     *   category: string,
     *   metadata: array<string, mixed>,
     *   strings_preview: list<string>,
     *   extracted_iocs: array{urls: list<string>, ips: list<string>},
     *   risk_signals: list<string>,
     *   analyzer_version: string
     * }
     */
    public function inspectBytes(string $bytes, string $filename, string $detectedMime): array
    {
        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        $head = substr($bytes, 0, 16);

        $category = 'generic';
        $metadata = [];
        $riskSignals = [];

        if (str_starts_with($head, '%PDF-') || $detectedMime === 'application/pdf' || $ext === 'pdf') {
            $category = 'pdf';
            $metadata = $this->inspectPdf($bytes, $riskSignals);
        } elseif ($this->isPeExecutable($bytes, $ext)) {
            $category = 'pe_executable';
            $metadata = $this->inspectPe($bytes, $riskSignals);
        } elseif (str_starts_with($head, "PK\x03\x04") && in_array($ext, ['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm'], true)) {
            $category = 'office_ooxml';
            $metadata = $this->inspectZipContainer($bytes, true, $riskSignals);
        } elseif (str_starts_with($head, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") || in_array($ext, ['doc', 'xls', 'ppt'], true)) {
            $category = 'office_ole2';
            $metadata = $this->inspectOle2($bytes, $riskSignals);
        } elseif (str_starts_with($head, "PK\x03\x04") || $ext === 'zip') {
            $category = 'archive_zip';
            $metadata = $this->inspectZipContainer($bytes, false, $riskSignals);
        } elseif (in_array($ext, ['ps1', 'vbs', 'vbe', 'js', 'jse', 'bat', 'cmd', 'hta', 'sh', 'py'], true) || str_starts_with($detectedMime, 'text/')) {
            $category = 'script_or_text';
            $metadata = $this->inspectScriptText($bytes, $riskSignals);
        } elseif (str_starts_with($detectedMime, 'image/') || in_array($ext, ['png', 'jpg', 'jpeg', 'gif', 'webp'], true)) {
            $category = 'image';
            $metadata = $this->inspectImage($bytes, $riskSignals);
        }

        $strings = $this->extractPrintableStrings($bytes, 40);
        $iocs = $this->extractIocsFromText(implode("\n", $strings) . "\n" . ($category === 'pdf' || $category === 'script_or_text' ? substr($bytes, 0, 262144) : ''));

        return [
            'category' => $category,
            'metadata' => $metadata,
            'strings_preview' => $strings,
            'extracted_iocs' => $iocs,
            'risk_signals' => array_values(array_unique($riskSignals)),
            'analyzer_version' => self::VERSION,
        ];
    }

    /** @param list<string> $signals
     *  @return array<string, mixed>
     */
    private function inspectPdf(string $bytes, array &$signals): array
    {
        $meta = ['pdf_version' => null, 'pages_estimate' => 0, 'info' => [], 'tokens' => []];
        if (preg_match('/^%PDF-([0-9.]+)/', $bytes, $m) === 1) {
            $meta['pdf_version'] = $m[1];
        }
        $meta['pages_estimate'] = preg_match_all('/\/Type\s*\/Page\b/', $bytes);

        foreach (['Author', 'Title', 'Creator', 'Producer', 'CreationDate', 'ModDate'] as $key) {
            if (preg_match('/\/' . $key . '\s*\(([^)]{1,200})\)/', $bytes, $km) === 1) {
                $meta['info'][$key] = preg_replace('/[\x00-\x1F\x7F]/', '', $km[1]);
            }
        }

        $riskyTokens = [
            '/JavaScript' => 'pdf_embedded_javascript',
            '/JS' => 'pdf_embedded_javascript',
            '/OpenAction' => 'pdf_auto_open_action',
            '/AA' => 'pdf_additional_actions',
            '/Launch' => 'pdf_launch_action',
            '/EmbeddedFile' => 'pdf_embedded_file',
            '/URI' => 'pdf_external_uri',
        ];
        foreach ($riskyTokens as $tok => $sig) {
            if (str_contains($bytes, $tok)) {
                $meta['tokens'][] = $tok;
                $signals[] = $sig;
            }
        }
        return $meta;
    }

    private function isPeExecutable(string $bytes, string $ext): bool
    {
        if (in_array($ext, ['exe', 'dll', 'scr', 'sys', 'cpl'], true)) {
            return true;
        }
        if (strlen($bytes) >= 64 && substr($bytes, 0, 2) === 'MZ') {
            $offset = unpack('V', substr($bytes, 60, 4))[1] ?? 0;
            if ($offset > 0 && $offset + 4 <= strlen($bytes) && substr($bytes, $offset, 4) === "PE\x00\x00") {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $signals
     *  @return array<string, mixed>
     */
    private function inspectPe(string $bytes, array &$signals): array
    {
        $signals[] = 'pe_executable_attachment';
        $meta = ['valid_pe_header' => false, 'architecture' => 'unknown', 'compile_timestamp_utc' => null, 'section_count' => 0, 'sections' => []];
        if (strlen($bytes) < 64 || substr($bytes, 0, 2) !== 'MZ') {
            return $meta;
        }
        $eLfanew = unpack('V', substr($bytes, 60, 4))[1] ?? 0;
        if ($eLfanew <= 0 || $eLfanew + 24 > strlen($bytes) || substr($bytes, $eLfanew, 4) !== "PE\x00\x00") {
            return $meta;
        }

        $coff = unpack('vmachine/vsections/Vtimestamp/Vsymtab/Vsyms/voptSize/vchars', substr($bytes, $eLfanew + 4, 20));
        if (!is_array($coff)) {
            return $meta;
        }

        $arch = match ($coff['machine']) {
            0x014c => 'x86 (32-bit)',
            0x8664 => 'x64 (AMD64)',
            0x01c0, 0x01c4 => 'ARM',
            0xaa64 => 'ARM64',
            default => sprintf('0x%04x', $coff['machine']),
        };
        $sectionStart = $eLfanew + 24 + (int) $coff['optSize'];
        $secCount = min(32, (int) $coff['sections']);
        $sections = [];
        for ($i = 0; $i < $secCount; $i++) {
            $off = $sectionStart + ($i * 40);
            if ($off + 40 > strlen($bytes)) {
                break;
            }
            $secName = rtrim(substr($bytes, $off, 8), "\x00");
            $rawSize = unpack('V', substr($bytes, $off + 16, 4))[1] ?? 0;
            $virtSize = unpack('V', substr($bytes, $off + 8, 4))[1] ?? 0;
            $sections[] = ['name' => $secName, 'virtual_size' => $virtSize, 'raw_size' => $rawSize];
        }

        return [
            'valid_pe_header' => true,
            'architecture' => $arch,
            'compile_timestamp_utc' => $coff['timestamp'] > 0 ? gmdate('Y-m-d H:i:s', (int) $coff['timestamp']) : null,
            'section_count' => (int) $coff['sections'],
            'sections' => $sections,
        ];
    }

    /** @param list<string> $signals
     *  @return array<string, mixed>
     */
    private function inspectZipContainer(string $bytes, bool $isOfficeOoxml, array &$signals): array
    {
        $meta = ['entry_count' => 0, 'total_uncompressed_bytes' => 0, 'entries' => [], 'office_properties' => [], 'external_relationships' => [], 'has_macros' => false];
        if (!class_exists(ZipArchive::class)) {
            $signals[] = 'zip_extension_unavailable';
            return $meta;
        }

        $tmp = tempnam(sys_get_temp_dir(), 'ts_zip_');
        if ($tmp === false) {
            return $meta;
        }
        file_put_contents($tmp, $bytes);

        $zip = new ZipArchive();
        if ($zip->open($tmp, ZipArchive::RDONLY) !== true) {
            @unlink($tmp);
            $signals[] = 'malformed_zip_container';
            return $meta;
        }

        try {
            $num = $zip->numFiles;
            $meta['entry_count'] = $num;
            if ($num > self::MAX_ARCHIVE_ENTRIES) {
                $signals[] = 'archive_entry_limit_exceeded';
            }

            $totalUncompressed = 0;
            $limit = min($num, self::MAX_ARCHIVE_ENTRIES);
            $nestedExts = ['zip', 'rar', '7z', 'tar', 'gz', 'iso', 'img'];
            $dangerExts = ['exe', 'dll', 'scr', 'ps1', 'vbs', 'js', 'hta', 'bat', 'cmd', 'lnk'];

            for ($i = 0; $i < $limit; $i++) {
                $stat = $zip->statIndex($i);
                if (!is_array($stat)) {
                    continue;
                }
                $name = (string) $stat['name'];
                $uncomp = max(0, (int) $stat['size']);
                $comp = max(1, (int) $stat['comp_size']);
                $ratio = round($uncomp / $comp, 1);
                $totalUncompressed += $uncomp;

                if (str_contains($name, '..') || str_starts_with($name, '/')) {
                    $signals[] = 'archive_path_traversal';
                }
                if ($ratio > self::MAX_RATIO && $uncomp > 1048576) {
                    $signals[] = 'decompression_bomb_suspected';
                }

                $entryExt = strtolower(pathinfo($name, PATHINFO_EXTENSION));
                if (!$isOfficeOoxml && in_array($entryExt, $nestedExts, true)) {
                    $signals[] = 'nested_archive_present';
                }
                if (in_array($entryExt, $dangerExts, true)) {
                    $signals[] = 'archive_contains_executable_or_script';
                }

                if ($isOfficeOoxml && preg_match('/vbaProject\.bin$/i', $name) === 1) {
                    $meta['has_macros'] = true;
                    $signals[] = 'office_vba_macros_present';
                }
                if ($isOfficeOoxml && strcasecmp($name, 'docProps/core.xml') === 0 && $uncomp <= 65536) {
                    $coreXml = $zip->getFromIndex($i);
                    if (is_string($coreXml)) {
                        $meta['office_properties'] = $this->parseOfficeCoreXml($coreXml);
                    }
                }
                if ($isOfficeOoxml && str_ends_with(strtolower($name), '.rels') && $uncomp <= 131072) {
                    $relsXml = $zip->getFromIndex($i);
                    if (is_string($relsXml) && preg_match_all('/TargetMode="External"[^>]*Target="([^"]+)"|Target="([^"]+)"[^>]*TargetMode="External"/i', $relsXml, $rm)) {
                        foreach (array_merge($rm[1], $rm[2]) as $extTarget) {
                            if ($extTarget !== '') {
                                $meta['external_relationships'][] = $extTarget;
                                $signals[] = 'office_external_template_or_link';
                            }
                        }
                    }
                }

                $meta['entries'][] = ['name' => mb_substr($name, 0, 200), 'size' => $uncomp, 'compressed_size' => (int) $stat['comp_size'], 'ratio' => $ratio];
            }

            $meta['total_uncompressed_bytes'] = $totalUncompressed;
            if ($totalUncompressed > self::MAX_ARCHIVE_UNCOMPRESSED_BYTES) {
                $signals[] = 'decompression_bomb_suspected';
            }
        } finally {
            $zip->close();
            @unlink($tmp);
        }

        return $meta;
    }

    /** @return array<string, string> */
    private function parseOfficeCoreXml(string $xml): array
    {
        $props = [];
        foreach (['creator', 'title', 'lastModifiedBy', 'created', 'modified'] as $tag) {
            if (preg_match('/<[^>]*:?' . $tag . '\b[^>]*>([^<]{1,200})</i', $xml, $m) === 1) {
                $props[$tag] = trim($m[1]);
            }
        }
        return $props;
    }

    /** @param list<string> $signals
     *  @return array<string, mixed>
     */
    private function inspectOle2(string $bytes, array &$signals): array
    {
        $hasVba = str_contains($bytes, 'VBA') || str_contains($bytes, '_VBA_PROJECT');
        if ($hasVba) {
            $signals[] = 'office_vba_macros_present';
        }
        return ['format' => 'OLE2 Compound Document', 'has_macros_marker' => $hasVba, 'size_bytes' => strlen($bytes)];
    }

    /** @param list<string> $signals
     *  @return array<string, mixed>
     */
    private function inspectScriptText(string $bytes, array &$signals): array
    {
        $sample = substr($bytes, 0, 262144);
        $matched = [];
        $keywords = ['powershell', 'Invoke-WebRequest', 'WScript.Shell', '-EncodedCommand', 'cmd.exe', 'FromBase64String', 'eval(', 'curl ', 'wget ', 'mshta'];
        foreach ($keywords as $kw) {
            if (stripos($sample, $kw) !== false) {
                $matched[] = $kw;
            }
        }
        if ($matched !== []) {
            $signals[] = 'suspicious_script_commands';
        }
        return ['line_count' => substr_count($sample, "\n") + 1, 'matched_keywords' => $matched];
    }

    /** @param list<string> $signals
     *  @return array<string, mixed>
     */
    private function inspectImage(string $bytes, array &$signals): array
    {
        $info = @getimagesizefromstring($bytes);
        $meta = ['width' => $info[0] ?? null, 'height' => $info[1] ?? null, 'mime' => $info['mime'] ?? null, 'exif' => []];
        if (function_exists('exif_read_data') && in_array($meta['mime'], ['image/jpeg', 'image/tiff'], true)) {
            $tmp = tempnam(sys_get_temp_dir(), 'ts_img_');
            if ($tmp !== false) {
                file_put_contents($tmp, $bytes);
                $exif = @exif_read_data($tmp);
                @unlink($tmp);
                if (is_array($exif)) {
                    foreach (['Make', 'Model', 'Software', 'DateTime'] as $k) {
                        if (!empty($exif[$k])) {
                            $meta['exif'][$k] = (string) $exif[$k];
                        }
                    }
                }
            }
        }
        if ($info === false) {
            $signals[] = 'invalid_image_structure';
        }
        return $meta;
    }

    /** @return list<string> */
    private function extractPrintableStrings(string $bytes, int $limit = 40): array
    {
        $sample = substr($bytes, 0, 524288);
        $strings = [];
        if (preg_match_all('/[\x20-\x7E]{6,160}/', $sample, $m)) {
            foreach ($m[0] as $s) {
                $trim = trim($s);
                if ($trim !== '' && !in_array($trim, $strings, true)) {
                    $strings[] = $trim;
                    if (count($strings) >= $limit) {
                        break;
                    }
                }
            }
        }
        return $strings;
    }

    /** @return array{urls: list<string>, ips: list<string>} */
    private function extractIocsFromText(string $text): array
    {
        $urls = [];
        $ips = [];
        if (preg_match_all('#https?://[^\s<>"\'\)\x00-\x1F]+#i', $text, $um)) {
            $urls = array_values(array_unique(array_slice($um[0], 0, 25)));
        }
        if (preg_match_all('/\b(\d{1,3}(?:\.\d{1,3}){3})\b/', $text, $im)) {
            foreach ($im[1] as $cand) {
                if (filter_var($cand, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                    $ips[] = $cand;
                }
            }
            $ips = array_values(array_unique(array_slice($ips, 0, 25)));
        }
        return ['urls' => $urls, 'ips' => $ips];
    }
}
