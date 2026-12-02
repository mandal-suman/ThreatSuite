<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use DateTimeImmutable;
use DateTimeZone;
use ThreatSuite\Modules\EnvelopeX\Contracts\ParsedEmailMessage;
use ZBateson\MailMimeParser\Header\IHeader;
use ZBateson\MailMimeParser\MailMimeParser;
use ZBateson\MailMimeParser\Message\IMessagePart;
use ZBateson\MailMimeParser\Message\IMimePart;

class EmailParserService
{
    public const VERSION = '2.0.0';
    private const MAX_RAW_BYTES = 26214400; // 25 MB
    private const MAX_MIME_DEPTH = 10;
    private const MAX_PARTS = 100;
    private const MAX_PART_DECODED_BYTES = 5242880; // 5 MB

    public function parseRaw(string $rawContent): ParsedEmailMessage
    {
        $start = hrtime(true);
        $warnings = [];

        if (strlen($rawContent) > self::MAX_RAW_BYTES) {
            $rawContent = substr($rawContent, 0, self::MAX_RAW_BYTES);
            $warnings[] = 'Raw email truncated at 25 MB safety limit prior to MIME parsing.';
        }

        if (trim($rawContent) === '') {
            return new ParsedEmailMessage(
                parserVersion: self::VERSION,
                status: 'failed',
                headers: [],
                subject: null,
                dateRaw: null,
                dateUtc: null,
                messageId: null,
                inReplyTo: null,
                referencesHeader: null,
                mimeVersion: null,
                contentType: null,
                plainBody: null,
                htmlBody: null,
                mimeParts: [],
                rawAttachments: [],
                parseWarnings: ['Empty email source supplied.'],
                durationMs: (int) round((hrtime(true) - $start) / 1_000_000)
            );
        }

        try {
            $mmp = new MailMimeParser();
            $message = $mmp->parse($rawContent, false);
        } catch (\Throwable $e) {
            return $this->fallbackHeaderOnlyParse($rawContent, $e->getMessage(), $start);
        }

        $headers = [];
        $order = 1;
        foreach ($message->getRawHeaderIterator() as $pair) {
            $name = trim((string) ($pair[0] ?? ''));
            $rawVal = trim((string) ($pair[1] ?? ''));
            if ($name === '') {
                $warnings[] = "Malformed empty header name skipped at line position {$order}.";
                continue;
            }
            $isMalformed = preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', $rawVal) === 1;
            $decodedVal = $this->decodeMimeText($rawVal);
            $headers[] = [
                'order' => $order++,
                'name' => $name,
                'name_lower' => strtolower($name),
                'raw_value' => $rawVal,
                'decoded_value' => $decodedVal,
                'is_malformed' => $isMalformed,
            ];
        }

        // Fallback check for malformed raw header lines missed by structured iterator
        if ($headers === []) {
            return $this->fallbackHeaderOnlyParse($rawContent, 'No RFC 5322 headers detected by primary parser.', $start);
        }

        foreach ($message->getAllErrors() as $err) {
            $warnings[] = 'MIME parser notice: ' . $err->getMessage();
        }

        $firstHeader = static function (string $key) use ($headers): ?string {
            $k = strtolower($key);
            foreach ($headers as $h) {
                if ($h['name_lower'] === $k) {
                    return $h['decoded_value'] !== '' ? $h['decoded_value'] : $h['raw_value'];
                }
            }
            return null;
        };

        $dateRaw = $firstHeader('date');
        $dateUtc = null;
        if ($dateRaw !== null && trim($dateRaw) !== '') {
            try {
                $dt = new DateTimeImmutable(trim($dateRaw));
                $dateUtc = $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
            } catch (\Throwable) {
                $warnings[] = 'Unable to normalize Date header to UTC.';
            }
        }

        $mimeParts = [];
        $rawAttachments = [];
        $plainTexts = [];
        $htmlBodies = [];
        $partCounter = 0;

        $this->walkPartTree(
            $message,
            null,
            0,
            $partCounter,
            $mimeParts,
            $rawAttachments,
            $plainTexts,
            $htmlBodies,
            $warnings
        );

        $plainBody = $plainTexts !== [] ? implode("\n\n--- [MIME Part Boundary] ---\n\n", $plainTexts) : null;
        $htmlBody = $htmlBodies !== [] ? implode("\n<!-- MIME Part Boundary -->\n", $htmlBodies) : null;

        $status = $warnings !== [] ? 'partial' : 'completed';
        $durationMs = (int) round((hrtime(true) - $start) / 1_000_000);

        return new ParsedEmailMessage(
            parserVersion: self::VERSION,
            status: $status,
            headers: $headers,
            subject: $message->getSubject() ?? $firstHeader('subject'),
            dateRaw: $dateRaw,
            dateUtc: $dateUtc,
            messageId: $message->getMessageId() ?? $firstHeader('message-id'),
            inReplyTo: $firstHeader('in-reply-to'),
            referencesHeader: $firstHeader('references'),
            mimeVersion: $firstHeader('mime-version'),
            contentType: $firstHeader('content-type'),
            plainBody: $plainBody,
            htmlBody: $htmlBody,
            mimeParts: $mimeParts,
            rawAttachments: $rawAttachments,
            parseWarnings: array_values(array_unique($warnings)),
            durationMs: $durationMs
        );
    }

    /**
     * @param list<array<string, mixed>> $mimeParts
     * @param list<array<string, mixed>> $rawAttachments
     * @param list<string> $plainTexts
     * @param list<string> $htmlBodies
     * @param list<string> $warnings
     */
    private function walkPartTree(
        IMessagePart $part,
        ?int $parentIndex,
        int $depth,
        int &$partCounter,
        array &$mimeParts,
        array &$rawAttachments,
        array &$plainTexts,
        array &$htmlBodies,
        array &$warnings
    ): void {
        if ($depth > self::MAX_MIME_DEPTH) {
            $warnings[] = 'MIME recursion depth limit (' . self::MAX_MIME_DEPTH . ') reached.';
            return;
        }
        if ($partCounter >= self::MAX_PARTS) {
            $warnings[] = 'Maximum MIME part limit (' . self::MAX_PARTS . ') reached.';
            return;
        }

        $currentIndex = ++$partCounter;
        $mimeType = strtolower((string) ($part->getContentType() ?? 'text/plain'));
        $charset = $part->getCharset();
        $cte = $part->getContentTransferEncoding();
        $disposition = $part->getContentDisposition();
        $contentId = $part->getContentId();
        $filename = $part->getFilename();

        $isMultipart = ($part instanceof IMimePart) && $part->isMultiPart();
        $bytes = '';
        if (!$isMultipart && $part->hasContent()) {
            $rawBytes = (string) ($part->getContent() ?? '');
            if (strlen($rawBytes) > self::MAX_PART_DECODED_BYTES) {
                $rawBytes = substr($rawBytes, 0, self::MAX_PART_DECODED_BYTES);
                $warnings[] = "MIME part #{$currentIndex} truncated at 5 MB decoded limit.";
            }
            $bytes = $rawBytes;
        }

        $isInline = $disposition !== null && strtolower($disposition) === 'inline';
        $hasFilenameOrCid = ($filename !== null && trim($filename) !== '') || ($contentId !== null && trim($contentId) !== '');
        $isAttachment = !$isMultipart && (
            ($disposition !== null && strtolower($disposition) === 'attachment')
            || $hasFilenameOrCid
            || (!in_array($mimeType, ['text/plain', 'text/html'], true) && !str_starts_with($mimeType, 'multipart/') && $bytes !== '')
        );

        $isBodyText = !$isAttachment && $mimeType === 'text/plain' && $bytes !== '';
        $isBodyHtml = !$isAttachment && $mimeType === 'text/html' && $bytes !== '';

        $decodedText = null;
        if ($isBodyText || $isBodyHtml) {
            $decodedText = $this->toUtf8($bytes, $charset);
            if ($isBodyText) {
                $plainTexts[] = $decodedText;
            } else {
                $htmlBodies[] = $decodedText;
            }
        } elseif (!$isMultipart && $mimeType === 'message/rfc822' && $bytes !== '') {
            $decodedText = substr($bytes, 0, 16384);
        }

        $mimeParts[] = [
            'part_index' => $currentIndex,
            'parent_part_index' => $parentIndex,
            'depth' => $depth,
            'mime_type' => $mimeType,
            'charset' => $charset,
            'cte' => $cte,
            'disposition' => $disposition,
            'content_id' => $contentId,
            'filename' => $filename,
            'size_bytes' => strlen($bytes),
            'is_body_text' => $isBodyText,
            'is_body_html' => $isBodyHtml,
            'is_attachment' => $isAttachment,
            'is_inline' => $isInline,
            'content_sha256' => $bytes !== '' ? hash('sha256', $bytes) : null,
            'decoded_text' => $decodedText,
        ];

        // Also pull raw bytes for attachments via binary stream so ZBateson does not alter attachment encoding
        $rawBytesForAtt = $bytes;
        if ($isAttachment) {
            $binStream = $part->getBinaryContentStream();
            if ($binStream !== null) {
                $rawBytesForAtt = $binStream->getContents();
                if (strlen($rawBytesForAtt) > self::MAX_PART_DECODED_BYTES) {
                    $rawBytesForAtt = substr($rawBytesForAtt, 0, self::MAX_PART_DECODED_BYTES);
                }
            }
            $rawAttachments[] = [
                'part_index' => $currentIndex,
                'filename' => ($filename !== null && trim($filename) !== '') ? $filename : ('attachment_' . $currentIndex . '.bin'),
                'declared_mime_type' => $mimeType,
                'disposition' => $disposition,
                'content_id' => $contentId,
                'is_inline' => $isInline || ($contentId !== null && $contentId !== ''),
                'bytes' => $rawBytesForAtt,
            ];
        }

        if ($part instanceof IMimePart) {
            foreach ($part->getChildParts() as $child) {
                $this->walkPartTree(
                    $child,
                    $currentIndex,
                    $depth + 1,
                    $partCounter,
                    $mimeParts,
                    $rawAttachments,
                    $plainTexts,
                    $htmlBodies,
                    $warnings
                );
            }
        }
    }

    private function fallbackHeaderOnlyParse(string $rawContent, string $reason, int $startHr): ParsedEmailMessage
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", $rawContent);
        $split = strpos($normalized, "\n\n");
        $hdrBlock = $split === false ? $normalized : substr($normalized, 0, $split);
        $bodyBlock = $split === false ? '' : substr($normalized, $split + 2);

        $headers = [];
        $unfolded = [];
        foreach (explode("\n", $hdrBlock) as $line) {
            if ($line === '') {
                continue;
            }
            if (($line[0] === ' ' || $line[0] === "\t") && $unfolded !== []) {
                $unfolded[count($unfolded) - 1] .= ' ' . ltrim($line);
            } else {
                $unfolded[] = $line;
            }
        }
        $order = 1;
        foreach ($unfolded as $line) {
            $col = strpos($line, ':');
            if ($col === false || $col === 0) {
                continue;
            }
            $name = trim(substr($line, 0, $col));
            $raw = trim(substr($line, $col + 1));
            $headers[] = [
                'order' => $order++,
                'name' => $name,
                'name_lower' => strtolower($name),
                'raw_value' => $raw,
                'decoded_value' => $this->decodeMimeText($raw),
                'is_malformed' => true,
            ];
        }

        return new ParsedEmailMessage(
            parserVersion: self::VERSION,
            status: $headers !== [] ? 'partial' : 'failed',
            headers: $headers,
            subject: null,
            dateRaw: null,
            dateUtc: null,
            messageId: null,
            inReplyTo: null,
            referencesHeader: null,
            mimeVersion: null,
            contentType: null,
            plainBody: $bodyBlock !== '' ? $bodyBlock : null,
            htmlBody: null,
            mimeParts: [],
            rawAttachments: [],
            parseWarnings: ['Fallback header parser invoked: ' . $reason],
            durationMs: (int) round((hrtime(true) - $startHr) / 1_000_000)
        );
    }

    private function decodeMimeText(string $value): string
    {
        if (str_contains($value, '=?') && function_exists('mb_decode_mimeheader')) {
            $decoded = @mb_decode_mimeheader($value);
            if (is_string($decoded) && $decoded !== '') {
                return $decoded;
            }
        }
        return $value;
    }

    private function toUtf8(string $bytes, ?string $charset): string
    {
        if ($bytes === '') {
            return '';
        }
        // ZBateson getContent() automatically transcodes MIME text parts to UTF-8.
        // Only transcode when bytes are not already valid UTF-8.
        if (mb_check_encoding($bytes, 'UTF-8')) {
            return $bytes;
        }
        $src = $charset !== null && trim($charset) !== '' ? strtoupper(trim($charset)) : 'ISO-8859-1';
        if (function_exists('mb_convert_encoding')) {
            $converted = @mb_convert_encoding($bytes, 'UTF-8', $src);
            if (is_string($converted) && $converted !== '') {
                return $converted;
            }
        }
        if (function_exists('iconv')) {
            $converted = @iconv($src, 'UTF-8//IGNORE', $bytes);
            if (is_string($converted)) {
                return $converted;
            }
        }
        return $bytes;
    }
}
