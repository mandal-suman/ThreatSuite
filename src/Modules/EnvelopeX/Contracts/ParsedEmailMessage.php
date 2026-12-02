<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX\Contracts;

final class ParsedEmailMessage
{
    /**
     * @param list<array{
     *   order: int,
     *   name: string,
     *   name_lower: string,
     *   raw_value: string,
     *   decoded_value: string,
     *   is_malformed: bool
     * }> $headers
     * @param list<array{
     *   part_index: int,
     *   parent_part_index: ?int,
     *   depth: int,
     *   mime_type: string,
     *   charset: ?string,
     *   cte: ?string,
     *   disposition: ?string,
     *   content_id: ?string,
     *   filename: ?string,
     *   size_bytes: int,
     *   is_body_text: bool,
     *   is_body_html: bool,
     *   is_attachment: bool,
     *   is_inline: bool,
     *   content_sha256: ?string,
     *   decoded_text: ?string
     * }> $mimeParts
     * @param list<array{
     *   part_index: int,
     *   filename: string,
     *   declared_mime_type: string,
     *   disposition: ?string,
     *   content_id: ?string,
     *   is_inline: bool,
     *   bytes: string
     * }> $rawAttachments
     * @param list<string> $parseWarnings
     */
    public function __construct(
        public readonly string $parserVersion,
        public readonly string $status,
        public readonly array $headers,
        public readonly ?string $subject,
        public readonly ?string $dateRaw,
        public readonly ?string $dateUtc,
        public readonly ?string $messageId,
        public readonly ?string $inReplyTo,
        public readonly ?string $referencesHeader,
        public readonly ?string $mimeVersion,
        public readonly ?string $contentType,
        public readonly ?string $plainBody,
        public readonly ?string $htmlBody,
        public readonly array $mimeParts,
        public readonly array $rawAttachments,
        public readonly array $parseWarnings = [],
        public readonly int $durationMs = 0
    ) {
    }
}
