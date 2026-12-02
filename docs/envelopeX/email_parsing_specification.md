# EnvelopeX — Email Parsing Specification

- **Library:** `zbateson/mail-mime-parser` (`^4.0`, BSD-2-Clause License, pure PHP 8.1+ using `ext-mbstring` / `ext-iconv`).
- **Safety Caps:** `MAX_RAW_BYTES = 25 MB`, `MAX_MIME_DEPTH = 10`, `MAX_PARTS = 100`, `MAX_PART_DECODED_BYTES = 5 MB`.
- **Supported MIME Structures:** `multipart/mixed`, `multipart/alternative`, `multipart/related`, nested `message/rfc822`, `text/plain`, `text/html`, Base64, Quoted-Printable, `7bit`/`8bit`, RFC 2047 header decoding, RFC 2231 filenames, `Content-ID` inline attachments.
- **Malformed Input Handling:** `EmailParserService::fallbackHeaderOnlyParse()` catches primary parser errors or header-only fragments without losing header order, duplicates, or raw evidence. All decoded text parts normalize cleanly to UTF-8.
- **Immutability:** Raw evidence bytes in `storage/quarantine/` are never altered or overwritten.
