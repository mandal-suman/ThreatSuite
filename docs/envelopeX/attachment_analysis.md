# EnvelopeX — Attachment Inventory & Static Forensics

- **Safe Quarantine (`AttachmentAnalysisService`):** Extracted bytes are written to non-executable `storage/quarantine/envelopex_attachments/<org_uid>/<YYYY>/<MM>/<uuid>.bin` (`chmod 0640`). Downloads require `artifacts.download` + case auth, are audited, and always force `Content-Type: application/octet-stream`.
- **Digests & Sniffing:** Computes `sha256`, `sha1`, and `md5`; compares declared Content-Type/extension against `finfo` magic bytes to flag disguised executables (`mime_extension_mismatch`).
- **Static Inspection (`StaticInspectionService`, zero file execution):**
  - **PDF:** Version, page count, `/Info` (`Author`, `Title`, `Creator`, `Producer`), `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/URI`.
  - **Microsoft Office (OOXML & OLE2):** Bounded `ZipArchive` check (`<=250` entries, `<=50 MB` uncompressed, path traversal rejection), `docProps/core.xml` author/dates, `vbaProject.bin` macro presence, external `.rels` template URI extraction, OLE2 macro signatures.
  - **PE Executables:** Parses `MZ` / `PE\0\0` COFF header architecture (`x86`, `x64`, `ARM64`), compile UTC timestamp, section table, strings, embedded IPs/URLs.
  - **Archives (ZIP):** Member list, compression ratio (`>100:1` decompression bomb detection), path-traversal detection, nested archives, executable entries.
  - **Scripts & Images:** Printable strings, suspicious PowerShell/WScript/shell keywords, `getimagesizefromstring()` dimensions, and safe EXIF metadata.
