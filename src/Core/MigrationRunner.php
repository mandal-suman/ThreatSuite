<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

use RuntimeException;

final class MigrationRunner
{
    public function __construct(
        private readonly Database $db,
        private readonly string $migrationsPath
    ) {
    }

    public function ensureTrackingTable(): void
    {
        $this->db->pdo()->exec(
            'CREATE TABLE IF NOT EXISTS schema_migrations (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                version VARCHAR(191) NOT NULL UNIQUE,
                checksum CHAR(64) NOT NULL,
                applied_at DATETIME NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );
    }

    /** @return list<string> */
    public function appliedVersions(): array
    {
        $this->ensureTrackingTable();
        $rows = $this->db->fetchAll('SELECT version FROM schema_migrations ORDER BY version ASC');
        return array_map(static fn (array $r): string => (string) $r['version'], $rows);
    }

    /** @return list<string> */
    public function pendingFiles(): array
    {
        $files = glob(rtrim($this->migrationsPath, '/') . '/*.sql') ?: [];
        sort($files);
        $applied = array_flip($this->appliedVersions());
        $pending = [];
        foreach ($files as $file) {
            $name = basename($file);
            if (!isset($applied[$name])) {
                $pending[] = $file;
            }
        }
        return $pending;
    }

    /** @return list<string> Applied migration filenames */
    public function migrate(): array
    {
        $this->ensureTrackingTable();
        $appliedNow = [];

        foreach ($this->pendingFiles() as $file) {
            $version = basename($file);
            $sql = file_get_contents($file);
            if ($sql === false) {
                throw new RuntimeException('Unable to read migration file: ' . $version);
            }
            $checksum = hash('sha256', $sql);

            $statements = $this->splitStatements($sql);
            foreach ($statements as $statement) {
                $this->db->pdo()->exec($statement);
            }

            $this->db->execute(
                'INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)',
                [$version, $checksum, gmdate('Y-m-d H:i:s')]
            );
            $appliedNow[] = $version;
        }

        return $appliedNow;
    }

    /** @return list<string> */
    public function splitStatements(string $sql): array
    {
        // Strip SQL line comments (-- ...) while preserving statement bodies
        $lines = preg_split('/\R/', $sql) ?: [];
        $cleaned = [];
        foreach ($lines as $line) {
            if (preg_match('/^\s*--/', $line) === 1) {
                continue;
            }
            $cleaned[] = $line;
        }
        $normalized = implode("\n", $cleaned);
        $parts = explode(";\n", $normalized . "\n");
        $statements = [];
        foreach ($parts as $part) {
            $trimmed = trim($part, " \t\n\r\0\x0B;");
            if ($trimmed !== '') {
                $statements[] = $trimmed;
            }
        }
        return $statements;
    }
}
