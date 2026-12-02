<?php

declare(strict_types=1);

return [
    'name' => $_ENV['APP_NAME'] ?? 'ThreatSuite',
    'env' => $_ENV['APP_ENV'] ?? 'production',
    'debug' => filter_var($_ENV['APP_DEBUG'] ?? 'false', FILTER_VALIDATE_BOOLEAN),
    'url' => $_ENV['APP_URL'] ?? 'http://localhost:8000',
    'timezone' => $_ENV['APP_TIMEZONE'] ?? 'UTC',
    'encryption_key' => $_ENV['APP_ENCRYPTION_KEY'] ?? '',
    'storage' => [
        'quarantine' => $_ENV['EVIDENCE_STORAGE_PATH'] ?? 'storage/quarantine',
        'org_logos' => $_ENV['ORG_LOGO_STORAGE_PATH'] ?? 'storage/org_logos',
        'logs' => $_ENV['LOG_STORAGE_PATH'] ?? 'storage/logs',
    ],
    'default_max_upload_bytes' => (int) ($_ENV['DEFAULT_MAX_UPLOAD_BYTES'] ?? 10485760),
];
