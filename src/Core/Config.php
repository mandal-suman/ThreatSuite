<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

final class Config
{
    /** @var array<string, array<string, mixed>> */
    private array $items = [];

    public function __construct(private readonly string $basePath)
    {
        $this->loadEnv($this->basePath . '/.env');
        $this->items['app'] = require $this->basePath . '/config/app.php';
        $this->items['database'] = require $this->basePath . '/config/database.php';
        $this->items['security'] = require $this->basePath . '/config/security.php';
    }

    public function basePath(string $relative = ''): string
    {
        if ($relative === '') {
            return $this->basePath;
        }
        return $this->basePath . '/' . ltrim($relative, '/');
    }

    public function resolvePath(string $path): string
    {
        if (str_starts_with($path, '/')) {
            return rtrim($path, '/');
        }
        return $this->basePath($path);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $segments = explode('.', $key);
        $value = $this->items;
        foreach ($segments as $segment) {
            if (!is_array($value) || !array_key_exists($segment, $value)) {
                return $default;
            }
            $value = $value[$segment];
        }
        return $value;
    }

    private function loadEnv(string $envFile): void
    {
        if (!is_file($envFile) || !is_readable($envFile)) {
            return;
        }
        $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return;
        }
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            $pos = strpos($trimmed, '=');
            if ($pos === false) {
                continue;
            }
            $name = trim(substr($trimmed, 0, $pos));
            $val = trim(substr($trimmed, $pos + 1));
            if ($name === '') {
                continue;
            }
            if ((str_starts_with($val, '"') && str_ends_with($val, '"')) ||
                (str_starts_with($val, "'") && str_ends_with($val, "'"))) {
                $val = substr($val, 1, -1);
            }
            if (!array_key_exists($name, $_ENV) && getenv($name) === false) {
                $_ENV[$name] = $val;
                putenv($name . '=' . $val);
            } elseif (!array_key_exists($name, $_ENV)) {
                $envVal = getenv($name);
                if ($envVal !== false) {
                    $_ENV[$name] = $envVal;
                }
            }
        }
    }
}
