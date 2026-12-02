<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

use DateTimeImmutable;
use DateTimeZone;
use RuntimeException;

final class View
{
    /** @var array<string, mixed> */
    private array $shared = [];

    public function __construct(
        private readonly string $viewsPath,
        private readonly CsrfProtection $csrf
    ) {
    }

    /** @param array<string, mixed> $data */
    public function share(array $data): void
    {
        $this->shared = array_merge($this->shared, $data);
    }

    /** @param array<string, mixed> $data */
    public function render(string $template, array $data = [], ?string $layout = 'layouts/app'): string
    {
        $vars = array_merge($this->shared, $data);
        $vars['view'] = $this;
        $content = $this->renderPartial($template, $vars);

        if ($layout === null) {
            return $content;
        }

        $vars['content'] = $content;
        return $this->renderPartial($layout, $vars);
    }

    /** @param array<string, mixed> $data */
    public function component(string $name, array $data = []): string
    {
        return $this->renderPartial('components/' . $name, array_merge($this->shared, $data, ['view' => $this]));
    }

    /** @param array<string, mixed> $data */
    private function renderPartial(string $template, array $data): string
    {
        $safeTemplate = str_replace('..', '', ltrim($template, '/'));
        $file = rtrim($this->viewsPath, '/') . '/' . $safeTemplate . '.php';
        if (!is_file($file)) {
            throw new RuntimeException('View template not found: ' . $safeTemplate);
        }

        extract($data, EXTR_SKIP);
        ob_start();
        try {
            require $file;
            return (string) ob_get_clean();
        } catch (\Throwable $e) {
            ob_end_clean();
            throw $e;
        }
    }

    public function e(mixed $value): string
    {
        return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public function csrfToken(): string
    {
        return $this->csrf->token();
    }

    public function csrfField(): string
    {
        return '<input type="hidden" name="_csrf_token" value="' . $this->e($this->csrf->token()) . '">';
    }

    public function formatTime(?string $utcTimestamp, string $timezone = 'UTC', string $format = 'Y-m-d H:i:s'): string
    {
        if ($utcTimestamp === null || trim($utcTimestamp) === '') {
            return '—';
        }
        try {
            $dt = new DateTimeImmutable($utcTimestamp, new DateTimeZone('UTC'));
            $tz = new DateTimeZone($timezone !== '' ? $timezone : 'UTC');
            $local = $dt->setTimezone($tz);
            return $local->format($format) . ' ' . $local->format('T');
        } catch (\Throwable) {
            return $this->e($utcTimestamp) . ' UTC';
        }
    }

    public function formatBytes(int $bytes): string
    {
        if ($bytes < 1024) {
            return $bytes . ' B';
        }
        $units = ['KB', 'MB', 'GB'];
        $value = $bytes / 1024;
        foreach ($units as $unit) {
            if ($value < 1024 || $unit === 'GB') {
                return number_format($value, 1) . ' ' . $unit;
            }
            $value /= 1024;
        }
        return number_format($value, 1) . ' GB';
    }
}
