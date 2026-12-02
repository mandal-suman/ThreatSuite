<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

interface ParserInterface
{
    public function moduleKey(): string;

    public function parserVersion(): string;

    /** @return list<string> Supported file extensions or format keys */
    public function supportedFormats(): array;

    /** @param array<string, mixed> $context */
    public function parseFile(string $quarantinedFilePath, array $context = []): ParserResult;
}
