<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rules;

use ThreatSuite\Core\Exceptions\ValidationException;

/**
 * Deterministic, allowlisted condition evaluator with ReDoS-safe bounded regex checks.
 * No eval(), no arbitrary code, no shell execution.
 */
final class SafeRuleEvaluator
{
    public const ALLOWED_OPS = ['eq', 'neq', 'contains', 'starts_with', 'in', 'gte', 'lte', 'regex'];
    public const MAX_REGEX_LENGTH = 160;
    public const MAX_INPUT_LENGTH = 4096;

    /**
     * Evaluate a list of AND-ed allowlisted conditions against a flat event array.
     *
     * @param list<array{field: string, op: string, value: mixed}> $conditions
     * @param array<string, mixed> $event
     */
    public static function matches(array $conditions, array $event): bool
    {
        foreach ($conditions as $cond) {
            $field = (string) ($cond['field'] ?? '');
            $op = (string) ($cond['op'] ?? '');
            $expected = $cond['value'] ?? null;

            if ($field === '' || !in_array($op, self::ALLOWED_OPS, true)) {
                throw new ValidationException("Unsupported rule operator '{$op}'.");
            }
            if (!array_key_exists($field, $event)) {
                return false;
            }
            $actual = $event[$field];
            $actualStr = mb_substr(is_scalar($actual) ? (string) $actual : '', 0, self::MAX_INPUT_LENGTH);

            $ok = match ($op) {
                'eq' => strtolower($actualStr) === strtolower((string) $expected),
                'neq' => strtolower($actualStr) !== strtolower((string) $expected),
                'contains' => $expected !== '' && stripos($actualStr, (string) $expected) !== false,
                'starts_with' => $expected !== '' && stripos($actualStr, (string) $expected) === 0,
                'in' => is_array($expected) && in_array(strtolower($actualStr), array_map(static fn ($v): string => strtolower((string) $v), $expected), true),
                'gte' => is_numeric($actual) && is_numeric($expected) && ((float) $actual >= (float) $expected),
                'lte' => is_numeric($actual) && is_numeric($expected) && ((float) $actual <= (float) $expected),
                'regex' => self::safeRegexMatch((string) $expected, $actualStr),
                default => false,
            };

            if (!$ok) {
                return false;
            }
        }
        return true;
    }

    /** Run a bounded ReDoS-safe regex match rejecting dangerous nested quantifiers. */
    public static function safeRegexMatch(string $pattern, string $subject): bool
    {
        if ($pattern === '' || strlen($pattern) > self::MAX_REGEX_LENGTH) {
            throw new ValidationException('Regex pattern must be 1–160 characters.');
        }
        if (preg_match('/(\(.+[+*]\)[+*])|(\.\*\.\*)/', $pattern) === 1) {
            throw new ValidationException('Regex rejected due to nested quantifier / ReDoS risk.');
        }
        $delimited = '/' . str_replace('/', '\/', $pattern) . '/i';
        $prevLimit = ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '10000');
        try {
            $res = @preg_match($delimited, mb_substr($subject, 0, self::MAX_INPUT_LENGTH));
            if ($res === false) {
                throw new ValidationException('Invalid or unsafe regex pattern.');
            }
            return $res === 1;
        } finally {
            if ($prevLimit !== false) {
                ini_set('pcre.backtrack_limit', $prevLimit);
            }
        }
    }

    /**
     * Dry-run test a rule definition against synthetic fixture events.
     *
     * @param list<array{field: string, op: string, value: mixed}> $conditions
     * @param list<array<string, mixed>> $fixtures
     * @return array{total: int, matched: int, matched_indices: list<int>}
     */
    public static function dryRun(array $conditions, array $fixtures): array
    {
        $matched = [];
        foreach ($fixtures as $idx => $event) {
            if (self::matches($conditions, $event)) {
                $matched[] = (int) $idx;
            }
        }
        return ['total' => count($fixtures), 'matched' => count($matched), 'matched_indices' => $matched];
    }
}
