<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\LogSleuth;

use DateTimeImmutable;
use DateTimeZone;
use ThreatSuite\Contracts\IocSightingDto;
use ThreatSuite\Contracts\ParserInterface;
use ThreatSuite\Contracts\ParserResult;
use ThreatSuite\Modules\IOCVault\IocNormalizer;

final class LogSleuthParser implements ParserInterface
{
    public const VERSION = '1.0.0';
    public const FORMATS = ['auto', 'apache_access', 'nginx_access', 'linux_auth', 'syslog'];
    private const MAX_LINES = 100000;
    private const AUTOMATION_UA_PATTERNS = [
        'sqlmap', 'nikto', 'gobuster', 'dirbuster', 'masscan', 'nmap',
        'nuclei', 'wfuzz', 'ffuf', 'hydra', 'curl/', 'wget/', 'python-requests', 'zgrab',
    ];

    public function moduleKey(): string
    {
        return 'logsleuth';
    }

    public function parserVersion(): string
    {
        return self::VERSION;
    }

    /** @return list<string> */
    public function supportedFormats(): array
    {
        return ['apache_access', 'nginx_access', 'linux_auth', 'syslog'];
    }

    /** @param array<string, mixed> $context */
    public function parseFile(string $quarantinedFilePath, array $context = []): ParserResult
    {
        $start = hrtime(true);
        $requestedFormat = strtolower(trim((string) ($context['format'] ?? 'auto')));
        if (!in_array($requestedFormat, self::FORMATS, true)) {
            $requestedFormat = 'auto';
        }
        $assumedTz = (string) ($context['assumed_timezone'] ?? 'UTC');
        try {
            $tz = new DateTimeZone($assumedTz);
        } catch (\Throwable) {
            $assumedTz = 'UTC';
            $tz = new DateTimeZone('UTC');
        }
        $authFailThreshold = max(2, (int) ($context['auth_fail_threshold'] ?? 5));
        $authFailWindowSec = max(30, (int) ($context['auth_fail_window_seconds'] ?? 300));

        $fh = @fopen($quarantinedFilePath, 'rb');
        if ($fh === false) {
            return new ParserResult($this->moduleKey(), self::VERSION, 'failed', errors: ['Unable to open quarantined log file.']);
        }

        // Sample first 30 non-empty lines for format detection when 'auto'
        $sampleLines = [];
        while (!feof($fh) && count($sampleLines) < 30) {
            $line = fgets($fh);
            if ($line === false) {
                break;
            }
            $trimmed = rtrim($line, "\r\n");
            if ($trimmed !== '') {
                $sampleLines[] = $trimmed;
            }
        }
        rewind($fh);

        $format = $requestedFormat === 'auto' ? $this->detectFormat($sampleLines) : $requestedFormat;

        $totalLines = 0;
        $parsedLines = 0;
        $skippedLines = 0;
        $sampleErrors = [];
        $events = [];

        $ipCounts = [];
        $userCounts = [];
        $pathCounts = [];
        $statusDist = ['2xx' => 0, '3xx' => 0, '4xx' => 0, '5xx' => 0, 'other' => 0];
        $timelineBuckets = [];
        $authFailuresByIp = [];
        $authFailuresByUser = [];
        $httpErrorsByIp = [];
        $suspiciousMethodEvents = [];
        $automationUaStats = [];
        $observedIps = [];

        while (!feof($fh) && $totalLines < self::MAX_LINES) {
            $raw = fgets($fh);
            if ($raw === false) {
                break;
            }
            $totalLines++;
            $line = rtrim($raw, "\r\n");
            if ($line === '') {
                continue;
            }

            $parsed = match ($format) {
                'apache_access', 'nginx_access' => $this->parseWebAccessLine($line, $tz),
                'linux_auth' => $this->parseLinuxAuthLine($line, $tz),
                default => $this->parseSyslogLine($line, $tz),
            };

            if ($parsed === null) {
                $skippedLines++;
                if (count($sampleErrors) < 25) {
                    $sampleErrors[] = [
                        'line_number' => $totalLines,
                        'reason' => "Line did not match {$format} grammar",
                        'raw_snippet' => mb_substr($line, 0, 220),
                    ];
                }
                continue;
            }

            $parsedLines++;
            $parsed['line_number'] = $totalLines;
            $parsed['raw_line'] = mb_substr($line, 0, 4000);
            $events[] = $parsed;

            $ip = $parsed['source_ip'];
            if ($ip !== null) {
                $ipCounts[$ip] = ($ipCounts[$ip] ?? 0) + 1;
                $observedIps[$ip] = true;
            }
            $user = $parsed['username'];
            if ($user !== null) {
                $userCounts[$user] = ($userCounts[$user] ?? 0) + 1;
            }
            $uri = $parsed['uri_path'];
            if ($uri !== null) {
                $pathCounts[$uri] = ($pathCounts[$uri] ?? 0) + 1;
            }
            $status = $parsed['http_status'];
            if ($status !== null) {
                $bucket = match (intdiv($status, 100)) {
                    2 => '2xx',
                    3 => '3xx',
                    4 => '4xx',
                    5 => '5xx',
                    default => 'other',
                };
                $statusDist[$bucket]++;
                if ($status >= 400 && $ip !== null) {
                    $httpErrorsByIp[$ip][] = ['line' => $totalLines, 'status' => $status, 'uri' => $uri, 'ts' => $parsed['occurred_at_utc']];
                }
            }

            if ($parsed['occurred_at_utc'] !== null) {
                $hourKey = substr($parsed['occurred_at_utc'], 0, 13) . ':00Z';
                $timelineBuckets[$hourKey] = ($timelineBuckets[$hourKey] ?? 0) + 1;
            }

            if ($parsed['outcome'] === 'failed_auth') {
                if ($ip !== null) {
                    $authFailuresByIp[$ip][] = ['line' => $totalLines, 'ts' => $parsed['occurred_at_utc'], 'user' => $user];
                }
                if ($user !== null) {
                    $authFailuresByUser[$user][] = ['line' => $totalLines, 'ts' => $parsed['occurred_at_utc'], 'ip' => $ip];
                }
            }

            if ($parsed['http_method'] !== null && in_array($parsed['http_method'], ['PUT', 'DELETE', 'CONNECT', 'TRACE', 'TRACK'], true)) {
                if (count($suspiciousMethodEvents) < 25) {
                    $suspiciousMethodEvents[] = ['line' => $totalLines, 'method' => $parsed['http_method'], 'ip' => $ip, 'uri' => $uri];
                }
            }

            if ($parsed['user_agent'] !== null && $format !== 'linux_auth' && $format !== 'syslog') {
                $uaReason = $this->classifyUserAgent($parsed['user_agent']);
                if ($uaReason !== null) {
                    $uaKey = $uaReason . '::' . mb_substr($parsed['user_agent'], 0, 120);
                    if (!isset($automationUaStats[$uaKey])) {
                        $automationUaStats[$uaKey] = ['reason' => $uaReason, 'ua' => mb_substr($parsed['user_agent'], 0, 160), 'count' => 0, 'sample_lines' => []];
                    }
                    $automationUaStats[$uaKey]['count']++;
                    if (count($automationUaStats[$uaKey]['sample_lines']) < 5) {
                        $automationUaStats[$uaKey]['sample_lines'][] = $totalLines;
                    }
                }
            }
        }
        fclose($fh);

        $detections = $this->buildDetections(
            $authFailuresByIp,
            $authFailuresByUser,
            $httpErrorsByIp,
            $suspiciousMethodEvents,
            $automationUaStats,
            $authFailThreshold,
            $authFailWindowSec
        );

        arsort($ipCounts);
        arsort($userCounts);
        arsort($pathCounts);
        ksort($timelineBuckets);

        $orgId = (int) ($context['organization_id'] ?? 0);
        $caseId = isset($context['case_id']) ? (int) $context['case_id'] : null;
        $artifactId = isset($context['artifact_id']) ? (int) $context['artifact_id'] : null;
        $observedAt = gmdate('Y-m-d H:i:s');

        $extractedIndicators = [];
        $sightings = [];
        foreach (array_keys($observedIps) as $ip) {
            $type = str_contains($ip, ':') ? 'ipv6' : 'ipv4';
            $isPriv = IocNormalizer::isPrivateOrReservedIp($ip);
            $extractedIndicators[] = [
                'type' => $type,
                'value' => $ip,
                'count' => $ipCounts[$ip] ?? 1,
                'is_private_or_reserved' => $isPriv,
            ];
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'logsleuth', $type, $ip, $ip, "source_ip ({$format})", $observedAt);
        }

        $durationMs = (int) round((hrtime(true) - $start) / 1_000_000);
        $status = ($parsedLines === 0 && $skippedLines > 0) ? 'failed' : ($skippedLines > 0 ? 'partial' : 'completed');

        return new ParserResult(
            moduleKey: $this->moduleKey(),
            parserVersion: self::VERSION,
            status: $status,
            structuredData: [
                'parser_format' => $format,
                'assumed_timezone' => $assumedTz,
                'total_lines' => $totalLines,
                'parsed_lines' => $parsedLines,
                'skipped_lines' => $skippedLines,
                'events' => $events,
                'summary' => [
                    'top_source_ips' => array_slice($ipCounts, 0, 15, true),
                    'top_usernames' => array_slice($userCounts, 0, 15, true),
                    'top_paths' => array_slice($pathCounts, 0, 15, true),
                    'status_distribution' => $statusDist,
                    'timeline_buckets' => $timelineBuckets,
                ],
                'detections' => $detections,
                'extracted_indicators' => $extractedIndicators,
                'sample_errors' => $sampleErrors,
            ],
            sightings: $sightings,
            findings: $detections,
            qualityMetrics: [
                'parser_format' => $format,
                'total_lines' => $totalLines,
                'parsed_lines' => $parsedLines,
                'skipped_lines' => $skippedLines,
            ],
            errors: $skippedLines > 0 ? ["{$skippedLines} line(s) did not match {$format} format."] : [],
            durationMs: $durationMs
        );
    }

    /** @param list<string> $sampleLines */
    public function detectFormat(array $sampleLines): string
    {
        $scores = ['apache_access' => 0, 'nginx_access' => 0, 'linux_auth' => 0, 'syslog' => 0];
        $tz = new DateTimeZone('UTC');

        foreach ($sampleLines as $line) {
            if (preg_match('/sshd(?:\[\d+\])?:/', $line) === 1 || preg_match('/\b(Failed|Accepted) (?:password|publickey)\b/', $line) === 1) {
                $scores['linux_auth'] += 2;
            }
            if ($this->parseWebAccessLine($line, $tz) !== null) {
                $scores['nginx_access']++;
                $scores['apache_access']++;
            } elseif ($this->parseSyslogLine($line, $tz) !== null) {
                $scores['syslog']++;
            }
        }

        arsort($scores);
        $best = (string) array_key_first($scores);
        return ($scores[$best] ?? 0) > 0 ? $best : 'syslog';
    }

    /** @return array<string, mixed>|null */
    private function parseWebAccessLine(string $line, DateTimeZone $tz): ?array
    {
        // Combined Log Format (Apache & Nginx standard access log)
        $pattern = '/^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?/';
        if (preg_match($pattern, $line, $m) !== 1) {
            return null;
        }

        $ip = filter_var($m[1], FILTER_VALIDATE_IP) !== false ? $m[1] : null;
        $user = ($m[3] !== '-' && $m[3] !== '') ? $m[3] : null;
        $rawTs = $m[4];
        $utcTs = $this->normalizeTimestamp($rawTs, 'd/M/Y:H:i:s O', $tz);

        $requestParts = explode(' ', $m[5], 3);
        $method = isset($requestParts[0]) && preg_match('/^[A-Z]{2,12}$/', $requestParts[0]) === 1 ? $requestParts[0] : null;
        $uri = $requestParts[1] ?? null;
        $status = (int) $m[6];
        $ua = $m[9] ?? null;

        return [
            'raw_timestamp' => $rawTs,
            'occurred_at_utc' => $utcTs,
            'event_type' => 'http_access',
            'source_ip' => $ip,
            'username' => $user !== null ? mb_substr($user, 0, 160) : null,
            'http_method' => $method,
            'uri_path' => $uri !== null ? mb_substr($uri, 0, 1024) : null,
            'http_status' => $status,
            'user_agent' => $ua !== null ? mb_substr($ua, 0, 512) : null,
            'outcome' => $status >= 400 ? 'http_error' : 'http_ok',
            'fields' => ['bytes' => $m[7], 'referer' => $m[8] ?? null],
        ];
    }

    /** @return array<string, mixed>|null */
    private function parseLinuxAuthLine(string $line, DateTimeZone $tz): ?array
    {
        // RFC3164 syslog header or ISO8601 prefix + sshd/sudo/pam message
        if (preg_match('/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[^\s]+)\s+(\S+)\s+([^\s:]+)(?:\[(\d+)\])?:\s+(.*)$/', $line, $m) !== 1) {
            return null;
        }

        $rawTs = $m[1];
        $utcTs = $this->normalizeSyslogTimestamp($rawTs, $tz);
        $host = $m[2];
        $process = $m[3];
        $msg = $m[5];

        $ip = null;
        if (preg_match('/\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\b/', $msg, $mi) === 1 && filter_var($mi[1], FILTER_VALIDATE_IP) !== false) {
            $ip = $mi[1];
        }

        $user = null;
        if (preg_match('/\bfor\s+(?:invalid user\s+)?([^\s]+)\s+from\b/i', $msg, $mu) === 1) {
            $user = $mu[1];
        } elseif (preg_match('/\buser=([^\s;]+)/i', $msg, $mu2) === 1) {
            $user = $mu2[1];
        }

        $outcome = 'info';
        if (preg_match('/\b(Failed|Invalid user|authentication failure|Did not receive identification)\b/i', $msg) === 1) {
            $outcome = 'failed_auth';
        } elseif (preg_match('/\bAccepted\b/i', $msg) === 1) {
            $outcome = 'accepted_auth';
        }

        return [
            'raw_timestamp' => $rawTs,
            'occurred_at_utc' => $utcTs,
            'event_type' => 'auth_' . strtolower($process),
            'source_ip' => $ip,
            'username' => $user !== null ? mb_substr($user, 0, 160) : null,
            'http_method' => null,
            'uri_path' => null,
            'http_status' => null,
            'user_agent' => null,
            'outcome' => $outcome,
            'fields' => ['host' => $host, 'process' => $process, 'pid' => $m[4] !== '' ? $m[4] : null],
        ];
    }

    /** @return array<string, mixed>|null */
    private function parseSyslogLine(string $line, DateTimeZone $tz): ?array
    {
        if (preg_match('/^(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[^\s]+)\s+(\S+)\s+([^\s:]+)(?:\[(\d+)\])?:\s*(.*)$/', $line, $m) !== 1) {
            return null;
        }
        $rawTs = $m[1];
        $utcTs = $this->normalizeSyslogTimestamp($rawTs, $tz);
        $msg = $m[5];

        $ip = null;
        if (preg_match('/\b(\d{1,3}(?:\.\d{1,3}){3})\b/', $msg, $mi) === 1 && filter_var($mi[1], FILTER_VALIDATE_IP) !== false) {
            $ip = $mi[1];
        }

        return [
            'raw_timestamp' => $rawTs,
            'occurred_at_utc' => $utcTs,
            'event_type' => 'syslog_' . strtolower($m[3]),
            'source_ip' => $ip,
            'username' => null,
            'http_method' => null,
            'uri_path' => null,
            'http_status' => null,
            'user_agent' => null,
            'outcome' => 'syslog_event',
            'fields' => ['host' => $m[2], 'process' => $m[3], 'message' => mb_substr($msg, 0, 500)],
        ];
    }

    private function normalizeTimestamp(string $raw, string $format, DateTimeZone $fallbackTz): ?string
    {
        $dt = DateTimeImmutable::createFromFormat($format, $raw);
        if ($dt === false) {
            try {
                $dt = new DateTimeImmutable($raw, $fallbackTz);
            } catch (\Throwable) {
                return null;
            }
        }
        return $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    private function normalizeSyslogTimestamp(string $raw, DateTimeZone $assumedTz): ?string
    {
        try {
            if (preg_match('/^\d{4}-\d{2}-\d{2}T/', $raw) === 1) {
                $dt = new DateTimeImmutable($raw);
                return $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
            }
            $normalized = preg_replace('/\s+/', ' ', trim($raw)) ?? $raw;
            $dt = DateTimeImmutable::createFromFormat('M j H:i:s Y', $normalized . ' ' . gmdate('Y'), $assumedTz);
            if ($dt === false) {
                return null;
            }
            return $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        } catch (\Throwable) {
            return null;
        }
    }

    private function classifyUserAgent(string $ua): ?string
    {
        $trim = trim($ua);
        if ($trim === '' || $trim === '-') {
            return 'empty_or_dash_user_agent';
        }
        $lower = strtolower($trim);
        foreach (self::AUTOMATION_UA_PATTERNS as $pat) {
            if (str_contains($lower, $pat)) {
                return 'known_automation_user_agent';
            }
        }
        return null;
    }

    /**
     * @param array<string, list<array<string, mixed>>> $authFailuresByIp
     * @param array<string, list<array<string, mixed>>> $authFailuresByUser
     * @param array<string, list<array<string, mixed>>> $httpErrorsByIp
     * @param list<array<string, mixed>> $suspiciousMethodEvents
     * @param array<string, array<string, mixed>> $automationUaStats
     * @return list<array<string, mixed>>
     */
    private function buildDetections(
        array $authFailuresByIp,
        array $authFailuresByUser,
        array $httpErrorsByIp,
        array $suspiciousMethodEvents,
        array $automationUaStats,
        int $authFailThreshold,
        int $authFailWindowSec
    ): array {
        $detections = [];

        foreach ($authFailuresByIp as $ip => $events) {
            $burst = $this->findMaxWindowBurst($events, $authFailWindowSec);
            if ($burst['count'] >= $authFailThreshold) {
                $detections[] = [
                    'rule' => 'auth_failure_burst_by_ip',
                    'severity' => $burst['count'] >= ($authFailThreshold * 3) ? 'high' : 'medium',
                    'threshold' => ">= {$authFailThreshold} failures within {$authFailWindowSec}s",
                    'subject' => $ip,
                    'match_count' => $burst['count'],
                    'time_range' => $burst['start'] . ' .. ' . $burst['end'],
                    'sample_lines' => $burst['sample_lines'],
                    'explanation' => "Source IP {$ip} generated {$burst['count']} failed authentication events within {$authFailWindowSec}s.",
                ];
            }
        }

        foreach ($authFailuresByUser as $user => $events) {
            $burst = $this->findMaxWindowBurst($events, $authFailWindowSec);
            if ($burst['count'] >= $authFailThreshold) {
                $detections[] = [
                    'rule' => 'auth_failure_burst_by_account',
                    'severity' => 'medium',
                    'threshold' => ">= {$authFailThreshold} failures within {$authFailWindowSec}s",
                    'subject' => $user,
                    'match_count' => $burst['count'],
                    'time_range' => $burst['start'] . ' .. ' . $burst['end'],
                    'sample_lines' => $burst['sample_lines'],
                    'explanation' => "Account '{$user}' experienced {$burst['count']} failed authentication attempts within {$authFailWindowSec}s.",
                ];
            }
        }

        foreach ($httpErrorsByIp as $ip => $errs) {
            if (count($errs) >= 10) {
                $detections[] = [
                    'rule' => 'http_4xx_5xx_spike',
                    'severity' => 'medium',
                    'threshold' => '>= 10 HTTP 4xx/5xx responses from single IP',
                    'subject' => $ip,
                    'match_count' => count($errs),
                    'time_range' => ($errs[0]['ts'] ?? 'unknown') . ' .. ' . ($errs[count($errs) - 1]['ts'] ?? 'unknown'),
                    'sample_lines' => array_slice(array_column($errs, 'line'), 0, 5),
                    'explanation' => "Source IP {$ip} triggered " . count($errs) . " HTTP 4xx/5xx error responses (possible scanning or broken client).",
                ];
            }
        }

        if ($suspiciousMethodEvents !== []) {
            $detections[] = [
                'rule' => 'unusual_http_methods',
                'severity' => 'low',
                'threshold' => 'Presence of PUT/DELETE/CONNECT/TRACE/TRACK',
                'subject' => count($suspiciousMethodEvents) . ' request(s)',
                'match_count' => count($suspiciousMethodEvents),
                'time_range' => 'log span',
                'sample_lines' => array_slice(array_column($suspiciousMethodEvents, 'line'), 0, 5),
                'explanation' => 'Requests used uncommon or potentially sensitive HTTP methods; verify whether authorized by the application.',
            ];
        }

        foreach ($automationUaStats as $stat) {
            if ($stat['count'] >= 3 || $stat['reason'] === 'known_automation_user_agent') {
                $detections[] = [
                    'rule' => $stat['reason'],
                    'severity' => 'low',
                    'threshold' => 'Empty/dash UA >= 3 or known scanner/automation UA pattern',
                    'subject' => $stat['ua'],
                    'match_count' => $stat['count'],
                    'time_range' => 'log span',
                    'sample_lines' => $stat['sample_lines'],
                    'explanation' => "Observed {$stat['count']} request(s) with {$stat['reason']} ({$stat['ua']}).",
                ];
            }
        }

        return $detections;
    }

    /** @param list<array<string, mixed>> $events
     *  @return array{count: int, start: string, end: string, sample_lines: list<int>}
     */
    private function findMaxWindowBurst(array $events, int $windowSec): array
    {
        if ($events === []) {
            return ['count' => 0, 'start' => '', 'end' => '', 'sample_lines' => []];
        }
        $withTs = [];
        foreach ($events as $ev) {
            $ts = $ev['ts'] !== null ? strtotime((string) $ev['ts'] . ' UTC') : false;
            if ($ts !== false) {
                $withTs[] = ['ts' => $ts, 'ts_str' => (string) $ev['ts'], 'line' => (int) $ev['line']];
            }
        }
        if ($withTs === []) {
            return [
                'count' => count($events),
                'start' => 'unknown',
                'end' => 'unknown',
                'sample_lines' => array_slice(array_column($events, 'line'), 0, 5),
            ];
        }
        usort($withTs, static fn (array $a, array $b): int => $a['ts'] <=> $b['ts']);

        $bestCount = 0;
        $bestStartIdx = 0;
        $bestEndIdx = 0;
        $left = 0;
        for ($right = 0, $n = count($withTs); $right < $n; $right++) {
            while (($withTs[$right]['ts'] - $withTs[$left]['ts']) > $windowSec) {
                $left++;
            }
            $curr = $right - $left + 1;
            if ($curr > $bestCount) {
                $bestCount = $curr;
                $bestStartIdx = $left;
                $bestEndIdx = $right;
            }
        }

        $slice = array_slice($withTs, $bestStartIdx, min(5, $bestCount));
        return [
            'count' => $bestCount,
            'start' => $withTs[$bestStartIdx]['ts_str'],
            'end' => $withTs[$bestEndIdx]['ts_str'],
            'sample_lines' => array_column($slice, 'line'),
        ];
    }
}
