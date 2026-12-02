<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string $type 'severity'|'status'|'result'|'integrity'|'disposition'|'verdict' */
/** @var string $value */
$type = $type ?? 'status';
$value = strtolower((string) ($value ?? 'unknown'));
$label = ucwords(str_replace('_', ' ', $value));

$class = match ($type) {
    'severity' => match ($value) {
        'critical', 'high', 'medium', 'low', 'info', 'informational' => 'ts-sev-' . ($value === 'informational' ? 'info' : $value),
        default => 'ts-status-neutral',
    },
    'result' => 'ts-result-' . $value,
    'integrity' => match ($value) {
        'verified', 'match', 'pass' => 'ts-result-success',
        'mismatch', 'failed', 'fail' => 'ts-result-failure',
        default => 'ts-status-pending',
    },
    'disposition', 'verdict' => match ($value) {
        'malicious', 'confirmed' => 'ts-sev-critical',
        'suspicious', 'needs_review' => 'ts-sev-medium',
        'benign', 'active' => 'ts-result-success',
        'false_positive', 'dismissed', 'retired', 'expired' => 'ts-status-closed',
        default => 'ts-status-neutral',
    },
    default => match ($value) {
        'open', 'in_progress', 'pending_review', 'closed', 'active', 'disabled', 'locked', 'pending', 'suspended', 'revoked' => 'ts-status-' . $value,
        default => 'ts-status-neutral',
    },
};
?>
<span class="ts-pill <?= $view->e($class) ?>">
    <span class="ts-pill-dot" aria-hidden="true"></span>
    <span><?= $view->e($label) ?></span>
</span>
