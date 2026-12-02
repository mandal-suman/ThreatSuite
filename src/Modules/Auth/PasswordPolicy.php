<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Auth;

use ThreatSuite\Core\Exceptions\ValidationException;

final class PasswordPolicy
{
    /** @param array<string, mixed> $config */
    public function __construct(private readonly array $config = [])
    {
    }

    public function validate(string $password, string $email = ''): void
    {
        $min = (int) ($this->config['min_length'] ?? 12);
        $max = (int) ($this->config['max_length'] ?? 128);
        $len = mb_strlen($password);

        if ($len < $min) {
            throw new ValidationException("Password must be at least {$min} characters.", ['password' => "Minimum {$min} characters required."]);
        }
        if ($len > $max) {
            throw new ValidationException("Password must not exceed {$max} characters.", ['password' => "Maximum {$max} characters allowed."]);
        }

        $classes = 0;
        if (preg_match('/[a-z]/', $password) === 1) {
            $classes++;
        }
        if (preg_match('/[A-Z]/', $password) === 1) {
            $classes++;
        }
        if (preg_match('/[0-9]/', $password) === 1) {
            $classes++;
        }
        if (preg_match('/[^a-zA-Z0-9]/', $password) === 1) {
            $classes++;
        }
        if (($this->config['require_mixed_classes'] ?? true) && $classes < 3) {
            throw new ValidationException(
                'Password must include at least three of: uppercase letters, lowercase letters, numbers, and symbols.',
                ['password' => 'Use a mix of uppercase, lowercase, numbers, and symbols.']
            );
        }

        $lower = strtolower($password);
        foreach ((array) ($this->config['blocked_common'] ?? []) as $blocked) {
            if ($lower === strtolower((string) $blocked)) {
                throw new ValidationException('Password is too common and not permitted.', ['password' => 'Choose a stronger, non-common password.']);
            }
        }

        if ($email !== '') {
            $localPart = strtolower(explode('@', $email)[0] ?? '');
            if (strlen($localPart) >= 4 && str_contains($lower, $localPart)) {
                throw new ValidationException('Password must not contain your email identifier.', ['password' => 'Do not include your email address in the password.']);
            }
        }
    }

    public function hash(string $password): string
    {
        if (defined('PASSWORD_ARGON2ID')) {
            return password_hash($password, PASSWORD_ARGON2ID, [
                'memory_cost' => 65536,
                'time_cost' => 4,
                'threads' => 1,
            ]);
        }
        return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }

    public function verify(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    public function needsRehash(string $hash): bool
    {
        $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
        return password_needs_rehash($hash, $algo);
    }
}
