<?php

declare(strict_types=1);

namespace ThreatSuite\Core\Exceptions;

class ValidationException extends HttpException
{
    /** @param array<string, string> $errors */
    public function __construct(
        string $message,
        private array $errors = [],
        string $errorCode = 'VALIDATION_FAILED'
    ) {
        parent::__construct($message, 422, $errorCode);
    }

    /** @return array<string, string> */
    public function errors(): array
    {
        return $this->errors;
    }
}
