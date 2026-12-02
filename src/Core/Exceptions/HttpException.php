<?php

declare(strict_types=1);

namespace ThreatSuite\Core\Exceptions;

use RuntimeException;

class HttpException extends RuntimeException
{
    public function __construct(
        string $message,
        protected int $statusCode = 500,
        protected string $errorCode = 'INTERNAL_ERROR'
    ) {
        parent::__construct($message, $statusCode);
    }

    public function statusCode(): int
    {
        return $this->statusCode;
    }

    public function errorCode(): string
    {
        return $this->errorCode;
    }
}
