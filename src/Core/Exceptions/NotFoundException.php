<?php

declare(strict_types=1);

namespace ThreatSuite\Core\Exceptions;

class NotFoundException extends HttpException
{
    public function __construct(string $message = 'The requested resource was not found.', string $errorCode = 'NOT_FOUND')
    {
        parent::__construct($message, 404, $errorCode);
    }
}
