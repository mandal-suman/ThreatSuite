<?php

declare(strict_types=1);

namespace ThreatSuite\Core\Exceptions;

class AuthorizationException extends HttpException
{
    public function __construct(string $message = 'You do not have permission to perform this action.', string $errorCode = 'FORBIDDEN')
    {
        parent::__construct($message, 403, $errorCode);
    }
}
