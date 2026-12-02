<?php

declare(strict_types=1);

namespace ThreatSuite\Core\Exceptions;

class AuthenticationException extends HttpException
{
    public function __construct(string $message = 'Authentication required.', string $errorCode = 'UNAUTHENTICATED')
    {
        parent::__construct($message, 401, $errorCode);
    }
}
