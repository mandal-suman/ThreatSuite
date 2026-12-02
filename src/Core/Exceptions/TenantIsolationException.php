<?php

declare(strict_types=1);

namespace ThreatSuite\Core\Exceptions;

class TenantIsolationException extends AuthorizationException
{
    public function __construct(string $message = 'Access denied outside the active organization boundary.')
    {
        parent::__construct($message, 'TENANT_ISOLATION_VIOLATION');
    }
}
