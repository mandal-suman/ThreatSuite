<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

interface IocSightingRecorderInterface
{
    /**
     * Persist IOC sightings idempotently without creating duplicate canonical IOC rows.
     *
     * @param list<IocSightingDto> $sightings
     * @return int Number of newly recorded sightings
     */
    public function recordSightings(array $sightings, int $actorUserId): int;
}
