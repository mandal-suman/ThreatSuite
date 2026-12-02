<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Organization;

use DateTimeZone;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Rbac\AuthContext;

class OrganizationService
{
    public function __construct(
        private readonly OrganizationRepository $repo,
        private readonly AuditService $audit,
        private readonly Config $config
    ) {
    }

    /** @return array<string, string> */
    public function defaultSettings(): array
    {
        return [
            'evidence_retention_days' => '365',
            'audit_retention_days' => '730',
            'max_upload_bytes' => (string) $this->config->get('app.default_max_upload_bytes', 10485760),
            'allowed_file_types' => 'eml,log,txt,csv,json',
            'session_idle_minutes' => (string) $this->config->get('security.session.idle_minutes', 30),
            'enabled_external_providers' => 'none',
        ];
    }

    /** @return array<string, string> */
    public function getEffectiveSettings(int $organizationId): array
    {
        return array_merge($this->defaultSettings(), $this->repo->getSettings($organizationId));
    }

    /** @param array<string, mixed> $input */
    public function createOrganization(array $input, ?int $actorUserId, Request $request): int
    {
        $validated = $this->validateProfileInput($input, true);
        if ($this->repo->findBySlug($validated['slug']) !== null) {
            throw new ValidationException('Organization slug is already in use.', ['slug' => 'Choose a unique URL-safe slug.']);
        }

        $orgId = $this->repo->create([
            'org_uid' => AuditService::uuidV4(),
            'name' => $validated['name'],
            'slug' => $validated['slug'],
            'contact_email' => $validated['contact_email'],
            'website' => $validated['website'],
            'timezone' => $validated['timezone'],
            'locale' => $validated['locale'],
            'status' => 'active',
        ]);

        foreach ($this->defaultSettings() as $k => $v) {
            $this->repo->upsertSetting($orgId, $k, $v, $actorUserId);
        }

        $this->audit->record(
            $orgId,
            $actorUserId,
            $actorUserId !== null ? 'user' : 'system',
            $actorUserId !== null ? 'platform_owner' : 'setup',
            'organization',
            'organization.create',
            'success',
            $request,
            'organization',
            (string) $orgId,
            null,
            null,
            ['name' => $validated['name'], 'slug' => $validated['slug'], 'timezone' => $validated['timezone']]
        );

        return $orgId;
    }

    /** @param array<string, mixed> $input */
    public function updateProfile(AuthContext $ctx, int $organizationId, array $input, Request $request): void
    {
        $existing = $this->repo->findById($organizationId);
        if ($existing === null) {
            throw new ValidationException('Organization not found.');
        }

        $validated = $this->validateProfileInput($input, false);
        $this->repo->updateProfile($organizationId, $validated);

        foreach (['name', 'contact_email', 'website', 'timezone', 'locale'] as $field) {
            $old = (string) ($existing[$field] ?? '');
            $new = (string) ($validated[$field] ?? '');
            if ($old !== $new) {
                $this->repo->upsertSetting($organizationId, 'profile.' . $field, $new, $ctx->userId);
            }
        }

        $this->audit->record(
            $organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'organization',
            'organization.update_profile',
            'success',
            $request,
            'organization',
            (string) $organizationId,
            null,
            null,
            [
                'before' => ['name' => $existing['name'], 'timezone' => $existing['timezone'], 'contact_email' => $existing['contact_email']],
                'after' => ['name' => $validated['name'], 'timezone' => $validated['timezone'], 'contact_email' => $validated['contact_email']],
            ],
            null,
            $ctx->sessionRef
        );
    }

    /** @param array<string, mixed> $input */
    public function updateSettings(AuthContext $ctx, int $organizationId, array $input, Request $request): void
    {
        $errors = [];
        $evidenceRetention = (int) ($input['evidence_retention_days'] ?? 365);
        $auditRetention = (int) ($input['audit_retention_days'] ?? 730);
        $maxUploadMb = (int) ($input['max_upload_mb'] ?? 10);
        $idleMinutes = (int) ($input['session_idle_minutes'] ?? 30);

        $rawAllowed = trim((string) ($input['allowed_file_types'] ?? 'eml,log,txt,csv,json'));
        $allowedExts = array_values(array_filter(array_map(
            static fn (string $ext): string => strtolower(preg_replace('/[^a-zA-Z0-9]/', '', trim($ext)) ?? ''),
            explode(',', $rawAllowed)
        )));

        $permittedPool = ['eml', 'log', 'txt', 'csv', 'json'];
        $allowedExts = array_values(array_intersect($allowedExts, $permittedPool));

        if ($evidenceRetention < 7 || $evidenceRetention > 3650) {
            $errors['evidence_retention_days'] = 'Evidence retention must be between 7 and 3650 days.';
        }
        if ($auditRetention < 30 || $auditRetention > 3650) {
            $errors['audit_retention_days'] = 'Audit retention must be between 30 and 3650 days.';
        }
        if ($maxUploadMb < 1 || $maxUploadMb > 50) {
            $errors['max_upload_mb'] = 'Maximum upload size must be between 1 MB and 50 MB.';
        }
        if ($idleMinutes < 5 || $idleMinutes > 240) {
            $errors['session_idle_minutes'] = 'Idle timeout must be between 5 and 240 minutes.';
        }
        if ($allowedExts === []) {
            $errors['allowed_file_types'] = 'Select at least one supported safe file type (eml, log, txt, csv, json).';
        }

        if ($errors !== []) {
            throw new ValidationException('Invalid organization settings.', $errors);
        }

        $before = $this->getEffectiveSettings($organizationId);
        $updates = [
            'evidence_retention_days' => (string) $evidenceRetention,
            'audit_retention_days' => (string) $auditRetention,
            'max_upload_bytes' => (string) ($maxUploadMb * 1048576),
            'allowed_file_types' => implode(',', $allowedExts),
            'session_idle_minutes' => (string) $idleMinutes,
        ];

        foreach ($updates as $k => $v) {
            $this->repo->upsertSetting($organizationId, $k, $v, $ctx->userId);
        }

        $this->audit->record(
            $organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'organization',
            'organization.update_settings',
            'success',
            $request,
            'organization_settings',
            (string) $organizationId,
            null,
            null,
            ['before' => $before, 'after' => $updates],
            null,
            $ctx->sessionRef
        );
    }

    /** @param array<string, mixed> $file */
    public function uploadLogo(AuthContext $ctx, int $organizationId, array $file, Request $request): void
    {
        if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || !is_string($file['tmp_name'] ?? null)) {
            throw new ValidationException('Logo upload failed.', ['logo' => 'Please select a valid PNG, JPEG, or WebP image.']);
        }
        $tmpPath = (string) $file['tmp_name'];
        $size = (int) ($file['size'] ?? 0);
        $maxBytes = (int) $this->config->get('security.org_logo.max_bytes', 1048576);
        if ($size <= 0 || $size > $maxBytes) {
            throw new ValidationException('Logo file exceeds 1 MB limit.', ['logo' => 'Maximum logo size is 1 MB.']);
        }

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mime = (string) $finfo->file($tmpPath);
        $allowedMimes = (array) $this->config->get('security.org_logo.allowed_mime_types', ['image/png', 'image/jpeg', 'image/webp']);
        if (!in_array($mime, $allowedMimes, true)) {
            throw new ValidationException('Unsupported logo image format.', ['logo' => 'Only PNG, JPEG, and WebP logos are allowed.']);
        }

        $dims = @getimagesize($tmpPath);
        if ($dims === false || $dims[0] > 1024 || $dims[1] > 1024) {
            throw new ValidationException('Logo dimensions exceed 1024x1024 px.', ['logo' => 'Logo must be at most 1024x1024 pixels.']);
        }

        $ext = match ($mime) {
            'image/png' => 'png',
            'image/jpeg' => 'jpg',
            'image/webp' => 'webp',
            default => 'bin',
        };
        $storageDir = $this->config->resolvePath((string) $this->config->get('app.storage.org_logos', 'storage/org_logos'));
        if (!is_dir($storageDir)) {
            mkdir($storageDir, 0750, true);
        }
        $key = sprintf('org_%d_%s.%s', $organizationId, bin2hex(random_bytes(12)), $ext);
        $dest = $storageDir . '/' . $key;
        if (!move_uploaded_file($tmpPath, $dest) && !copy($tmpPath, $dest)) {
            throw new ValidationException('Failed to store organization logo.');
        }
        @chmod($dest, 0640);

        $this->repo->updateLogo($organizationId, $key, $mime);

        $this->audit->record(
            $organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'organization',
            'organization.update_logo',
            'success',
            $request,
            'organization',
            (string) $organizationId,
            null,
            null,
            ['mime_type' => $mime, 'size' => $size],
            null,
            $ctx->sessionRef
        );
    }

    public function changeStatus(AuthContext $ctx, int $organizationId, string $status, Request $request): void
    {
        if (!in_array($status, ['active', 'suspended', 'archived'], true)) {
            throw new ValidationException('Invalid organization status.');
        }
        $org = $this->repo->findById($organizationId);
        if ($org === null) {
            throw new ValidationException('Organization not found.');
        }

        $this->repo->updateStatus($organizationId, $status);
        $this->audit->record(
            $organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'organization',
            'organization.status_change',
            'success',
            $request,
            'organization',
            (string) $organizationId,
            null,
            null,
            ['before' => $org['status'], 'after' => $status],
            null,
            $ctx->sessionRef
        );
    }

    /** @param array<string, mixed> $input
     *  @return array{name: string, slug: string, contact_email: string, website: ?string, timezone: string, locale: string}
     */
    private function validateProfileInput(array $input, bool $requireSlug): array
    {
        $errors = [];
        $name = trim((string) ($input['name'] ?? ''));
        $slug = strtolower(trim((string) ($input['slug'] ?? '')));
        $email = trim((string) ($input['contact_email'] ?? ''));
        $website = trim((string) ($input['website'] ?? ''));
        $timezone = trim((string) ($input['timezone'] ?? 'UTC'));
        $locale = trim((string) ($input['locale'] ?? 'en_US'));

        if (mb_strlen($name) < 2 || mb_strlen($name) > 160) {
            $errors['name'] = 'Organization name must be between 2 and 160 characters.';
        }
        if ($requireSlug && preg_match('/^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$/', $slug) !== 1) {
            $errors['slug'] = 'Slug must be 3–80 lowercase alphanumeric characters or hyphens.';
        }
        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            $errors['contact_email'] = 'Enter a valid administrative contact email address.';
        }
        if ($website !== '') {
            $scheme = parse_url($website, PHP_URL_SCHEME);
            if (filter_var($website, FILTER_VALIDATE_URL) === false || !in_array(strtolower((string) $scheme), ['http', 'https'], true)) {
                $errors['website'] = 'Website must be a valid http:// or https:// URL.';
            }
        }
        if (!in_array($timezone, DateTimeZone::listIdentifiers(), true)) {
            $errors['timezone'] = 'Select a valid IANA timezone identifier.';
        }
        if (preg_match('/^[a-zA-Z]{2,5}([_-][a-zA-Z0-9]{2,8})?$/', $locale) !== 1) {
            $errors['locale'] = 'Invalid locale format (e.g. en_US).';
        }

        if ($errors !== []) {
            throw new ValidationException('Please correct the organization profile fields.', $errors);
        }

        return [
            'name' => $name,
            'slug' => $slug,
            'contact_email' => $email,
            'website' => $website !== '' ? $website : null,
            'timezone' => $timezone,
            'locale' => $locale,
        ];
    }
}
