<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Crypto;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Providers\Adapters\HttpTransport;
use ThreatSuite\Modules\URLScope\SsrfGuard;

class WebhookService
{
    private SsrfGuard $ssrf;
    private HttpTransport $http;

    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
        ?SsrfGuard $ssrf = null,
        ?HttpTransport $http = null
    ) {
        $this->ssrf = $ssrf ?? new SsrfGuard();
        $this->http = $http ?? new HttpTransport();
    }

    public function registerWebhook(int $organizationId, int $actorUserId, string $name, string $targetUrl, array $eventTypes, string $signingSecret): string
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($signingSecret) < 12) {
            throw new ValidationException('Webhook name and signing secret (min 12 chars) are required.');
        }

        // Enforce HTTPS + strict SSRF blocking before persisting webhook destination
        $validated = $this->ssrf->validateAndResolveUrl($targetUrl);
        if ($validated['scheme'] !== 'https') {
            throw new ValidationException('Webhook endpoints must use HTTPS.');
        }

        $crypto = new Crypto((string) $this->config->get('app.encryption_key', ''));
        $uid = AuditService::uuidV4();
        $this->db->execute(
            'INSERT INTO email_webhooks (webhook_uid, organization_id, name, target_url, event_types_json, secret_encrypted, enabled, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)',
            [
                $uid,
                $organizationId,
                mb_substr($name, 0, 120),
                $targetUrl,
                json_encode(array_values(array_unique($eventTypes)), JSON_UNESCAPED_SLASHES),
                $crypto->encrypt($signingSecret),
                $actorUserId,
                gmdate('Y-m-d H:i:s'),
            ]
        );
        return $uid;
    }

    /** @param array<string, mixed> $payloadData */
    public function dispatchEvent(int $organizationId, string $eventType, array $payloadData): void
    {
        $hooks = $this->db->fetchAll('SELECT * FROM email_webhooks WHERE organization_id = ? AND enabled = 1', [$organizationId]);
        if ($hooks === []) {
            return;
        }

        $crypto = new Crypto((string) $this->config->get('app.encryption_key', ''));
        $now = gmdate('Y-m-d H:i:s');
        $bodyArr = [
            'event' => $eventType,
            'organization_id' => $organizationId,
            'timestamp_utc' => $now,
            'data' => $payloadData,
        ];
        $bodyJson = json_encode($bodyArr, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $bodySha = hash('sha256', $bodyJson);

        foreach ($hooks as $hook) {
            $subscribed = json_decode((string) $hook['event_types_json'], true) ?: [];
            if ($subscribed !== [] && !in_array($eventType, $subscribed, true) && !in_array('*', $subscribed, true)) {
                continue;
            }

            $deliveryUid = AuditService::uuidV4();
            $sig = '';
            $status = 'failed';
            $httpStatus = null;
            $errMsg = null;

            try {
                $this->ssrf->validateAndResolveUrl((string) $hook['target_url']);
                $secret = $crypto->decrypt((string) $hook['secret_encrypted']);
                $sig = 'sha256=' . hash_hmac('sha256', $bodyJson, $secret);

                $resp = $this->http->request('POST', (string) $hook['target_url'], [
                    'Content-Type: application/json',
                    'X-EnvelopeX-Event: ' . $eventType,
                    'X-EnvelopeX-Delivery: ' . $deliveryUid,
                    'X-EnvelopeX-Signature: ' . $sig,
                ], $bodyJson, 1);

                $httpStatus = $resp['status'];
                if ($resp['status'] >= 200 && $resp['status'] < 300) {
                    $status = 'delivered';
                } else {
                    $errMsg = $resp['error'] ?? ('Webhook returned HTTP ' . $resp['status']);
                }
            } catch (ValidationException $e) {
                $status = 'blocked_ssrf';
                $errMsg = $e->getMessage();
            } catch (\Throwable $e) {
                $status = 'failed';
                $errMsg = $e->getMessage();
            }

            $this->db->execute(
                'INSERT INTO email_webhook_deliveries (
                    delivery_uid, organization_id, webhook_id, event_type, payload_sha256, payload_json,
                    signature_header, status, http_status, attempts, error_message, delivered_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)',
                [
                    $deliveryUid,
                    $organizationId,
                    (int) $hook['id'],
                    $eventType,
                    $bodySha,
                    $bodyJson,
                    $sig ?: 'unsigned',
                    $status,
                    $httpStatus,
                    $errMsg !== null ? mb_substr($errMsg, 0, 500) : null,
                    $status === 'delivered' ? $now : null,
                    $now,
                ]
            );
        }
    }

    /** @return list<array<string, mixed>> */
    public function listWebhooks(int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT id, webhook_uid, name, target_url, event_types_json, enabled, created_at FROM email_webhooks WHERE organization_id = ? ORDER BY id DESC',
            [$organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listDeliveries(int $organizationId, int $limit = 25): array
    {
        return $this->db->fetchAll(
            'SELECT d.*, w.name AS webhook_name
             FROM email_webhook_deliveries d INNER JOIN email_webhooks w ON w.id = d.webhook_id
             WHERE d.organization_id = ? ORDER BY d.id DESC LIMIT ?',
            [$organizationId, $limit]
        );
    }
}
