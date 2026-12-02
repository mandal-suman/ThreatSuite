<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Crypto;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Providers\Adapters\HttpTransport;

class EmailConnectorService
{
    public const SUPPORTED_TYPES = [
        'm365_graph' => 'Microsoft 365 (Graph API Security Mailbox)',
        'google_workspace' => 'Google Workspace (Gmail API Reported Mailbox)',
        'imap_forwarding' => 'Security Reporting Forwarding / IMAP Bridge',
        'saml_sso' => 'Enterprise SAML 2.0 Identity Policy',
        'oidc_sso' => 'Enterprise OIDC Identity Policy',
    ];

    public const REPORTER_STATUSES = [
        'received' => 'Report Received',
        'under_review' => 'Analysis Completed / Under SOC Review',
        'confirmed_malicious' => 'Malicious Email Confirmed',
        'confirmed_benign' => 'Benign Email Confirmed',
        'info_requested' => 'Further Information Requested',
    ];

    private HttpTransport $http;

    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
        ?HttpTransport $http = null
    ) {
        $this->http = $http ?? new HttpTransport();
    }

    /** @param array<string, mixed> $configData */
    public function saveConnectorConfig(
        int $organizationId,
        int $actorUserId,
        string $connectorType,
        string $displayName,
        ?string $tenantIdentifier,
        ?string $targetMailbox,
        array $configData,
        ?string $plainSecret,
        bool $enabled
    ): string {
        if (!array_key_exists($connectorType, self::SUPPORTED_TYPES)) {
            throw new ValidationException("Unsupported enterprise connector type '{$connectorType}'.");
        }
        $displayName = trim($displayName);
        if ($displayName === '') {
            throw new ValidationException('Connector display name is required.');
        }

        $crypto = new Crypto((string) $this->config->get('app.encryption_key', ''));
        $existing = $this->db->fetchOne(
            'SELECT connector_uid, credentials_encrypted, credential_status FROM email_connector_configs WHERE organization_id = ? AND connector_type = ? AND display_name = ? LIMIT 1',
            [$organizationId, $connectorType, $displayName]
        );

        $uid = $existing !== null ? (string) $existing['connector_uid'] : AuditService::uuidV4();
        $encSecret = $existing['credentials_encrypted'] ?? null;
        $credStatus = $existing['credential_status'] ?? 'not_configured';

        if ($plainSecret !== null && trim($plainSecret) !== '') {
            $encSecret = $crypto->encrypt(trim($plainSecret));
            $credStatus = 'configured';
        }

        $now = gmdate('Y-m-d H:i:s');
        if ($existing === null) {
            $this->db->execute(
                'INSERT INTO email_connector_configs (
                    connector_uid, organization_id, connector_type, display_name, enabled,
                    tenant_identifier, target_mailbox, config_json, credentials_encrypted,
                    credential_status, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $uid,
                    $organizationId,
                    $connectorType,
                    mb_substr($displayName, 0, 120),
                    $enabled ? 1 : 0,
                    $tenantIdentifier !== null ? mb_substr($tenantIdentifier, 0, 255) : null,
                    $targetMailbox !== null ? mb_substr($targetMailbox, 0, 320) : null,
                    json_encode($configData, JSON_UNESCAPED_SLASHES),
                    $encSecret,
                    $credStatus,
                    $actorUserId,
                    $now,
                ]
            );
        } else {
            $this->db->execute(
                'UPDATE email_connector_configs SET enabled = ?, tenant_identifier = ?, target_mailbox = ?, config_json = ?, credentials_encrypted = ?, credential_status = ?, updated_by = ?, updated_at = ?
                 WHERE organization_id = ? AND connector_uid = ?',
                [
                    $enabled ? 1 : 0,
                    $tenantIdentifier !== null ? mb_substr($tenantIdentifier, 0, 255) : null,
                    $targetMailbox !== null ? mb_substr($targetMailbox, 0, 320) : null,
                    json_encode($configData, JSON_UNESCAPED_SLASHES),
                    $encSecret,
                    $credStatus,
                    $actorUserId,
                    $now,
                    $organizationId,
                    $uid,
                ]
            );
        }

        return $uid;
    }

    public function revokeConnector(int $organizationId, int $actorUserId, string $connectorUid): void
    {
        $this->db->execute(
            "UPDATE email_connector_configs SET enabled = 0, credentials_encrypted = NULL, credential_status = 'revoked', updated_by = ?, updated_at = ?
             WHERE organization_id = ? AND connector_uid = ?",
            [$actorUserId, gmdate('Y-m-d H:i:s'), $organizationId, $connectorUid]
        );
    }

    /**
     * Attempt live mailbox sync for M365 Graph or Google Workspace using least-privilege Mail.Read / gmail.readonly bearer token.
     * Returns explicit error blocker if OAuth/bearer credentials are missing or invalid (never mocks messages).
     *
     * @return array{ok: bool, message: string, fetched: list<array{external_id: string, raw_eml: string}>}
     */
    public function syncMailboxConnector(int $organizationId, string $connectorUid): array
    {
        $row = $this->db->fetchOne(
            'SELECT * FROM email_connector_configs WHERE organization_id = ? AND connector_uid = ? LIMIT 1',
            [$organizationId, $connectorUid]
        );
        if ($row === null || (int) $row['enabled'] !== 1 || empty($row['credentials_encrypted'])) {
            return ['ok' => false, 'message' => 'Connector is disabled or missing configured credentials.', 'fetched' => []];
        }

        $crypto = new Crypto((string) $this->config->get('app.encryption_key', ''));
        $token = $crypto->decrypt((string) $row['credentials_encrypted']);
        $type = (string) $row['connector_type'];
        $mailbox = (string) ($row['target_mailbox'] ?? '');

        if ($type === 'm365_graph') {
            if ($mailbox === '') {
                return ['ok' => false, 'message' => 'Microsoft 365 target mailbox UPN is required.', 'fetched' => []];
            }
            $url = 'https://graph.microsoft.com/v1.0/users/' . rawurlencode($mailbox) . '/mailFolders/Inbox/messages?$top=5&$select=id,subject';
            $resp = $this->http->request('GET', $url, ['Authorization: Bearer ' . $token, 'Accept: application/json']);
            if ($resp['status'] !== 200) {
                $err = $resp['error'] ?? ('Microsoft Graph returned HTTP ' . $resp['status'] . ' (valid Mail.Read Graph OAuth access token required).');
                $this->recordConnectorSyncStatus($organizationId, $connectorUid, $err);
                return ['ok' => false, 'message' => $err, 'fetched' => []];
            }
            $data = json_decode($resp['body'], true);
            $fetched = [];
            foreach ($data['value'] ?? [] as $msg) {
                if (empty($msg['id'])) {
                    continue;
                }
                $mimeResp = $this->http->request('GET', 'https://graph.microsoft.com/v1.0/users/' . rawurlencode($mailbox) . '/messages/' . rawurlencode((string) $msg['id']) . '/$value', ['Authorization: Bearer ' . $token]);
                if ($mimeResp['status'] === 200 && $mimeResp['body'] !== '') {
                    $fetched[] = ['external_id' => (string) $msg['id'], 'raw_eml' => $mimeResp['body']];
                }
            }
            $this->recordConnectorSyncStatus($organizationId, $connectorUid, null);
            return ['ok' => true, 'message' => count($fetched) . ' message(s) pulled via Microsoft Graph.', 'fetched' => $fetched];
        }

        if ($type === 'google_workspace') {
            $user = $mailbox !== '' ? $mailbox : 'me';
            $resp = $this->http->request('GET', 'https://gmail.googleapis.com/gmail/v1/users/' . rawurlencode($user) . '/messages?maxResults=5', ['Authorization: Bearer ' . $token, 'Accept: application/json']);
            if ($resp['status'] !== 200) {
                $err = $resp['error'] ?? ('Gmail API returned HTTP ' . $resp['status'] . ' (valid gmail.readonly OAuth token required).');
                $this->recordConnectorSyncStatus($organizationId, $connectorUid, $err);
                return ['ok' => false, 'message' => $err, 'fetched' => []];
            }
            $data = json_decode($resp['body'], true);
            $fetched = [];
            foreach ($data['messages'] ?? [] as $m) {
                if (empty($m['id'])) {
                    continue;
                }
                $rawResp = $this->http->request('GET', 'https://gmail.googleapis.com/gmail/v1/users/' . rawurlencode($user) . '/messages/' . rawurlencode((string) $m['id']) . '?format=raw', ['Authorization: Bearer ' . $token]);
                if ($rawResp['status'] === 200) {
                    $json = json_decode($rawResp['body'], true);
                    if (!empty($json['raw'])) {
                        $b64 = strtr((string) $json['raw'], '-_', '+/');
                        $eml = base64_decode($b64, true);
                        if (is_string($eml) && $eml !== '') {
                            $fetched[] = ['external_id' => (string) $m['id'], 'raw_eml' => $eml];
                        }
                    }
                }
            }
            $this->recordConnectorSyncStatus($organizationId, $connectorUid, null);
            return ['ok' => true, 'message' => count($fetched) . ' message(s) pulled via Gmail API.', 'fetched' => $fetched];
        }

        return ['ok' => false, 'message' => "Connector type '{$type}' is configuration/policy only and does not support active mailbox polling.", 'fetched' => []];
    }

    public function recordReporterSubmission(int $organizationId, ?int $submissionId, ?int $caseId, string $reporterEmail, ?string $reporterName, ?string $notes): string
    {
        $uid = AuditService::uuidV4();
        $this->db->execute(
            'INSERT INTO email_reporter_submissions (
                reporter_uid, organization_id, submission_id, case_id, reporter_email, reporter_name, reporter_notes,
                notification_status, reported_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uid,
                $organizationId,
                $submissionId,
                $caseId,
                mb_substr(strtolower(trim($reporterEmail)), 0, 320),
                $reporterName !== null ? mb_substr(trim($reporterName), 0, 160) : null,
                $notes !== null ? mb_substr(trim($notes), 0, 1000) : null,
                'received',
                gmdate('Y-m-d H:i:s'),
            ]
        );
        return $uid;
    }

    public function updateReporterNotification(int $organizationId, string $reporterUid, string $status): void
    {
        if (!array_key_exists($status, self::REPORTER_STATUSES)) {
            throw new ValidationException('Invalid reporter notification state.');
        }
        $this->db->execute(
            'UPDATE email_reporter_submissions SET notification_status = ?, last_notified_at = ? WHERE organization_id = ? AND reporter_uid = ?',
            [$status, gmdate('Y-m-d H:i:s'), $organizationId, $reporterUid]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listConnectors(int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT connector_uid, connector_type, display_name, enabled, tenant_identifier, target_mailbox, config_json, credential_status, last_sync_at, last_error, updated_at
             FROM email_connector_configs WHERE organization_id = ? ORDER BY connector_type ASC',
            [$organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listReporterSubmissions(int $organizationId, int $limit = 25): array
    {
        return $this->db->fetchAll(
            'SELECT r.*, s.submission_uid, s.subject, s.verdict, c.case_key
             FROM email_reporter_submissions r
             LEFT JOIN email_submissions s ON s.id = r.submission_id AND s.organization_id = r.organization_id
             LEFT JOIN cases c ON c.id = r.case_id AND c.organization_id = r.organization_id
             WHERE r.organization_id = ? ORDER BY r.reported_at DESC LIMIT ?',
            [$organizationId, $limit]
        );
    }

    private function recordConnectorSyncStatus(int $organizationId, string $connectorUid, ?string $error): void
    {
        $this->db->execute(
            'UPDATE email_connector_configs SET last_sync_at = ?, last_error = ? WHERE organization_id = ? AND connector_uid = ?',
            [gmdate('Y-m-d H:i:s'), $error !== null ? mb_substr($error, 0, 500) : null, $organizationId, $connectorUid]
        );
    }
}
