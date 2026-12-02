<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rbac;

final class RbacDefinitions
{
    /** @return list<array{key: string, module: string, action: string, description: string}> */
    public static function permissions(): array
    {
        return [
            ['key' => 'organization.read', 'module' => 'organization', 'action' => 'read', 'description' => 'View organization profile and settings'],
            ['key' => 'organization.update', 'module' => 'organization', 'action' => 'update', 'description' => 'Modify organization profile and preferences'],
            ['key' => 'organization.manage_all', 'module' => 'organization', 'action' => 'manage_all', 'description' => 'Platform-level organization creation and suspension'],

            ['key' => 'users.read', 'module' => 'users', 'action' => 'read', 'description' => 'View organization users and session metadata'],
            ['key' => 'users.invite', 'module' => 'users', 'action' => 'invite', 'description' => 'Invite new users into the organization'],
            ['key' => 'users.update', 'module' => 'users', 'action' => 'update', 'description' => 'Update user status and membership details'],
            ['key' => 'users.disable', 'module' => 'users', 'action' => 'disable', 'description' => 'Disable users and revoke active sessions'],

            ['key' => 'roles.read', 'module' => 'roles', 'action' => 'read', 'description' => 'View roles and permission matrix'],
            ['key' => 'roles.assign', 'module' => 'roles', 'action' => 'assign', 'description' => 'Assign or revoke user roles within the organization'],
            ['key' => 'roles.manage', 'module' => 'roles', 'action' => 'manage', 'description' => 'Create or customize organization role permissions'],

            ['key' => 'cases.read', 'module' => 'cases', 'action' => 'read', 'description' => 'View accessible investigation cases'],
            ['key' => 'cases.read_all', 'module' => 'cases', 'action' => 'read_all', 'description' => 'View all cases across the organization including restricted cases'],
            ['key' => 'cases.create', 'module' => 'cases', 'action' => 'create', 'description' => 'Create new investigation cases'],
            ['key' => 'cases.assign', 'module' => 'cases', 'action' => 'assign', 'description' => 'Assign or reassign case lead analyst and members'],
            ['key' => 'cases.update', 'module' => 'cases', 'action' => 'update', 'description' => 'Update case metadata, severity, status, and notes'],
            ['key' => 'cases.close', 'module' => 'cases', 'action' => 'close', 'description' => 'Close investigation cases with summary'],
            ['key' => 'cases.reopen', 'module' => 'cases', 'action' => 'reopen', 'description' => 'Reopen closed investigation cases'],
            ['key' => 'cases.manage_access', 'module' => 'cases', 'action' => 'manage_access', 'description' => 'Change case access policy and member permissions'],

            ['key' => 'artifacts.upload', 'module' => 'artifacts', 'action' => 'upload', 'description' => 'Upload evidence artifacts into quarantine vault'],
            ['key' => 'artifacts.view', 'module' => 'artifacts', 'action' => 'view', 'description' => 'View evidence metadata, SHA-256, and safe previews'],
            ['key' => 'artifacts.download', 'module' => 'artifacts', 'action' => 'download', 'description' => 'Download raw quarantined evidence artifacts'],
            ['key' => 'artifacts.verify', 'module' => 'artifacts', 'action' => 'verify', 'description' => 'Trigger SHA-256 integrity verification checks'],
            ['key' => 'artifacts.hold', 'module' => 'artifacts', 'action' => 'hold', 'description' => 'Place or release legal holds on evidence'],
            ['key' => 'artifacts.delete', 'module' => 'artifacts', 'action' => 'delete', 'description' => 'Perform authorized soft-deletion of evidence not under hold'],

            ['key' => 'analysis.run', 'module' => 'analysis', 'action' => 'run', 'description' => 'Run local workbench parsers and correlation checks'],

            ['key' => 'iocs.read', 'module' => 'iocs', 'action' => 'read', 'description' => 'Search and view IOC records and sightings'],
            ['key' => 'iocs.create', 'module' => 'iocs', 'action' => 'create', 'description' => 'Create or import IOC records'],
            ['key' => 'iocs.update', 'module' => 'iocs', 'action' => 'update', 'description' => 'Update IOC confidence, tags, and disposition'],
            ['key' => 'iocs.export', 'module' => 'iocs', 'action' => 'export', 'description' => 'Export IOC records subject to TLP policy'],

            ['key' => 'enrichment.configure', 'module' => 'enrichment', 'action' => 'configure', 'description' => 'Configure external threat intelligence providers'],
            ['key' => 'enrichment.run', 'module' => 'enrichment', 'action' => 'run', 'description' => 'Initiate analyst-confirmed external lookups'],

            ['key' => 'reports.read', 'module' => 'reports', 'action' => 'read', 'description' => 'View generated case report snapshots'],
            ['key' => 'reports.generate', 'module' => 'reports', 'action' => 'generate', 'description' => 'Generate case report snapshots'],
            ['key' => 'reports.export', 'module' => 'reports', 'action' => 'export', 'description' => 'Export case reports as HTML/PDF'],

            ['key' => 'audit.read', 'module' => 'audit', 'action' => 'read', 'description' => 'View organization-wide user activity and audit trail'],
            ['key' => 'audit.read_own', 'module' => 'audit', 'action' => 'read_own', 'description' => 'View own account and investigation activity history'],
            ['key' => 'audit.export', 'module' => 'audit', 'action' => 'export', 'description' => 'Export filtered audit logs as CSV or JSON'],

            ['key' => 'settings.manage', 'module' => 'settings', 'action' => 'manage', 'description' => 'Manage retention, upload policy, and security settings'],
        ];
    }

    /** @return array<string, array{name: string, description: string, is_platform_scope: bool, permissions: list<string>}> */
    public static function systemRoles(): array
    {
        return [
            'platform_owner' => [
                'name' => 'Platform Owner',
                'description' => 'Deployment owner; creates and suspends organizations and manages platform settings. Not a routine analyst.',
                'is_platform_scope' => true,
                'permissions' => [
                    'organization.manage_all',
                    'organization.read',
                    'audit.read_own',
                ],
            ],
            'org_admin' => [
                'name' => 'Organization Administrator',
                'description' => 'Manages organization profile, users, roles, retention, provider settings, and organization audit visibility.',
                'is_platform_scope' => false,
                'permissions' => [
                    'organization.read', 'organization.update',
                    'users.read', 'users.invite', 'users.update', 'users.disable',
                    'roles.read', 'roles.assign', 'roles.manage',
                    'cases.read', 'cases.read_all', 'cases.create', 'cases.assign', 'cases.update', 'cases.close', 'cases.reopen', 'cases.manage_access',
                    'artifacts.upload', 'artifacts.view', 'artifacts.download', 'artifacts.verify', 'artifacts.hold', 'artifacts.delete',
                    'analysis.run',
                    'iocs.read', 'iocs.create', 'iocs.update', 'iocs.export',
                    'enrichment.configure',
                    'reports.read', 'reports.generate', 'reports.export',
                    'audit.read', 'audit.read_own', 'audit.export',
                    'settings.manage',
                ],
            ],
            'soc_lead' => [
                'name' => 'SOC Lead / Security Manager',
                'description' => 'Oversees cases, assigns analysts, reviews activity and findings, and approves exports.',
                'is_platform_scope' => false,
                'permissions' => [
                    'organization.read',
                    'users.read', 'users.invite',
                    'roles.read',
                    'cases.read', 'cases.read_all', 'cases.create', 'cases.assign', 'cases.update', 'cases.close', 'cases.reopen', 'cases.manage_access',
                    'artifacts.upload', 'artifacts.view', 'artifacts.download', 'artifacts.verify', 'artifacts.hold',
                    'analysis.run',
                    'iocs.read', 'iocs.create', 'iocs.update', 'iocs.export',
                    'enrichment.run',
                    'reports.read', 'reports.generate', 'reports.export',
                    'audit.read', 'audit.read_own', 'audit.export',
                ],
            ],
            'analyst' => [
                'name' => 'Security Analyst',
                'description' => 'Investigates assigned cases, ingests and inspects evidence, manages IOCs within scope, and prepares reports.',
                'is_platform_scope' => false,
                'permissions' => [
                    'cases.read', 'cases.create', 'cases.update',
                    'artifacts.upload', 'artifacts.view', 'artifacts.download', 'artifacts.verify',
                    'analysis.run',
                    'iocs.read', 'iocs.create', 'iocs.update',
                    'enrichment.run',
                    'reports.read', 'reports.generate',
                    'audit.read_own',
                ],
            ],
            'auditor' => [
                'name' => 'Auditor / Read-only Reviewer',
                'description' => 'Read-only access to permitted cases, evidence metadata, reports, and audit events.',
                'is_platform_scope' => false,
                'permissions' => [
                    'organization.read',
                    'roles.read',
                    'cases.read', 'cases.read_all',
                    'artifacts.view',
                    'iocs.read',
                    'reports.read',
                    'audit.read', 'audit.read_own',
                ],
            ],
        ];
    }
}
