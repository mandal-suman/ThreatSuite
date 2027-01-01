<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rules;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class RulesController
{
    public function __construct(
        private readonly RuleSuppressionService $suppressions,
        private readonly Database $db,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.read', $request, 'detection_rules');
        $orgId = (int) $ctx->organizationId;
        $rules = RuleRegistry::builtInRules();
        $activeSuppressions = $this->db->fetchAll(
            'SELECT * FROM rule_suppressions WHERE organization_id = ? ORDER BY expires_at DESC LIMIT 100',
            [$orgId]
        );

        $dryRunResult = null;
        if ($request->query('dry_run_rule') !== null) {
            $rId = (string) $request->query('dry_run_rule');
            $rule = RuleRegistry::get($rId);
            $sampleJson = (string) $request->query('sample', '');
            if ($rule !== null && $sampleJson !== '') {
                $decoded = json_decode($sampleJson, true);
                if (is_array($decoded)) {
                    $dryRunResult = [
                        'rule_id' => $rId,
                        'result' => SafeRuleEvaluator::dryRun($rule['conditions'], array_values($decoded)),
                    ];
                }
            }
        }

        return Response::html($this->view->render('admin/rules', [
            'pageTitle' => 'Detection Rules & Suppressions',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'Detection Rules', 'url' => '/admin/rules'],
            ],
            'rules' => $rules,
            'techniques' => MitreAttackCatalogue::techniques(),
            'suppressions' => $activeSuppressions,
            'dryRunResult' => $dryRunResult,
            'rulesetVersion' => RuleRegistry::RULESET_VERSION,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function createSuppression(Request $request, AuthContext $ctx): Response
    {
        try {
            $caseRaw = (string) $request->post('case_id', '');
            $this->suppressions->create(
                $ctx,
                (string) $request->post('rule_id', ''),
                null,
                (string) $request->post('match_field', ''),
                (string) $request->post('match_value', ''),
                (string) $request->post('reason', ''),
                (string) $request->post('expires_at', ''),
                $caseRaw !== '' ? (int) $caseRaw : null,
                $request
            );
            $this->sessions->flash('success', 'Scoped expiring rule suppression recorded and audited.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/rules');
    }
}
