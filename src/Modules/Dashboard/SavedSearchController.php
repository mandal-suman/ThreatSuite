<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Dashboard;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class SavedSearchController
{
    public function __construct(
        private readonly SavedSearchService $savedSearches,
        private readonly Database $db,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'saved_search');
        $rows = $this->savedSearches->listAccessible((int) $ctx->organizationId, $ctx->userId);

        return Response::html($this->view->render('dashboard/saved_searches', [
            'pageTitle' => 'Saved Searches & Views',
            'breadcrumbs' => [
                ['label' => 'Investigations', 'url' => '/cases'],
                ['label' => 'Saved Searches', 'url' => '/search/saved'],
            ],
            'searches' => $rows,
            'scopes' => SavedSearchService::SCOPES,
            'fields' => SavedSearchService::ALLOWED_FIELDS,
            'operators' => SavedSearchService::ALLOWED_OPERATORS,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function store(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'saved_search');
        $name = (string) $request->post('name', '');
        $scope = (string) $request->post('scope_type', 'cases');
        $vis = (string) $request->post('visibility', 'private');
        $field = (string) $request->post('filter_field', 'q');
        $op = (string) $request->post('filter_op', 'contains');
        $value = (string) $request->post('filter_value', '');

        try {
            $this->savedSearches->save((int) $ctx->organizationId, $ctx->userId, $name, $scope, $vis, [
                ['field' => $field, 'op' => $op, 'value' => $value],
            ]);
            $this->sessions->flash('success', 'Saved search created using allowlisted filter definition.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/search/saved');
    }

    /** @param array<string, string> $params */
    public function delete(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'saved_search');
        $uid = (string) ($params['uid'] ?? '');
        $this->db->execute(
            'DELETE FROM saved_searches WHERE organization_id = ? AND owner_user_id = ? AND search_uid = ?',
            [(int) $ctx->organizationId, $ctx->userId, $uid]
        );
        $this->sessions->flash('success', 'Saved search removed.');
        return Response::redirect('/search/saved');
    }
}
