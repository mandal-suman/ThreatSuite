(function () {
    'use strict';

    document.addEventListener('DOMContentLoaded', function () {
        if (window.lucide && typeof window.lucide.createIcons === 'function') {
            window.lucide.createIcons();
        }

        // Sidebar collapse / mobile drawer toggle
        var shell = document.getElementById('tsShell');
        var sidebarToggle = document.getElementById('tsSidebarToggle');
        var mobileBackdrop = document.getElementById('tsSidebarBackdrop');
        if (shell && sidebarToggle) {
            try {
                if (window.innerWidth >= 1024 && localStorage.getItem('ts_sidebar_collapsed') === '1') {
                    shell.classList.add('is-collapsed');
                }
            } catch (e) {}

            sidebarToggle.addEventListener('click', function () {
                if (window.innerWidth < 1024) {
                    var open = shell.classList.toggle('is-mobile-open');
                    sidebarToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
                } else {
                    var collapsed = shell.classList.toggle('is-collapsed');
                    sidebarToggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
                    try {
                        localStorage.setItem('ts_sidebar_collapsed', collapsed ? '1' : '0');
                    } catch (e) {}
                }
            });

            if (mobileBackdrop) {
                mobileBackdrop.addEventListener('click', function () {
                    shell.classList.remove('is-mobile-open');
                    sidebarToggle.setAttribute('aria-expanded', 'false');
                });
            }
        }

        // Auto-submit selects (replaces inline onchange for strict CSP)
        document.querySelectorAll('select[data-ts-auto-submit]').forEach(function (sel) {
            sel.addEventListener('change', function () {
                if (sel.form) {
                    sel.form.submit();
                }
            });
        });

        // Prevent duplicate form submissions
        document.querySelectorAll('form[data-ts-submit-lock]').forEach(function (form) {
            form.addEventListener('submit', function () {
                var btn = form.querySelector('button[type="submit"]');
                if (btn) {
                    btn.disabled = true;
                    btn.dataset.originalText = btn.textContent;
                    btn.textContent = btn.getAttribute('data-loading-label') || 'Processing...';
                }
            });
        });

        // Copy-to-clipboard buttons (safe textContent feedback)
        document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var targetId = btn.getAttribute('data-copy-target');
                var el = targetId ? document.getElementById(targetId) : null;
                if (!el) return;
                var text = el.textContent || '';
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(text).then(function () {
                        var label = btn.querySelector('.ts-copy-label');
                        if (label) {
                            var prev = label.textContent;
                            label.textContent = 'Copied';
                            setTimeout(function () { label.textContent = prev; }, 1600);
                        }
                    });
                }
            });
        });

        // Password reveal toggles
        document.querySelectorAll('[data-toggle-password]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var inputId = btn.getAttribute('data-toggle-password');
                var input = inputId ? document.getElementById(inputId) : null;
                if (!input) return;
                var isPassword = input.type === 'password';
                input.type = isPassword ? 'text' : 'password';
                btn.setAttribute('aria-pressed', isPassword ? 'true' : 'false');
            });
        });

        // Interactive table row selection & master checkbox
        document.querySelectorAll('table[data-ts-selectable]').forEach(function (table) {
            var selectAll = table.querySelector('input[data-ts-select-all]');
            var rowBoxes = function () {
                return Array.prototype.slice.call(table.querySelectorAll('tbody input[data-ts-row-select]'));
            };
            var syncMaster = function () {
                if (!selectAll) return;
                var boxes = rowBoxes();
                var checked = boxes.filter(function (b) { return b.checked; }).length;
                selectAll.checked = boxes.length > 0 && checked === boxes.length;
                selectAll.indeterminate = checked > 0 && checked < boxes.length;
            };
            if (selectAll) {
                selectAll.addEventListener('change', function () {
                    rowBoxes().forEach(function (box) {
                        box.checked = selectAll.checked;
                        var tr = box.closest('tr');
                        if (tr) tr.classList.toggle('is-selected', box.checked);
                    });
                });
            }
            rowBoxes().forEach(function (box) {
                box.addEventListener('change', function () {
                    var tr = box.closest('tr');
                    if (tr) tr.classList.toggle('is-selected', box.checked);
                    syncMaster();
                });
            });
        });

        // Reusable confirmation modal wiring
        var confirmModalEl = document.getElementById('tsConfirmModal');
        if (confirmModalEl && window.bootstrap) {
            var bsConfirm = new window.bootstrap.Modal(confirmModalEl);
            var confirmTitle = document.getElementById('tsConfirmModalTitle');
            var confirmBody = document.getElementById('tsConfirmModalBody');
            var confirmBtn = document.getElementById('tsConfirmModalBtn');
            var pendingForm = null;

            document.querySelectorAll('[data-ts-confirm]').forEach(function (trigger) {
                trigger.addEventListener('click', function (ev) {
                    var form = trigger.closest('form');
                    if (!form) return;
                    ev.preventDefault();
                    pendingForm = form;
                    if (confirmTitle) confirmTitle.textContent = trigger.getAttribute('data-ts-confirm-title') || 'Confirm Action';
                    if (confirmBody) confirmBody.textContent = trigger.getAttribute('data-ts-confirm') || 'Are you sure you want to proceed?';
                    bsConfirm.show();
                });
            });

            if (confirmBtn) {
                confirmBtn.addEventListener('click', function () {
                    bsConfirm.hide();
                    if (pendingForm) {
                        var targetForm = pendingForm;
                        pendingForm = null;
                        targetForm.submit();
                    }
                });
            }
        }

        // EnvelopeX drag-and-drop file upload zone
        document.querySelectorAll('[data-ts-dropzone]').forEach(function (zone) {
            var inputId = zone.getAttribute('data-ts-dropzone');
            var input = inputId ? document.getElementById(inputId) : null;
            var statusEl = zone.querySelector('.ts-dropzone-status');
            if (!input) return;

            var updateLabel = function () {
                if (!statusEl) return;
                if (!input.files || input.files.length === 0) {
                    statusEl.textContent = 'Drag & drop .eml files here or browse below (single or multiple allowed).';
                } else {
                    statusEl.textContent = input.files.length + ' file(s) staged for quarantine & analysis.';
                }
            };

            input.addEventListener('change', updateLabel);
            ['dragenter', 'dragover'].forEach(function (evName) {
                zone.addEventListener(evName, function (e) {
                    e.preventDefault();
                    e.stopPropagation();
                    zone.classList.add('is-dragover');
                });
            });
            ['dragleave', 'drop'].forEach(function (evName) {
                zone.addEventListener(evName, function (e) {
                    e.preventDefault();
                    e.stopPropagation();
                    zone.classList.remove('is-dragover');
                });
            });
            zone.addEventListener('drop', function (e) {
                if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                    input.files = e.dataTransfer.files;
                    updateLabel();
                }
            });
        });

        // Client-side table quick filter (Headers, X-Headers, URLs)
        document.querySelectorAll('input[data-ts-filter-table]').forEach(function (filterInput) {
            var targetId = filterInput.getAttribute('data-ts-filter-table');
            var table = targetId ? document.getElementById(targetId) : null;
            if (!table) return;
            filterInput.addEventListener('input', function () {
                var q = (filterInput.value || '').toLowerCase().trim();
                table.querySelectorAll('tbody tr').forEach(function (tr) {
                    var txt = (tr.textContent || '').toLowerCase();
                    tr.classList.toggle('d-none', q !== '' && txt.indexOf(q) === -1);
                });
            });
        });

        // Audit drawer inspection buttons (safe DOM APIs only)
        var auditDrawerEl = document.getElementById('tsAuditDrawer');
        if (auditDrawerEl && window.bootstrap) {
            var bsDrawer = new window.bootstrap.Offcanvas(auditDrawerEl);
            var drawerBody = document.getElementById('tsAuditDrawerBody');

            document.querySelectorAll('[data-audit-uid]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var uid = btn.getAttribute('data-audit-uid');
                    if (!uid || !drawerBody) return;
                    drawerBody.textContent = 'Loading event details...';
                    bsDrawer.show();

                    fetch('/admin/audit/' + encodeURIComponent(uid), {
                        headers: { 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }
                    })
                        .then(function (resp) { return resp.json(); })
                        .then(function (data) {
                            drawerBody.textContent = '';
                            if (!data.event) {
                                drawerBody.textContent = data.error || 'Unable to load event.';
                                return;
                            }
                            var ev = data.event;
                            var dl = document.createElement('dl');
                            dl.className = 'row g-2 mb-0';
                            var fields = [
                                ['Event UID', ev.audit_event_uid],
                                ['Occurred (UTC)', ev.occurred_at],
                                ['Actor', (ev.actor_name || 'System') + ' (' + ev.actor_type + ')'],
                                ['Role Snapshot', ev.actor_role_snapshot],
                                ['Action', ev.action],
                                ['Result', ev.result],
                                ['Entity', (ev.entity_type || '—') + ' / ' + (ev.entity_id || '—')],
                                ['Source IP', ev.source_ip],
                                ['Session Ref', ev.session_ref || '—'],
                                ['Request ID', ev.request_id],
                                ['Reason Code', ev.reason_code || '—'],
                                ['Event Hash', ev.event_hash],
                                ['Prev Hash', ev.prev_hash]
                            ];
                            fields.forEach(function (pair) {
                                var dt = document.createElement('dt');
                                dt.className = 'col-4 ts-subtle small';
                                dt.textContent = pair[0];
                                var dd = document.createElement('dd');
                                dd.className = 'col-8 ts-mono small mb-1';
                                dd.textContent = String(pair[1] || '—');
                                dl.appendChild(dt);
                                dl.appendChild(dd);
                            });
                            drawerBody.appendChild(dl);

                            var h6 = document.createElement('h6');
                            h6.className = 'mt-3 mb-2 small text-uppercase ts-subtle';
                            h6.textContent = 'Redacted Change Summary';
                            drawerBody.appendChild(h6);

                            var pre = document.createElement('pre');
                            pre.className = 'ts-code-viewer mb-0';
                            var summary = ev.change_summary;
                            if (typeof summary === 'string') {
                                try { summary = JSON.stringify(JSON.parse(summary), null, 2); } catch (e) {}
                            } else if (summary !== null && typeof summary === 'object') {
                                summary = JSON.stringify(summary, null, 2);
                            }
                            pre.textContent = summary || 'No change summary recorded.';
                            drawerBody.appendChild(pre);
                        })
                        .catch(function () {
                            drawerBody.textContent = 'Failed to fetch audit event details.';
                        });
                });
            });
        }
    });
})();
