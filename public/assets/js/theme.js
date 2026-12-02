(function () {
    'use strict';

    var STORAGE_KEY = 'ts_theme';
    var mql = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

    function getPreference() {
        try {
            var stored = window.localStorage ? window.localStorage.getItem(STORAGE_KEY) : null;
            if (stored === 'light' || stored === 'dark' || stored === 'system') {
                return stored;
            }
        } catch (e) {}
        return document.documentElement.getAttribute('data-theme-pref') || 'dark';
    }

    function resolveTheme(pref) {
        if (pref === 'system') {
            return mql && mql.matches ? 'dark' : 'light';
        }
        return pref === 'light' ? 'light' : 'dark';
    }

    function applyTheme(pref, persist) {
        var resolved = resolveTheme(pref);
        var root = document.documentElement;
        root.setAttribute('data-theme', resolved);
        root.setAttribute('data-bs-theme', resolved);
        root.setAttribute('data-theme-pref', pref);

        if (persist) {
            try {
                if (window.localStorage) {
                    window.localStorage.setItem(STORAGE_KEY, pref);
                }
            } catch (e) {}
        }

        syncControls(pref, resolved);

        try {
            document.dispatchEvent(new CustomEvent('ts:themechange', {
                detail: { preference: pref, resolved: resolved }
            }));
        } catch (e) {}
    }

    function syncControls(pref, resolved) {
        document.querySelectorAll('[data-theme-choice]').forEach(function (btn) {
            var choice = btn.getAttribute('data-theme-choice');
            var active = choice === pref;
            btn.classList.toggle('active', active);
            btn.setAttribute('aria-pressed', active ? 'true' : 'false');
            var check = btn.querySelector('.ts-theme-check');
            if (check) {
                check.classList.toggle('d-none', !active);
            }
        });

        var label = document.getElementById('tsThemeCurrentLabel');
        if (label) {
            label.textContent = pref === 'system'
                ? 'System (' + (resolved === 'dark' ? 'Dark' : 'Light') + ')'
                : (resolved === 'dark' ? 'Dark' : 'Light');
        }

        document.querySelectorAll('[data-theme-indicator]').forEach(function (el) {
            var kind = el.getAttribute('data-theme-indicator');
            var show = (pref === 'system' && kind === 'system') ||
                (pref !== 'system' && kind === resolved);
            el.classList.toggle('d-none', !show);
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        var pref = getPreference();
        applyTheme(pref, false);

        document.querySelectorAll('[data-theme-choice]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var choice = btn.getAttribute('data-theme-choice');
                if (choice === 'light' || choice === 'dark' || choice === 'system') {
                    applyTheme(choice, true);
                }
            });
        });
    });

    if (mql) {
        var onSystemChange = function () {
            if (getPreference() === 'system') {
                applyTheme('system', false);
            }
        };
        if (typeof mql.addEventListener === 'function') {
            mql.addEventListener('change', onSystemChange);
        } else if (typeof mql.addListener === 'function') {
            mql.addListener(onSystemChange);
        }
    }
})();
