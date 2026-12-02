(function () {
    'use strict';

    var STORAGE_KEY = 'ts_theme';
    var pref = 'dark';

    try {
        var stored = window.localStorage ? window.localStorage.getItem(STORAGE_KEY) : null;
        if (stored === 'light' || stored === 'dark' || stored === 'system') {
            pref = stored;
        }
    } catch (e) {
        pref = 'dark';
    }

    var resolved = pref;
    if (pref === 'system') {
        var prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
        resolved = prefersDark ? 'dark' : 'light';
    }

    var root = document.documentElement;
    root.setAttribute('data-theme', resolved);
    root.setAttribute('data-bs-theme', resolved);
    root.setAttribute('data-theme-pref', pref);
})();
