// CarlScan Security Lab — theme controller only.
// This file must never touch form submission, validation, or escaping —
// doing so would alter the lab's intentional vulnerabilities.

var LAB_THEME_KEY = 'carlscan-lab-theme';

function getLabTheme() {
    try {
        return localStorage.getItem(LAB_THEME_KEY) === 'dark' ? 'dark' : 'light';
    } catch (e) {
        return 'light';
    }
}

function setLabTheme(theme) {
    theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(LAB_THEME_KEY, theme); } catch (e) { /* ignore: theme still applies for this page view */ }
    updateLabThemeControls(theme);
}

function toggleLabTheme() {
    setLabTheme(getLabTheme() === 'dark' ? 'light' : 'dark');
}

function updateLabThemeControls(theme) {
    var isDark = theme === 'dark';
    document.querySelectorAll('[data-lab-theme-toggle]').forEach(function (btn) {
        var label = isDark ? 'Switch to light mode' : 'Switch to dark mode';
        btn.setAttribute('aria-label', label);
        btn.setAttribute('title', label);
    });
}

document.addEventListener('DOMContentLoaded', function () {
    updateLabThemeControls(getLabTheme());
    document.querySelectorAll('[data-lab-theme-toggle]').forEach(function (btn) {
        btn.addEventListener('click', toggleLabTheme);
    });
});
