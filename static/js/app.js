// CarlScan — shared frontend behavior

document.addEventListener('DOMContentLoaded', function () {
    initThemeControls();
    initSidebarToggle();
    initAccordions();
    initPasswordToggles();
    initCopyButtons();
    initMarkFixedButtons();
    initScanLinks();
    initVulnFilters();
});

// ── Theme (light/dark) ─────────────────────────────────
// Defaults to light whenever no preference is stored or localStorage is
// unavailable — the OS/browser dark-mode preference is never consulted.
var THEME_STORAGE_KEY = 'carlscan-theme';

function getTheme() {
    try {
        return localStorage.getItem(THEME_STORAGE_KEY) === 'dark' ? 'dark' : 'light';
    } catch (e) {
        return 'light';
    }
}

function setTheme(theme) {
    theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', theme);
    try { localStorage.setItem(THEME_STORAGE_KEY, theme); } catch (e) { /* ignore: theme still applies for this page view */ }
    updateThemeControls(theme);
}

function toggleTheme() {
    setTheme(getTheme() === 'dark' ? 'light' : 'dark');
}

function updateThemeControls(theme) {
    var isDark = theme === 'dark';
    document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
        var label = isDark ? 'Switch to light mode' : 'Switch to dark mode';
        btn.setAttribute('aria-label', label);
        btn.setAttribute('title', label);
    });
    document.querySelectorAll('[data-theme-radio]').forEach(function (input) {
        input.checked = input.value === theme;
    });
}

function initThemeControls() {
    updateThemeControls(getTheme());
    document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
        btn.addEventListener('click', toggleTheme);
    });
    document.querySelectorAll('[data-theme-radio]').forEach(function (input) {
        input.addEventListener('change', function () {
            if (input.checked) setTheme(input.value);
        });
    });
}

// ── Mobile sidebar toggle ──────────────────────────────
function initSidebarToggle() {
    var toggle = document.querySelector('[data-sidebar-toggle]');
    var sidebar = document.querySelector('.sidebar');
    var backdrop = document.querySelector('.sidebar-backdrop');
    if (!toggle || !sidebar) return;
    function close() {
        sidebar.classList.remove('open');
        if (backdrop) backdrop.classList.remove('show');
    }
    toggle.addEventListener('click', function () {
        sidebar.classList.toggle('open');
        if (backdrop) backdrop.classList.toggle('show');
    });
    if (backdrop) backdrop.addEventListener('click', close);
}

// ── Accordion cards (remediation / risk assessment) ────
function initAccordions() {
    document.querySelectorAll('[data-acc-toggle]').forEach(function (header) {
        header.addEventListener('click', function () {
            var card = header.closest('.acc-card');
            if (card) card.classList.toggle('open');
        });
    });
}

// ── Show/hide password fields ──────────────────────────
function initPasswordToggles() {
    document.querySelectorAll('[data-toggle-password]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var targetId = btn.getAttribute('data-toggle-password');
            var input = document.getElementById(targetId);
            if (!input) return;
            input.type = input.type === 'password' ? 'text' : 'password';
            btn.textContent = input.type === 'password' ? 'Show' : 'Hide';
        });
    });
}

// ── Copy-to-clipboard for code blocks ──────────────────
function initCopyButtons() {
    document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var el = document.getElementById(btn.getAttribute('data-copy-target'));
            if (!el) return;
            navigator.clipboard.writeText(el.innerText).then(function () {
                var original = btn.textContent;
                btn.textContent = 'Copied!';
                setTimeout(function () { btn.textContent = original; }, 1800);
            });
        });
    });
}

// ── Mark-as-fixed buttons (remediation + vulnerability detail) ──
function initMarkFixedButtons() {
    document.querySelectorAll('[data-mark-fixed]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var vulnName = btn.getAttribute('data-mark-fixed');
            var notesInput = btn.getAttribute('data-notes-id') ? document.getElementById(btn.getAttribute('data-notes-id')) : null;
            var formData = new FormData();
            formData.append('vuln_name', vulnName);
            formData.append('notes', notesInput ? notesInput.value : '');
            btn.disabled = true;
            fetch('/mark-fixed', { method: 'POST', body: formData })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.success) {
                        document.querySelectorAll('[data-status-badge="' + vulnName + '"]').forEach(function (badge) {
                            badge.textContent = 'Fixed';
                            badge.classList.remove('badge-warning', 'badge-gray');
                            badge.classList.add('badge-success');
                        });
                        btn.textContent = 'Marked as Fixed';
                    } else {
                        btn.disabled = false;
                    }
                })
                .catch(function () { btn.disabled = false; });
        });
    });
}

// ── Instant "Running…" feedback on scan action links ───
// These trigger a real (synchronous, blocking) backend scan via normal navigation.
// We can't fabricate a progress percentage, but we can give immediate feedback
// that the action was received while the browser waits for the page to load.
function initScanLinks() {
    document.querySelectorAll('[data-scan-action]').forEach(function (link) {
        link.addEventListener('click', function () {
            var label = link.querySelector('[data-scan-label]') || link;
            label.textContent = link.getAttribute('data-running-label') || 'Running…';
            link.classList.add('disabled');
            link.style.pointerEvents = 'none';
        });
    });
}

// ── Vulnerabilities table filters (severity + search + status) ──
function initVulnFilters() {
    var table = document.querySelector('[data-vuln-table]');
    if (!table) return;
    var rows = table.querySelectorAll('tbody tr');
    var severityFilter = document.querySelector('[data-filter="severity"]');
    var statusFilter = document.querySelector('[data-filter="status"]');
    var searchInput = document.querySelector('[data-filter="search"]');

    function applyFilters() {
        var sev = severityFilter ? severityFilter.value : 'all';
        var status = statusFilter ? statusFilter.value : 'all';
        var query = searchInput ? searchInput.value.trim().toLowerCase() : '';
        var visibleCount = 0;

        rows.forEach(function (row) {
            var matchesSeverity = sev === 'all' || row.getAttribute('data-severity') === sev;
            var matchesStatus = status === 'all' || row.getAttribute('data-status') === status;
            var text = row.getAttribute('data-search') || row.innerText.toLowerCase();
            var matchesSearch = !query || text.toLowerCase().indexOf(query) !== -1;
            var show = matchesSeverity && matchesStatus && matchesSearch;
            row.style.display = show ? '' : 'none';
            if (show) visibleCount++;
        });

        var countEl = document.querySelector('[data-filter-count]');
        if (countEl) countEl.textContent = visibleCount;
        var emptyEl = document.querySelector('[data-filter-empty]');
        if (emptyEl) emptyEl.style.display = visibleCount === 0 ? 'block' : 'none';
    }

    [severityFilter, statusFilter].forEach(function (el) {
        if (el) el.addEventListener('change', applyFilters);
    });
    if (searchInput) searchInput.addEventListener('input', applyFilters);
}
