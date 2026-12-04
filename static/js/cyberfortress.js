(function () {
  'use strict';
  var root = document.documentElement;
  var themes = ['light', 'dark', 'system'];

  function preference() { return root.dataset.themePreference || 'light'; }
  function resolve(value) {
    return value === 'system' ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : value;
  }
  function setTheme(value) {
    if (themes.indexOf(value) < 0) value = 'light';
    root.dataset.themePreference = value;
    root.dataset.theme = resolve(value);
    try { localStorage.setItem('cyberfortress-theme', value); } catch (e) {}
    document.querySelectorAll('[data-theme-radio]').forEach(function (radio) { radio.checked = radio.value === value; });
  }
  document.querySelectorAll('[data-theme-cycle]').forEach(function (button) {
    button.addEventListener('click', function () { setTheme(themes[(themes.indexOf(preference()) + 1) % themes.length]); });
  });
  document.querySelectorAll('[data-theme-radio]').forEach(function (radio) {
    radio.checked = radio.value === preference();
    radio.addEventListener('change', function () { if (radio.checked) setTheme(radio.value); });
  });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () { if (preference() === 'system') setTheme('system'); });

  document.querySelectorAll('[data-presentation-toggle]').forEach(function (button) {
    function label() { button.textContent = root.classList.contains('presentation-mode') ? 'Exit Presentation Mode' : 'Presentation Mode'; }
    label();
    button.addEventListener('click', function () {
      var active = root.classList.toggle('presentation-mode');
      try { localStorage.setItem('cyberfortress-presentation', String(active)); } catch (e) {}
      if (active && document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(function () {});
      if (!active && document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(function () {});
      document.querySelectorAll('[data-presentation-toggle]').forEach(function (item) { item.textContent = active ? 'Exit Presentation Mode' : 'Presentation Mode'; });
    });
  });

  var sidebar = document.querySelector('.sidebar');
  document.querySelectorAll('[data-sidebar-toggle]').forEach(function (button) { button.addEventListener('click', function () { sidebar && sidebar.classList.toggle('open'); }); });
  document.querySelectorAll('[data-sidebar-close]').forEach(function (button) { button.addEventListener('click', function () { sidebar && sidebar.classList.remove('open'); }); });

  document.querySelectorAll('[name="scan_mode"][data-stages]').forEach(function (profile) {
    profile.addEventListener('change', function () {
      if (!profile.checked) return;
      var stages = profile.dataset.stages.split(' ');
      document.querySelectorAll('[data-profile-stage]').forEach(function (row) {
        row.querySelector('[data-state]').textContent =
          stages.includes(row.dataset.profileStage) ? 'Included' : 'Skipped';
      });
    });
  });

  var table = document.querySelector('[data-findings-table]');
  if (table) {
    var search = document.querySelector('[data-filter-search]');
    var severity = document.querySelector('[data-filter-severity]');
    var status = document.querySelector('[data-filter-status]');
    var filter = function () {
      var visible = 0;
      table.querySelectorAll('tbody tr').forEach(function (row) {
        var match = (!search.value || row.textContent.toLowerCase().indexOf(search.value.toLowerCase()) >= 0)
          && (severity.value === 'all' || row.dataset.severity === severity.value)
          && (status.value === 'all' || row.dataset.status === status.value);
        row.hidden = !match; if (match) visible++;
      });
      var empty = document.querySelector('.filter-empty'); if (empty) empty.hidden = visible !== 0;
    };
    [search, severity, status].forEach(function (control) { control.addEventListener(control === search ? 'input' : 'change', filter); });
  }

  var panel = document.querySelector('[data-progress-panel]');
  if (panel) {
    var poll = function () {
      fetch(panel.dataset.statusUrl, {headers: {'Accept': 'application/json'}}).then(function (response) { return response.json(); }).then(function (data) {
        var message = panel.querySelector('[data-runtime-message]'); if (message) message.textContent = data.message;
        var status = document.querySelector('[data-runtime-status]'); if (status) status.textContent = data.running ? 'Running' : (data.stages['report-availability'] === 'Completed' ? 'Completed' : data.stages[data.stage]);
        Object.keys(data.stages).forEach(function (key) {
          var row = panel.querySelector('[data-stage="' + key + '"]'); if (!row) return;
          if (row.dataset.state === 'Skipped') return;
          row.dataset.state = data.stages[key]; row.querySelector('[data-stage-state]').textContent = data.stages[key];
          var progress = row.querySelector('progress');
          if (key === data.stage && data.running) {
            progress.hidden = false;
            if (typeof data.progress === 'number') progress.value = data.progress; else progress.removeAttribute('value');
          } else { progress.hidden = true; }
        });
        if (data.running) setTimeout(poll, 1500);
        else location.reload();
      }).catch(function () { setTimeout(poll, 3000); });
    };
    poll();
  }

  document.querySelectorAll('[data-zap-test]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      var button = form.querySelector('button');
      var summary = document.querySelector('[data-zap-summary]');
      var topbar = document.querySelector('[data-zap-topbar]');
      button.disabled = true;
      button.textContent = 'Checking…';
      fetch(form.action, {method: 'POST', body: new FormData(form), headers: {'Accept': 'application/json'}})
        .then(function (response) { return response.json(); })
        .then(function (data) {
          var ready = data.status === 'ready';
          summary.querySelector('[data-zap-dot]').classList.toggle('ok', ready);
          summary.querySelector('[data-zap-label]').textContent = data.label;
          summary.querySelector('[data-zap-version]').textContent = data.version ? 'Version ' + data.version : 'Version unavailable';
          summary.querySelector('[data-zap-detail]').textContent = data.detail.message;
          topbar.classList.toggle('ok', ready);
          topbar.querySelector('span').textContent = ready ? 'ZAP ready' : 'ZAP · ' + data.label.replace('Authentication unverified', 'Auth unverified');
        })
        .catch(function () {
          summary.querySelector('[data-zap-detail]').textContent = 'Could not read the readiness response. Refresh the page and try again.';
        })
        .finally(function () { button.disabled = false; button.textContent = 'Check ZAP readiness'; });
    });
  });
})();
