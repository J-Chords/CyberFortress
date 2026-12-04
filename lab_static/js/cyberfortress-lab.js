(function () {
  var root = document.documentElement;
  var themes = ['light', 'dark', 'system'];
  var scheme = matchMedia('(prefers-color-scheme: dark)');
  var button = document.querySelector('[data-lab-theme]');

  function apply(preference) {
    root.dataset.themePreference = preference;
    root.dataset.theme = preference === 'dark' || (preference === 'system' && scheme.matches) ? 'dark' : 'light';
    button.title = 'Theme: ' + preference;
    button.setAttribute('aria-label', 'Change colour theme (currently ' + preference + ')');
  }
  apply(root.dataset.themePreference);
  button.addEventListener('click', function () {
    var next = themes[(themes.indexOf(root.dataset.themePreference) + 1) % themes.length];
    apply(next);
    try { localStorage.setItem('cyberfortress-lab-theme', next); } catch (error) {}
  });
  scheme.addEventListener('change', function () {
    if (root.dataset.themePreference === 'system') apply('system');
  });
})();
