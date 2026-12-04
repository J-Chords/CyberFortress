(function () {
  var preference = 'light';
  try { preference = localStorage.getItem('cyberfortress-lab-theme') || 'light'; } catch (error) {}
  var root = document.documentElement;
  root.dataset.themePreference = preference;
  root.dataset.theme = preference === 'dark' ||
    (preference === 'system' && matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
})();
