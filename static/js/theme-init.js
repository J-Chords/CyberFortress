(function () {
  var preference = 'light';
  try { preference = localStorage.getItem('cyberfortress-theme') || 'light'; } catch (e) {}
  var resolved = preference === 'system'
    ? (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
    : (preference === 'dark' ? 'dark' : 'light');
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themePreference = preference;
  try {
    if (localStorage.getItem('cyberfortress-presentation') === 'true') {
      document.documentElement.classList.add('presentation-mode');
    }
  } catch (e) {}
})();
