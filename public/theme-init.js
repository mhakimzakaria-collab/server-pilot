// Runs synchronously before the app bundle. The authoritative preference is stored by the backend in
// settings.json; this localStorage copy is only a cache so the first frame uses the right palette.
(function () {
  var pref = 'system';
  try { pref = localStorage.getItem('sp-theme') || 'system'; } catch (e) { /* storage unavailable */ }
  var dark = pref === 'dark' || (pref !== 'light' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  var el = document.documentElement;
  el.setAttribute('data-theme', dark ? 'dark' : 'light');
  el.setAttribute('data-theme-pref', pref);
  el.style.colorScheme = dark ? 'dark' : 'light';
})();
