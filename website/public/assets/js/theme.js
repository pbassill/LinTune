// SPDX-License-Identifier: AGPL-3.0-or-later
// Applies the chosen colour theme before the page is drawn, so that it does
// not flash. The choice is kept in this browser only.
(function () {
  var t = null;
  try { t = localStorage.getItem('lt-theme'); } catch (e) { /* storage refused */ }
  if (t !== 'light' && t !== 'dark' && t !== 'vt100') {
    t = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  document.documentElement.setAttribute('data-theme', t);
  document.documentElement.setAttribute('data-bs-theme', t === 'light' ? 'light' : 'dark');
})();
