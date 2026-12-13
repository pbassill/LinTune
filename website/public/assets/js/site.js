// SPDX-License-Identifier: AGPL-3.0-or-later
// The theme switcher. Everything else on the site works without script.
document.addEventListener('DOMContentLoaded', function () {
  var root = document.documentElement;
  var buttons = document.querySelectorAll('[data-theme-set]');
  function mark() {
    buttons.forEach(function (b) { b.setAttribute('aria-pressed', String(b.getAttribute('data-theme-set') === root.getAttribute('data-theme'))); });
  }
  buttons.forEach(function (b) {
    b.addEventListener('click', function () {
      var t = b.getAttribute('data-theme-set');
      root.setAttribute('data-theme', t);
      root.setAttribute('data-bs-theme', t === 'light' ? 'light' : 'dark');
      try { localStorage.setItem('lt-theme', t); } catch (e) { /* the choice lasts for this page only */ }
      mark();
    });
  });
  mark();
});
