/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Resolves the "follow my device" theme before the page is drawn. */
(function () {
  'use strict';
  var root = document.documentElement;
  if (root.getAttribute('data-theme-pref') !== 'auto') { return; }
  var mq = window.matchMedia('(prefers-color-scheme: dark)');
  var apply = function () { root.setAttribute('data-bs-theme', mq.matches ? 'dark' : 'light'); };
  apply();
  if (mq.addEventListener) { mq.addEventListener('change', apply); }
})();
