/* SPDX-License-Identifier: AGPL-3.0-or-later
 * LinTune console behaviour. No inline script is used anywhere: the content
 * security policy forbids it, and everything here attaches through data
 * attributes. */
(function () {
  'use strict';

  // Authenticator enrolment: draw the otpauth URI as a QR code on a canvas.
  document.querySelectorAll('canvas[data-qr]').forEach(function (canvas) {
    if (typeof qrcode !== 'function') { return; }
    var qr = qrcode(0, 'M');
    qr.addData(canvas.getAttribute('data-qr'));
    qr.make();
    var n = qr.getModuleCount();
    var quiet = 4;
    var cell = Math.floor(canvas.width / (n + quiet * 2));
    var offset = Math.floor((canvas.width - cell * n) / 2);
    var ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#000000';
    for (var r = 0; r < n; r++) {
      for (var c = 0; c < n; c++) {
        if (qr.isDark(r, c)) { ctx.fillRect(offset + c * cell, offset + r * cell, cell, cell); }
      }
    }
  });

  // Copy buttons.
  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      if (!navigator.clipboard) { return; }
      navigator.clipboard.writeText(btn.getAttribute('data-copy')).then(function () {
        var old = btn.innerHTML;
        btn.textContent = 'Copied';
        setTimeout(function () { btn.innerHTML = old; }, 2000);
      });
    });
  });

  // Confirmation for destructive buttons, using the browser's own dialog.
  document.querySelectorAll('[data-confirm]').forEach(function (el) {
    el.addEventListener('click', function (ev) {
      if (!window.confirm(el.getAttribute('data-confirm'))) { ev.preventDefault(); }
    });
  });
})();
