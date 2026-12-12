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

// Security keys (WebAuthn). A button with data-webauthn="create" or "get"
// carries the server's options, binary fields in base64url. Pressing it asks
// the browser to use the key, puts the response in hidden fields of the
// button's form, and submits the form. No secret leaves the key.
(function () {
  'use strict';
  const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)).buffer;
  const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const field = (form, name, value) => {
    let input = form.querySelector('input[name="' + name + '"]');
    if (!input) {
      input = document.createElement('input');
      input.type = 'hidden';
      input.name = name;
      form.appendChild(input);
    }
    input.value = value;
  };
  document.querySelectorAll('[data-webauthn]').forEach((button) => {
    if (!window.PublicKeyCredential) {
      button.disabled = true;
      button.title = 'This browser cannot use security keys.';
      return;
    }
    button.addEventListener('click', async () => {
      const form = button.closest('form');
      const status = form.querySelector('[data-webauthn-status]');
      const say = (text) => { if (status) { status.textContent = text; } };
      try {
        const o = JSON.parse(button.dataset.options);
        o.challenge = unb64u(o.challenge);
        (o.excludeCredentials || []).forEach((c) => { c.id = unb64u(c.id); });
        (o.allowCredentials || []).forEach((c) => { c.id = unb64u(c.id); });
        // Fields a form checks for itself are not needed when a key answers.
        form.querySelectorAll('[data-webauthn-optional]').forEach((el) => { el.required = false; });
        if (!form.reportValidity()) {
          return;
        }
        say('Touch your security key…');
        let cred;
        if (button.dataset.webauthn === 'create') {
          o.user.id = unb64u(o.user.id);
          cred = await navigator.credentials.create({ publicKey: o });
          field(form, 'webauthn_data', b64u(cred.response.attestationObject));
        } else {
          cred = await navigator.credentials.get({ publicKey: o });
          field(form, 'webauthn_data', b64u(cred.response.authenticatorData));
          field(form, 'webauthn_sig', b64u(cred.response.signature));
        }
        field(form, 'webauthn_client', b64u(cred.response.clientDataJSON));
        field(form, 'webauthn_id', b64u(cred.rawId));
        form.submit();
      } catch (e) {
        say(e && e.name === 'NotAllowedError' ? 'The security key was not used, or took too long. Try again.' : 'The security key could not be used: ' + (e && e.message ? e.message : e));
      }
    });
  });
})();

// Sensitive forms of an administrator who has a security key: sending the
// form asks for the key first, and its answer goes with the form.
(function () {
  'use strict';
  const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)).buffer;
  const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  document.querySelectorAll('input[data-stepup-options]').forEach((marker) => {
    const form = marker.closest('form');
    if (!form || !window.PublicKeyCredential) {
      return;
    }
    form.addEventListener('submit', async (ev) => {
      if (form.dataset.keyAnswered === '1') {
        return;
      }
      ev.preventDefault();
      const status = form.querySelector('[data-webauthn-status]');
      try {
        const o = JSON.parse(marker.dataset.stepupOptions);
        o.challenge = unb64u(o.challenge);
        (o.allowCredentials || []).forEach((c) => { c.id = unb64u(c.id); });
        if (status) { status.textContent = 'Touch your security key…'; }
        const cred = await navigator.credentials.get({ publicKey: o });
        const put = (name, value) => {
          const i = document.createElement('input');
          i.type = 'hidden'; i.name = name; i.value = value;
          form.appendChild(i);
        };
        put('webauthn_client', b64u(cred.response.clientDataJSON));
        put('webauthn_data', b64u(cred.response.authenticatorData));
        put('webauthn_sig', b64u(cred.response.signature));
        put('webauthn_id', b64u(cred.rawId));
        form.dataset.keyAnswered = '1';
        form.submit();
      } catch (e) {
        if (status) { status.textContent = 'The security key was not used. Try again.'; }
      }
    });
  });
})();
