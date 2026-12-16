/* SPDX-License-Identifier: AGPL-3.0-or-later
 * LinTune session recording player. It replays what a terminal received, in
 * its own small terminal: enough of the VT100 and its successors' control
 * sequences for shells and full-screen programs to look as they did. Colour
 * and other attributes are not shown. No inline script: the recording is read
 * from a JSON block on the page. */
(function () {
  'use strict';
  var block = document.getElementById('lt-recording');
  var screenEl = document.getElementById('lt-screen');
  if (!block || !screenEl) { return; }
  var data;
  try { data = JSON.parse(block.textContent); } catch (e) { return; }
  var events = data.events || [];

  function Term(rows, cols) {
    this.rows = Math.max(1, Math.min(rows || 24, 300));
    this.cols = Math.max(1, Math.min(cols || 80, 500));
    this.reset();
  }
  Term.prototype.blank = function () { var l = []; for (var i = 0; i < this.cols; i++) { l.push(' '); } return l; };
  Term.prototype.reset = function () {
    this.lines = [];
    for (var i = 0; i < this.rows; i++) { this.lines.push(this.blank()); }
    this.r = 0; this.c = 0; this.saved = [0, 0]; this.main = null;
    this.top = 0; this.bottom = this.rows - 1;
    this.state = 0; this.params = ''; this.wrapNext = false;
  };
  Term.prototype.resize = function (rows, cols) {
    var old = this.lines, oc = this.cols;
    this.rows = Math.max(1, Math.min(rows, 300)); this.cols = Math.max(1, Math.min(cols, 500));
    this.lines = [];
    for (var i = 0; i < this.rows; i++) {
      var l = this.blank(), src = old[i + Math.max(0, old.length - this.rows)];
      if (src) { for (var j = 0; j < Math.min(oc, this.cols); j++) { l[j] = src[j]; } }
      this.lines.push(l);
    }
    this.top = 0; this.bottom = this.rows - 1;
    this.r = Math.min(this.r, this.rows - 1); this.c = Math.min(this.c, this.cols - 1);
  };
  Term.prototype.scrollUp = function () {
    this.lines.splice(this.top, 1);
    this.lines.splice(this.bottom, 0, this.blank());
  };
  Term.prototype.scrollDown = function () {
    this.lines.splice(this.bottom, 1);
    this.lines.splice(this.top, 0, this.blank());
  };
  Term.prototype.lineFeed = function () {
    if (this.r === this.bottom) { this.scrollUp(); } else if (this.r < this.rows - 1) { this.r++; }
  };
  Term.prototype.put = function (ch) {
    if (this.wrapNext) { this.c = 0; this.lineFeed(); this.wrapNext = false; }
    this.lines[this.r][this.c] = ch;
    if (this.c === this.cols - 1) { this.wrapNext = true; } else { this.c++; }
  };
  Term.prototype.clamp = function () {
    this.r = Math.max(0, Math.min(this.r, this.rows - 1));
    this.c = Math.max(0, Math.min(this.c, this.cols - 1));
    this.wrapNext = false;
  };
  Term.prototype.eraseLine = function (row, from, to) {
    for (var i = from; i <= to && i < this.cols; i++) { this.lines[row][i] = ' '; }
  };
  Term.prototype.csi = function (final) {
    var priv = this.params.charAt(0) === '?';
    var p = (priv ? this.params.slice(1) : this.params).split(';').map(function (x) { return parseInt(x, 10); });
    var n = function (i, d) { return isNaN(p[i]) || p[i] === 0 ? d : p[i]; };
    var i;
    switch (final) {
      case 'A': this.r = Math.max(this.top, this.r - n(0, 1)); this.clamp(); break;
      case 'B': this.r = Math.min(this.bottom, this.r + n(0, 1)); this.clamp(); break;
      case 'C': this.c += n(0, 1); this.clamp(); break;
      case 'D': this.c -= n(0, 1); this.clamp(); break;
      case 'E': this.r += n(0, 1); this.c = 0; this.clamp(); break;
      case 'F': this.r -= n(0, 1); this.c = 0; this.clamp(); break;
      case 'G': case '`': this.c = n(0, 1) - 1; this.clamp(); break;
      case 'd': this.r = n(0, 1) - 1; this.clamp(); break;
      case 'H': case 'f': this.r = n(0, 1) - 1; this.c = n(1, 1) - 1; this.clamp(); break;
      case 'J':
        if ((p[0] || 0) === 0) { this.eraseLine(this.r, this.c, this.cols - 1); for (i = this.r + 1; i < this.rows; i++) { this.lines[i] = this.blank(); } }
        else if (p[0] === 1) { this.eraseLine(this.r, 0, this.c); for (i = 0; i < this.r; i++) { this.lines[i] = this.blank(); } }
        else { for (i = 0; i < this.rows; i++) { this.lines[i] = this.blank(); } }
        break;
      case 'K':
        if ((p[0] || 0) === 0) { this.eraseLine(this.r, this.c, this.cols - 1); }
        else if (p[0] === 1) { this.eraseLine(this.r, 0, this.c); }
        else { this.lines[this.r] = this.blank(); }
        break;
      case 'X': this.eraseLine(this.r, this.c, this.c + n(0, 1) - 1); break;
      case 'P': for (i = 0; i < n(0, 1); i++) { this.lines[this.r].splice(this.c, 1); this.lines[this.r].push(' '); } break;
      case '@': for (i = 0; i < n(0, 1); i++) { this.lines[this.r].splice(this.c, 0, ' '); this.lines[this.r].length = this.cols; } break;
      case 'L': for (i = 0; i < n(0, 1); i++) { this.lines.splice(this.bottom, 1); this.lines.splice(this.r, 0, this.blank()); } break;
      case 'M': for (i = 0; i < n(0, 1); i++) { this.lines.splice(this.r, 1); this.lines.splice(this.bottom, 0, this.blank()); } break;
      case 'S': for (i = 0; i < n(0, 1); i++) { this.scrollUp(); } break;
      case 'T': for (i = 0; i < n(0, 1); i++) { this.scrollDown(); } break;
      case 'r':
        this.top = n(0, 1) - 1; this.bottom = (isNaN(p[1]) || p[1] === 0 ? this.rows : p[1]) - 1;
        if (this.top >= this.bottom || this.bottom >= this.rows) { this.top = 0; this.bottom = this.rows - 1; }
        this.r = 0; this.c = 0; break;
      case 's': this.saved = [this.r, this.c]; break;
      case 'u': this.r = this.saved[0]; this.c = this.saved[1]; this.clamp(); break;
      case 'h': case 'l':
        if (priv && (p[0] === 1049 || p[0] === 47 || p[0] === 1047)) {
          if (final === 'h') { this.main = { lines: this.lines.map(function (l) { return l.slice(); }), r: this.r, c: this.c }; for (i = 0; i < this.rows; i++) { this.lines[i] = this.blank(); } }
          else if (this.main) { this.lines = this.main.lines; this.r = this.main.r; this.c = this.main.c; this.main = null; this.clamp(); }
        }
        break;
    }
  };
  Term.prototype.write = function (s) {
    for (var k = 0; k < s.length; k++) {
      var ch = s.charAt(k), code = s.charCodeAt(k);
      if (this.state === 1) { // after ESC
        this.state = 0;
        if (ch === '[') { this.state = 2; this.params = ''; }
        else if (ch === ']' || ch === 'P' || ch === '_' || ch === '^' || ch === 'X') { this.state = 3; }
        else if (ch === '(' || ch === ')' || ch === '*' || ch === '+' || ch === '#') { this.state = 4; }
        else if (ch === '7') { this.saved = [this.r, this.c]; }
        else if (ch === '8') { this.r = this.saved[0]; this.c = this.saved[1]; this.clamp(); }
        else if (ch === 'M') { if (this.r === this.top) { this.scrollDown(); } else { this.r--; this.clamp(); } }
        else if (ch === 'D') { this.lineFeed(); }
        else if (ch === 'E') { this.c = 0; this.lineFeed(); }
        else if (ch === 'c') { this.reset(); }
        continue;
      }
      if (this.state === 2) { // CSI
        if (code >= 0x40 && code <= 0x7e) { this.state = 0; this.csi(ch); } else if (this.params.length < 64) { this.params += ch; }
        continue;
      }
      if (this.state === 3) { // string, to BEL or ST
        if (code === 7) { this.state = 0; } else if (code === 27) { this.state = 5; }
        continue;
      }
      if (this.state === 5) { this.state = ch === '\\' ? 0 : 3; continue; }
      if (this.state === 4) { this.state = 0; continue; }
      if (code === 27) { this.state = 1; continue; }
      if (code === 10 || code === 11 || code === 12) { this.lineFeed(); this.c = 0; this.wrapNext = false; continue; }
      if (code === 13) { this.c = 0; this.wrapNext = false; continue; }
      if (code === 8) { if (this.c > 0) { this.c--; } this.wrapNext = false; continue; }
      if (code === 9) { this.c = Math.min(this.cols - 1, (Math.floor(this.c / 8) + 1) * 8); continue; }
      if (code < 32 || code === 127) { continue; }
      this.put(ch);
    }
  };
  Term.prototype.text = function () {
    return this.lines.map(function (l) { return l.join('').replace(/\s+$/, ''); }).join('\n').replace(/\n+$/, '');
  };

  function bytes(b64) {
    var bin = atob(b64), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  var term, decoder, next, playhead = 0, playing = false, last = 0, times = [];
  var playBtn = document.getElementById('lt-play'), speedSel = document.getElementById('lt-speed');
  var idleBox = document.getElementById('lt-idle'), seek = document.getElementById('lt-seek'), clock = document.getElementById('lt-clock');

  // Each event's time on the player's clock, with long pauses shortened if asked.
  function timeline() {
    times = []; var prev = 0, at = 0;
    for (var i = 0; i < events.length; i++) {
      var d = Math.max(0, events[i].t - prev); prev = events[i].t;
      at += idleBox && idleBox.checked ? Math.min(d, 2) : d;
      times.push(at);
    }
  }
  function total() { return times.length ? times[times.length - 1] : 0; }
  function fmt(s) { s = Math.floor(s); return Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2); }
  function restart() {
    term = new Term(data.lines, data.cols);
    decoder = typeof TextDecoder === 'function' ? new TextDecoder('utf-8') : null;
    next = 0;
  }
  function apply(upTo) {
    while (next < events.length && times[next] <= upTo) {
      var e = events[next++];
      if (e.size) { term.resize(e.size[0], e.size[1]); continue; }
      var b = bytes(e.o);
      term.write(decoder ? decoder.decode(b, { stream: true }) : String.fromCharCode.apply(null, b));
    }
  }
  function draw() {
    screenEl.textContent = term.text();
    var t = total();
    clock.textContent = fmt(Math.min(playhead, t)) + ' / ' + fmt(t);
    seek.value = t > 0 ? Math.round(Math.min(playhead, t) / t * 1000) : 0;
  }
  function moveTo(at) {
    if (at < playhead || !term) { restart(); }
    playhead = at; apply(playhead); draw();
  }
  function setPlaying(on) {
    playing = on;
    playBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
    playBtn.querySelector('span').textContent = on ? 'Pause' : 'Play';
    playBtn.querySelector('i').className = 'fa-solid me-1 ' + (on ? 'fa-pause' : 'fa-play');
    if (on) { last = performance.now(); requestAnimationFrame(tick); }
  }
  function tick(now) {
    if (!playing) { return; }
    playhead += (now - last) / 1000 * parseFloat(speedSel.value || '1'); last = now;
    apply(playhead); draw();
    if (playhead >= total()) { setPlaying(false); return; }
    requestAnimationFrame(tick);
  }

  timeline(); restart();
  // Shown at its end at first, as a reader most often wants to see what happened.
  moveTo(total());
  playBtn.addEventListener('click', function () {
    if (!playing && playhead >= total()) { moveTo(0); }
    setPlaying(!playing);
  });
  seek.addEventListener('input', function () { moveTo(total() * parseInt(seek.value, 10) / 1000); });
  idleBox.addEventListener('change', function () {
    var frac = total() > 0 ? playhead / total() : 0;
    timeline(); restart(); playhead = 0; moveTo(total() * frac);
  });
}());
