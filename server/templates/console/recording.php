<?php use LinTune\Console\Ui; use LinTune\Domain\Recordings;
$host = $r['system_hostname']; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/recordings">Session recording</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($r['system_id']) ?>/recordings"><?= e($host) ?></a></li><li class="breadcrumb-item active" aria-current="page"><?= Ui::utc($r['started_at']) ?></li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-video me-2" aria-hidden="true"></i><?= e($r['submit_user']) ?> on <?= e($host) ?></h1>
<p class="lt-lede">What <span class="font-monospace"><?= e($r['submit_user']) ?></span> ran through sudo as <span class="font-monospace"><?= e($r['run_user']) ?></span>, as the recorder received it. Your viewing is recorded in the audit log.</p>
<dl class="row small mb-3">
  <dt class="col-sm-2">Command</dt><dd class="col-sm-10 font-monospace text-break"><?= e($r['command']) ?></dd>
  <dt class="col-sm-2">Started</dt><dd class="col-sm-10"><?= Ui::utc($r['started_at']) ?>, lasting <?= e(Recordings::duration($r['duration_ms'] !== null ? (int) $r['duration_ms'] : null)) ?><?= (int) $r['complete'] === 0 ? ' (the session did not finish with the recorder)' : '' ?></dd>
  <dt class="col-sm-2">Where</dt><dd class="col-sm-10"><span class="font-monospace"><?= e($r['cwd']) ?></span><?= $r['tty'] !== '' && $r['tty'] !== 'unknown' ? ', on ' . e($r['tty']) : ', with no terminal' ?></dd>
  <dt class="col-sm-2">Exit</dt><dd class="col-sm-10"><?= $r['exit_value'] === null ? 'not recorded' : e((string) $r['exit_value']) ?></dd>
</dl>
<div class="card mb-3"><div class="card-header d-flex flex-wrap align-items-center gap-2">
  <button class="btn btn-sm btn-primary" type="button" id="lt-play" aria-pressed="false"><i class="fa-solid fa-play me-1" aria-hidden="true"></i><span>Play</span></button>
  <label class="visually-hidden" for="lt-speed">Speed</label>
  <select class="form-select form-select-sm w-auto" id="lt-speed"><option value="1">1×</option><option value="2">2×</option><option value="4">4×</option><option value="8">8×</option></select>
  <div class="form-check form-check-inline mb-0 ms-1"><input class="form-check-input" type="checkbox" id="lt-idle" checked><label class="form-check-label small" for="lt-idle">Skip pauses longer than two seconds</label></div>
  <label class="visually-hidden" for="lt-seek">Position</label>
  <input class="form-range flex-grow-1 lt-seek" type="range" id="lt-seek" min="0" max="1000" value="0">
  <span class="small font-monospace" id="lt-clock" aria-live="off">0:00</span>
</div><div class="card-body p-0">
  <pre class="lt-terminal mb-0" id="lt-screen" role="img" aria-label="The terminal as it was, played back"></pre>
</div></div>
<?php if ($play['truncated']): ?><div class="alert alert-info small" role="status">The player shows the first 8 MB of output; download the recording for the rest.</div><?php endif; ?>
<script type="application/json" id="lt-recording"><?= json_encode($play, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?></script>
<script src="/assets/js/player.js"></script>
<div class="row g-4">
  <div class="<?= $play['keys'] !== '' ? 'col-xl-8' : 'col-12' ?>">
    <h2 class="h5">Transcript</h2>
    <pre class="lt-code lt-transcript"><?= e($transcript) ?></pre>
  </div>
  <?php if ($play['keys'] !== ''): ?>
  <div class="col-xl-4">
    <h2 class="h5">Keystrokes</h2>
    <pre class="lt-code lt-transcript"><?= e($play['keys']) ?></pre>
    <p class="small text-body-secondary">What was typed at a password prompt is left out by the recorder.</p>
  </div>
  <?php endif; ?>
</div>
<h2 class="h5 mt-3">Keeping a copy</h2>
<p class="small">The download holds the recorder's files for this session, without the environment, which <span class="font-monospace">sudoreplay</span> plays: <span class="font-monospace">tar xzf FILE &amp;&amp; sudoreplay -d . session</span>.</p>
<a class="btn btn-sm btn-outline-primary" href="/recordings/<?= e($r['id']) ?>/download"><i class="fa-solid fa-download me-1" aria-hidden="true"></i>Download for sudoreplay</a>
