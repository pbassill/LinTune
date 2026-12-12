<?php use LinTune\Console\Ui; use LinTune\Domain\Vulnerabilities;
$feedName = ['osv' => 'Ubuntu advisories', 'kev' => 'Known exploited (CISA)', 'epss' => 'Exploit prediction (EPSS)', 'lifecycle' => 'End-of-support dates'];
$days = fn(?string $since) => $since === null ? null : max(0, (int) floor((time() - strtotime($since . ' UTC')) / 86400));
$qs = fn(array $over) => '/vulnerabilities?' . http_build_query(array_filter(array_merge(['priority' => $f['priority'], 'fix' => $f['fix'], 'kev' => $f['kev'] ? '1' : '',
    'exposed' => $f['exposed'] ? '1' : '', 'overdue' => $f['overdue'] ? '1' : '', 'q' => $f['q']], $over), fn($v) => $v !== '' && $v !== null)); ?>
<h1 class="h3 mb-1">Vulnerabilities</h1>
<p class="lt-lede">Every system's inventory is matched against Ubuntu's advisories on this server, without scanning anything and without telling anyone what the estate runs. A flaw in the kernel counts until the fixed kernel is running. Known exploitation comes first, then severe flaws in software listening on the network, then the rest.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if (empty($feeds['osv']['imported_at'])): ?>
<div class="alert alert-info" role="status">No advisory data has been imported yet. The import runs four times a day (<span class="font-monospace">lintune-advisories.timer</span>); the first takes a few minutes.</div>
<?php endif; ?>

<div class="row g-3 mb-4">
  <?php foreach ([['Known exploited', $summary['kev'] ?? 0, 'kev', '1', 'fa-skull-crossbones'], ['Critical', $summary['critical'] ?? 0, 'priority', 'critical', 'fa-circle-exclamation'],
                  ['High', $summary['high'] ?? 0, 'priority', 'high', 'fa-triangle-exclamation'], ['Severe and listening', $summary['exposed'] ?? 0, 'exposed', '1', 'fa-tower-broadcast'],
                  ['Systems overdue', $summary['overdue_systems'] ?? 0, 'overdue', '1', 'fa-hourglass-end'], ['Fix only under subscription', $summary['subscription'] ?? 0, 'fix', 'subscription', 'fa-lock']] as [$label, $n, $k, $val, $icon]): ?>
  <div class="col-6 col-md-4 col-xl-2"><a class="card h-100 text-decoration-none lt-stat" href="<?= e($qs([$k => $val])) ?>"><div class="card-body">
    <div class="small text-body-secondary"><i class="fa-solid <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($label) ?></div><div class="fs-3 fw-semibold"><?= e($n) ?></div></div></a></div>
  <?php endforeach; ?>
</div>

<div class="row g-4">
  <div class="col-xl-9">
    <form class="row g-2 align-items-end mb-3" method="get" action="/vulnerabilities" role="search">
      <div class="col-sm-4"><label class="form-label small" for="q">CVE or package</label><input class="form-control form-control-sm" id="q" name="q" value="<?= e($f['q']) ?>" placeholder="CVE-2026-1234 or openssl"></div>
      <div class="col-sm-2"><label class="form-label small" for="priority">Severity</label><select class="form-select form-select-sm" id="priority" name="priority"><option value="">Any</option>
        <?php foreach (['critical', 'high', 'medium', 'low', 'negligible'] as $p): ?><option value="<?= e($p) ?>"<?= $f['priority'] === $p ? ' selected' : '' ?>><?= e(ucfirst($p)) ?></option><?php endforeach; ?></select></div>
      <div class="col-sm-3"><label class="form-label small" for="fix">Fix</label><select class="form-select form-select-sm" id="fix" name="fix"><option value="">Any</option>
        <?php foreach (Vulnerabilities::FIX as $k => $label): ?><option value="<?= e($k) ?>"<?= $f['fix'] === $k ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
      <div class="col-sm-3 d-flex flex-wrap gap-2">
        <div class="form-check"><input class="form-check-input" type="checkbox" name="kev" value="1" id="kev"<?= $f['kev'] ? ' checked' : '' ?>><label class="form-check-label small" for="kev">Known exploited</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="overdue" value="1" id="overdue"<?= $f['overdue'] ? ' checked' : '' ?>><label class="form-check-label small" for="overdue">Overdue</label></div>
        <button class="btn btn-sm btn-primary" type="submit">Filter</button></div>
    </form>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Advisory</th><th scope="col">Severity</th><th scope="col">Packages</th><th scope="col">Systems</th><th scope="col">Fix</th><th scope="col">Outstanding</th></tr></thead>
      <tbody>
      <?php foreach ($rows as $r): $out = $days($r['fix_since']); ?>
        <tr><td><a class="font-monospace" href="/vulnerabilities/<?= e($r['id']) ?>"><?= e($r['id']) ?></a>
          <?= (int) $r['kev'] ? ' <span class="badge text-bg-dark" title="In CISA’s catalogue of known exploited vulnerabilities">exploited</span>' : '' ?>
          <div class="small text-body-secondary text-truncate lt-summary"><?= e($r['summary']) ?></div></td>
        <td><?= Ui::severity($r['priority']) ?><?= $r['cvss'] !== null ? '<div class="small text-body-secondary">CVSS ' . e($r['cvss']) . '</div>' : '' ?><?= $r['epss'] !== null ? '<div class="small text-body-secondary">EPSS ' . e(number_format((float) $r['epss'] * 100, 1)) . '%</div>' : '' ?></td>
        <td class="small font-monospace"><?= e($r['sources']) ?></td>
        <td><?= e($r['systems']) ?><?= (int) $r['exposed'] ? ' <span class="small text-danger">(' . e($r['exposed']) . ' listening)</span>' : '' ?></td>
        <td><?= Ui::fix((int) $r['fix_available'] ? 'available' : ((int) $r['fix_subscription'] ? 'subscription' : 'none')) ?></td>
        <td class="small"><?= $out === null ? '—' : e($out) . ' day' . ($out === 1 ? '' : 's') ?><?= (int) $r['overdue'] ? ' <span class="text-danger">overdue on ' . e($r['overdue']) . '</span>' : '' ?></td></tr>
      <?php endforeach; ?>
      <?php if ($rows === []): ?><tr><td colspan="6" class="text-body-secondary">No open vulnerabilities match.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
    <?php if (count($rows) >= 500): ?><p class="small text-body-secondary">The first 500 are shown; narrow the filter to see others.</p><?php endif; ?>

    <h2 class="h5 mt-4">End of support</h2>
    <p class="small text-body-secondary">Software from the archive's main component is supported for the life of its Ubuntu release. Software from other repositories, or installed by hand, follows its own published lifecycle. Support ending within 90 days is shown here; ended support fails Cyber Essentials.</p>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">System</th><th scope="col">Software</th><th scope="col">Support ends</th></tr></thead>
      <tbody>
      <?php foreach ($support as $sys): foreach ($sys['items'] as $i): ?>
        <tr><td><a href="/systems/<?= e($sys['id']) ?>/vulnerabilities"><?= e($sys['hostname']) ?></a></td><td><?= e($i['what']) ?></td>
        <td><?= e($i['eol'] ?? '') ?> <span class="badge <?= $i['status'] === 'ended' ? 'lt-sev lt-sev-critical' : 'lt-sev lt-sev-medium' ?>"><?= $i['status'] === 'ended' ? 'ended' : 'within 90 days' ?></span></td></tr>
      <?php endforeach; endforeach; ?>
      <?php if ($support === []): ?><tr><td colspan="3" class="text-body-secondary">Nothing in the estate reaches the end of its support within 90 days.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>

  <div class="col-xl-3">
    <div class="card mb-3"><div class="card-header">Time allowed to apply a fix</div><div class="card-body">
      <form method="post" action="/vulnerabilities/policy"><?= Ui::csrf($csrf) ?>
        <?php foreach (['critical', 'high', 'medium', 'low'] as $p): ?>
        <div class="input-group input-group-sm mb-2"><label class="input-group-text lt-label-6" for="d-<?= e($p) ?>"><?= e(ucfirst($p)) ?></label>
          <input class="form-control" type="number" min="1" max="<?= in_array($p, ['critical', 'high'], true) ? 14 : 365 ?>" id="d-<?= e($p) ?>" name="<?= e($p) ?>" value="<?= e($policy[$p]) ?>"<?= $auth->can('apps.manage') ? '' : ' disabled' ?>><span class="input-group-text">days</span></div>
        <?php endforeach; ?>
        <p class="small text-body-secondary">From the publication of the fix. Cyber Essentials allows 14 days for critical and high; with daily patching two or three are reasonable.</p>
        <?php if ($auth->can('apps.manage')): ?><button class="btn btn-sm btn-primary" type="submit">Save</button><?php endif; ?>
      </form></div></div>
    <div class="card mb-3"><div class="card-header">Time to a running fix</div><div class="card-body small">
      <p class="text-body-secondary">Flaws resolved in the last 90 days, from the fix's publication to the fixed code running.</p>
      <?php if ($ttf === []): ?><p class="mb-0 text-body-secondary">None resolved yet.</p><?php else: ?>
      <table class="table table-sm mb-0"><thead><tr><th scope="col">Severity</th><th scope="col">Mean</th><th scope="col">Longest</th></tr></thead><tbody>
      <?php foreach (['critical', 'high', 'medium', 'low', 'negligible', 'unknown'] as $p): if (!isset($ttf[$p])) { continue; } ?>
        <tr><td><?= Ui::severity($p) ?></td><td><?= e($ttf[$p]['mean']) ?> d</td><td><?= e($ttf[$p]['max']) ?> d</td></tr>
      <?php endforeach; ?></tbody></table><?php endif; ?></div></div>
    <div class="card"><div class="card-header">Advisory data</div><ul class="list-group list-group-flush small">
      <?php foreach ($feedName as $k => $label): $fd = $feeds[$k] ?? null; ?>
      <li class="list-group-item"><div class="fw-semibold"><?= e($label) ?></div>
        <?php if ($fd === null || $fd['status'] === 'never'): ?><span class="text-body-secondary">not imported yet</span>
        <?php elseif ($fd['status'] === 'failed'): ?><span class="text-danger">failed: <?= e($fd['detail']) ?></span><?= $fd['imported_at'] ? '<div class="text-body-secondary">last good ' . Ui::time($fd['imported_at']) . '</div>' : '' ?>
        <?php else: ?><span class="text-body-secondary"><?= e(number_format((int) $fd['records'])) ?> records, <?= Ui::time($fd['imported_at']) ?></span><?php endif; ?></li>
      <?php endforeach; ?></ul></div>
  </div>
</div>
