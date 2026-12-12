<?php use LinTune\Console\Ui;
$open = array_values(array_filter($rows, fn($r) => $r['resolved_at'] === null));
$resolved = array_values(array_filter($rows, fn($r) => $r['resolved_at'] !== null));
$count = fn(string $p) => count(array_filter($open, fn($r) => $r['priority'] === $p));
$firmware = $priv['firmware'] ?? null;
$listening = (array) ($priv['listening'] ?? []);
$software = (array) ($priv['software'] ?? []);
$typeName = ['pip' => 'Python (pip)', 'npm' => 'Node.js (npm)', 'gem' => 'Ruby gem', 'composer' => 'PHP (Composer)', 'snap' => 'Snap', 'flatpak' => 'Flatpak', 'container' => 'Container image', 'unknown' => 'Unidentified program']; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: 'System') ?></a></li><li class="breadcrumb-item active" aria-current="page">Vulnerabilities</li></ol></nav>
<h1 class="h3 mb-1">Vulnerabilities on <?= e($s['hostname'] ?: $s['id']) ?></h1>
<p class="lt-lede"><?= count($open) ?> open: <?= $count('critical') ?> critical, <?= $count('high') ?> high, <?= $count('medium') ?> medium, <?= $count('low') + $count('negligible') + $count('unknown') ?> low or negligible<?= $s['vulns_matched_at'] ? ', matched ' . Ui::time($s['vulns_matched_at']) : ', not yet matched' ?>.
<?= (int) $s['restart_urgent'] ? '<strong>The running kernel has a critical flaw, or one known to be exploited, that the installed kernel fixes: the restart is brought forward.</strong>' : '' ?></p>

<div class="row g-4">
  <div class="col-xl-8">
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Advisory</th><th scope="col">Severity</th><th scope="col">Package</th><th scope="col">Fix</th><th scope="col">Since</th></tr></thead>
      <tbody>
      <?php foreach ($open as $r): ?>
        <tr><td><a class="font-monospace" href="/vulnerabilities/<?= e($r['advisory_id']) ?>"><?= e($r['advisory_id']) ?></a><?= (int) $r['kev'] ? ' <span class="badge text-bg-dark">exploited</span>' : '' ?><?= (int) $r['exposed'] ? ' <span class="badge text-bg-danger">listening</span>' : '' ?>
          <div class="small text-body-secondary text-truncate lt-summary-narrow"><?= e($r['summary']) ?></div></td>
        <td><?= Ui::severity($r['priority']) ?></td>
        <td class="small"><span class="font-monospace"><?= e($r['source']) ?></span><div class="text-body-secondary font-monospace text-nowrap"><?= e($r['installed']) ?></div><?= $r['fixed'] !== null ? '<div class="text-body-secondary font-monospace text-nowrap">→ ' . e($r['fixed']) . '</div>' : '' ?></td>
        <td><?= Ui::fix($r['fix']) ?></td>
        <td class="small text-nowrap"><?= $r['fix_since'] ? Ui::time($r['fix_since']) : '—' ?><?= (int) $r['overdue'] ? ' <span class="text-danger">overdue</span>' : '' ?></td></tr>
      <?php endforeach; ?>
      <?php if ($open === []): ?><tr><td colspan="5" class="text-body-secondary">No open vulnerabilities<?= $s['vulns_matched_at'] ? '' : ' known yet: the system has not been matched against advisory data' ?>.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
    <?php if ($resolved !== []): ?>
    <details class="mb-3"><summary class="h6 d-inline">Resolved in the last 30 days (<?= count($resolved) ?>)</summary>
      <ul class="small mt-2"><?php foreach ($resolved as $r): ?><li><span class="font-monospace"><?= e($r['advisory_id']) ?></span> in <?= e($r['source']) ?>, running fixed <?= Ui::utc($r['resolved_at']) ?><?= $r['fix_since'] ? ', ' . e(max(0, round((strtotime($r['resolved_at'] . ' UTC') - strtotime($r['fix_since'] . ' UTC')) / 86400, 1))) . ' days after the fix was published' : '' ?></li><?php endforeach; ?></ul>
    </details>
    <?php endif; ?>

    <h2 class="h5 mt-4">Software outside the package manager</h2>
    <p class="small text-body-secondary">Found on the system but not recorded by the package database. It is listed so that it is known; matching it against advisories comes with the software bill of materials.</p>
    <?php if ($software === []): ?><p class="small text-body-secondary">None found<?= $priv === [] ? ', or not yet reported' : '' ?>.</p><?php else: ?>
    <div class="table-responsive lt-scroll"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Kind</th><th scope="col">Name</th><th scope="col">Version</th><th scope="col">Where</th></tr></thead>
      <tbody><?php foreach ($software as $o): ?>
        <tr><td class="small"><?= e($typeName[$o['type'] ?? ''] ?? (string) ($o['type'] ?? '')) ?></td><td class="font-monospace small"><?= e((string) ($o['name'] ?? '')) ?></td>
        <td class="font-monospace small"><?= e((string) ($o['version'] ?? '')) ?></td><td class="font-monospace small text-body-secondary"><?= e((string) ($o['path'] ?? '')) ?></td></tr>
      <?php endforeach; ?></tbody></table></div><?php endif; ?>
  </div>

  <div class="col-xl-4">
    <div class="card mb-3"><div class="card-header">Support</div><ul class="list-group list-group-flush small">
      <?php foreach ($support['items'] as $i): ?>
      <li class="list-group-item d-flex justify-content-between gap-2"><span><?= e($i['what']) ?></span><span><?= match ($i['status']) {
        'ended' => '<span class="badge lt-sev lt-sev-critical">ended ' . e($i['eol']) . '</span>',
        'ending' => '<span class="badge lt-sev lt-sev-medium">ends ' . e($i['eol']) . '</span>',
        'supported' => '<span class="badge text-bg-success">' . ($i['eol'] ? 'until ' . e($i['eol']) : 'supported') . '</span>',
        default => '<span class="badge text-bg-secondary">no lifecycle data</span>' } ?></span></li>
      <?php endforeach; ?>
      <li class="list-group-item text-body-secondary"><?= e($support['community']) ?> package<?= $support['community'] === 1 ? '' : 's' ?> from universe or multiverse, maintained by the community rather than Canonical.</li>
    </ul></div>

    <div class="card mb-3"><div class="card-header">Listening on the network</div><ul class="list-group list-group-flush small">
      <?php foreach ($listening as $l): if (($l['scope'] ?? '') === 'local') { continue; } ?>
      <li class="list-group-item"><span class="font-monospace">tcp/<?= e((string) ($l['port'] ?? '')) ?></span> <?= e((string) ($l['process'] ?? 'unknown process')) ?>
        <span class="text-body-secondary"><?= !empty($l['package']) ? 'from ' . e($l['package']) : 'not from a package' ?></span></li>
      <?php endforeach; ?>
      <?php if (array_filter($listening, fn($l) => ($l['scope'] ?? '') !== 'local') === []): ?><li class="list-group-item text-body-secondary">Nothing listens beyond the system itself<?= $priv === [] ? ', or not yet reported' : '' ?>.</li><?php endif; ?>
    </ul></div>

    <div class="card mb-3"><div class="card-header">Firmware</div><ul class="list-group list-group-flush small">
      <?php if (!is_array($firmware) || empty($firmware['available'])): ?><li class="list-group-item text-body-secondary">fwupd is not installed or did not answer, so firmware is not known.</li>
      <?php else: foreach ((array) $firmware['devices'] as $d): ?>
      <li class="list-group-item"><?= e((string) ($d['name'] ?? '')) ?> <span class="font-monospace"><?= e((string) ($d['version'] ?? '')) ?></span>
        <?= !empty($d['update']) ? ' <span class="badge text-bg-warning">update ' . e((string) $d['update']) . '</span>' : (!empty($d['updatable']) ? ' <span class="badge text-bg-success">up to date</span>' : '') ?></li>
      <?php endforeach; if ((array) $firmware['devices'] === []): ?><li class="list-group-item text-body-secondary">No devices reported.</li><?php endif; endif; ?>
    </ul></div>

    <?php if ($ttf !== []): ?>
    <div class="card"><div class="card-header">Time to a running fix, last 90 days</div><div class="card-body small"><table class="table table-sm mb-0"><tbody>
      <?php foreach ($ttf as $p => $t): ?><tr><td><?= Ui::severity($p) ?></td><td><?= e($t['n']) ?> resolved</td><td>mean <?= e($t['mean']) ?> d</td></tr><?php endforeach; ?>
    </tbody></table></div></div>
    <?php endif; ?>
  </div>
</div>
