<?php
use LinTune\Console\Ui;
$kinds = [
    'root' => ['Root', 'text-bg-dark'],
    'system' => ['Service account with a login shell', 'text-bg-warning'],
    'person' => ['Person: to be matched to a LinTune user', 'text-bg-info'],
    'conflict-users' => ['Collides with LinTune\'s user ID range', 'text-bg-danger'],
    'conflict-admin' => ['Collides with LinTune\'s administrative account range', 'text-bg-danger'],
];
?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></a></li><li class="breadcrumb-item active" aria-current="page">Discovery</li></ol></nav>
<h1 class="h3 mb-2">Discovery report</h1>
<p class="lt-lede">What this system already is, as its agent found it<?= $s['mode'] === 'observe' ? ' in observe mode, changing nothing' : '' ?>. It shows what LinTune would have to take into account to adopt the system: other tools that manage it, accounts to match, privilege, keys, repositories and services. Comparison setting by setting with the group's profiles and the standard configurations (as intended, different, not covered) arrives with operating system configuration in phase 4; until then everything here is <em>not covered</em>.</p>
<?php if (!$r['have_privileged']): ?>
  <div class="alert alert-info" role="status">Facts that only root can read (sudo rules, SSH keys, password status, SSH server settings) have not arrived yet. The agent's privileged half collects them and they follow with the next inventory.</div>
<?php endif; ?>

<div class="row g-4">
<div class="col-xl-6">
  <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-screwdriver-wrench me-2" aria-hidden="true"></i>Other management tools</div>
    <?php if (!$r['tools'] && !$r['managed_files']): ?><div class="card-body text-body-secondary">None found.</div><?php else: ?>
    <ul class="list-group list-group-flush">
      <?php foreach ($r['tools'] as $t): ?><li class="list-group-item"><strong><?= e($t['tool'] ?? '') ?></strong> <span class="small text-body-secondary">(<?= e($t['evidence'] ?? '') ?><?= isset($t['state']) ? ', ' . e($t['state']) : '' ?>)</span></li><?php endforeach; ?>
    </ul>
    <?php if ($r['managed_files']): ?>
    <div class="card-body border-top"><h2 class="h6">Files that declare another manager</h2><p class="small">LinTune will leave these alone until each is taken over or added to the yield list.</p>
      <div class="lt-scroll"><table class="table table-sm small mb-0"><thead><tr><th scope="col">File</th><th scope="col">Managed by</th></tr></thead><tbody>
      <?php foreach ($r['managed_files'] as $f): ?><tr><td class="font-monospace"><?= e($f['path'] ?? '') ?></td><td><?= e($f['tool'] ?? '') ?></td></tr><?php endforeach; ?>
      </tbody></table></div></div>
    <?php endif; endif; ?>
  </div>

  <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-users me-2" aria-hidden="true"></i>Accounts that can log in</div>
    <div class="table-responsive"><table class="table table-sm mb-0 align-middle"><thead><tr><th scope="col">Account</th><th scope="col">UID</th><th scope="col">Password</th><th scope="col">Finding</th></tr></thead><tbody>
    <?php foreach ($r['accounts'] as $a): [$label, $cls] = $kinds[$a['kind']]; ?>
      <tr><td class="font-monospace"><?= e($a['name']) ?></td><td><?= e($a['uid']) ?></td><td><?= e($a['password'] ?? '—') ?></td><td><span class="badge <?= e($cls) ?>"><?= e($label) ?></span></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
    <div class="card-body small text-body-secondary border-top">LinTune allocates IDs <?= e($ranges['users'][0]) ?>–<?= e($ranges['users'][1]) ?> to people and <?= e($ranges['admin'][0]) ?>–<?= e($ranges['admin'][1]) ?> to administrative accounts. Existing accounts are matched to LinTune users by name; where the ID differs you choose between keeping it as a recorded override and renumbering in a maintenance window.</div>
  </div>

  <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-user-shield me-2" aria-hidden="true"></i>Privilege (sudo)</div>
    <?php if (!$r['sudo']): ?><div class="card-body text-body-secondary">No rules reported.</div><?php else: ?>
    <div class="lt-scroll"><table class="table table-sm small mb-0"><thead><tr><th scope="col">Rule</th><th scope="col">File</th></tr></thead><tbody>
    <?php foreach ($r['sudo'] as $x): ?><tr><td class="font-monospace text-break"><?= e($x['rule']) ?><?php if ($x['flag'] !== ''): ?><div class="text-danger-emphasis"><i class="fa-solid fa-triangle-exclamation me-1" aria-hidden="true"></i><?= e($x['flag']) ?></div><?php endif; ?></td><td class="font-monospace"><?= e($x['file']) ?></td></tr><?php endforeach; ?>
    </tbody></table></div><?php endif; ?>
  </div>
</div>

<div class="col-xl-6">
  <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>SSH</div>
    <div class="card-body">
    <?php if ($r['sshd']): ?>
      <table class="table table-sm small"><thead><tr><th scope="col">Server setting</th><th scope="col">Value</th><th scope="col">LinTune standard</th></tr></thead><tbody>
      <?php foreach ($r['sshd'] as $x): ?><tr class="<?= $x['differs'] ? 'table-warning' : '' ?>"><td class="font-monospace"><?= e($x['setting']) ?></td><td class="font-monospace"><?= e($x['value']) ?></td><td><?= e($x['standard'] ?? '—') ?></td></tr><?php endforeach; ?>
      </tbody></table>
    <?php endif; ?>
    <h2 class="h6">Authorised keys</h2>
    <?php if (!$r['ssh_keys']): ?><p class="small text-body-secondary mb-0">None reported.</p><?php else: ?>
      <p class="small">Existing keys are imported into their managed forms for review in phase 2, not silently adopted.</p>
      <div class="lt-scroll"><table class="table table-sm small mb-0"><thead><tr><th scope="col">Account</th><th scope="col">Key</th><th scope="col">Comment</th></tr></thead><tbody>
      <?php foreach ($r['ssh_keys'] as $k): ?><tr><td class="font-monospace"><?= e($k['account'] ?? '') ?></td><td class="font-monospace"><?= e($k['type'] ?? '') ?><br><?= e($k['fingerprint'] ?? '') ?><?= ($k['restricted'] ?? '') === 'yes' ? ' <span class="badge text-bg-secondary">restricted</span>' : '' ?></td><td><?= e($k['comment'] ?? '') ?></td></tr><?php endforeach; ?>
      </tbody></table></div>
    <?php endif; ?>
    </div>
  </div>

  <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-box-archive me-2" aria-hidden="true"></i>Package repositories</div>
    <div class="table-responsive"><table class="table table-sm small mb-0"><thead><tr><th scope="col">Address</th><th scope="col">Suites</th><th scope="col">Kind</th></tr></thead><tbody>
    <?php foreach ($r['repos'] as $x): ?><tr class="<?= $x['kind'] === 'third-party' ? 'table-warning' : '' ?>"><td class="font-monospace text-break"><?= e($x['uri'] ?? '') ?></td><td class="font-monospace"><?= e($x['suites'] ?? '') ?></td>
      <td><?= e(['ubuntu' => 'Ubuntu', 'lintune' => 'LinTune', 'third-party' => 'Third party'][$x['kind']]) ?><?= empty($x['signed_by']) ? ' <span class="badge text-bg-warning">no pinned key</span>' : '' ?></td></tr><?php endforeach; ?>
    </tbody></table></div>
  </div>

  <div class="card mb-4"><div class="card-header d-flex justify-content-between"><span><i class="fa-solid fa-gears me-2" aria-hidden="true"></i>Enabled services</span><span class="badge text-bg-secondary"><?= e(count($r['services'])) ?></span></div>
    <div class="card-body small font-monospace lt-scroll"><?php if (!$r['services']): ?><span class="text-body-secondary">None reported (systemd was not running when the inventory was taken).</span><?php endif; ?>
      <?php foreach ($r['services'] as $x): ?><span class="me-3 <?= !empty($x['running']) ? '' : 'text-body-secondary' ?>"><?= e($x['name'] ?? '') ?></span><?php endforeach; ?></div>
  </div>

  <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-network-wired me-2" aria-hidden="true"></i>Ports open beyond this machine</div>
    <div class="card-body small font-monospace"><?php $ports = array_unique(array_map(fn($p) => ($p['port'] ?? '?') . '/' . ($p['protocol'] ?? ''), $r['ports'])); echo $ports ? e(implode('  ', $ports)) : '—'; ?></div>
  </div>
</div>
</div>
