<?php
use LinTune\Console\Ui;
$f = $facts;
$fv = fn(string $k) => is_scalar($f[$k] ?? null) ? (string) $f[$k] : '';
$canManage = $auth->can('systems.manage');
$canGroups = $auth->can('groups.manage');
?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($s['hostname'] ?: $s['id']) ?></li></ol></nav>
<div class="d-flex flex-wrap justify-content-between align-items-start gap-3 mb-4">
  <div>
    <h1 class="h3 mb-1"><?= Ui::classIcon($s['class']) ?> <?= e($s['hostname'] ?: '(unnamed)') ?></h1>
    <div class="d-flex flex-wrap gap-2 align-items-center"><?= Ui::status($s) ?> <?= Ui::presence($s) ?>
      <?php if ($s['mode'] === 'observe'): ?><span class="badge lt-badge text-bg-secondary"><i class="fa-solid fa-eye me-1" aria-hidden="true"></i>Observe mode</span><?php endif; ?>
      <span class="small text-body-secondary font-monospace user-select-all"><?= e($s['id']) ?></span></div>
  </div>
  <?php if ($canManage && $s['status'] !== 'retired'): ?>
  <div class="d-flex flex-wrap gap-2">
    <?php if ($s['status'] === 'pending'): ?>
    <form method="post" action="/systems/<?= e($s['id']) ?>/approve"><?= Ui::csrf($csrf) ?>
      <button class="btn btn-success" type="submit"><i class="fa-solid fa-check me-1" aria-hidden="true"></i>Approve</button></form>
    <?php else: ?>
    <form method="post" action="/systems/<?= e($s['id']) ?>/inventory"><?= Ui::csrf($csrf) ?>
      <button class="btn btn-outline-secondary" type="submit"><i class="fa-solid fa-rotate me-1" aria-hidden="true"></i>Refresh inventory</button></form>
    <?php endif; ?>
    <a class="btn btn-outline-secondary" href="/systems/<?= e($s['id']) ?>/discovery"><i class="fa-solid fa-magnifying-glass-chart me-1" aria-hidden="true"></i>Discovery</a>
    <?php if ($s['status'] === 'active'): ?>
    <form method="post" action="/systems/<?= e($s['id']) ?>/mode"><?= Ui::csrf($csrf) ?>
      <?php if ($s['mode'] === 'observe'): ?>
      <input type="hidden" name="mode" value="enforce"><button class="btn btn-outline-primary" type="submit" data-confirm="Take this system over? LinTune will enforce its configuration from the next manifest."><i class="fa-solid fa-hand me-1" aria-hidden="true"></i>Take over</button>
      <?php else: ?>
      <input type="hidden" name="mode" value="observe"><button class="btn btn-outline-secondary" type="submit"><i class="fa-solid fa-eye me-1" aria-hidden="true"></i>Observe only</button>
      <?php endif; ?>
    </form>
    <?php endif; ?>
    <button class="btn btn-outline-danger" type="button" data-bs-toggle="collapse" data-bs-target="#retire" aria-expanded="false" aria-controls="retire"><i class="fa-solid fa-box-archive me-1" aria-hidden="true"></i>Retire…</button>
  </div>
  <?php endif; ?>
</div>
<?php if ($canManage && $s['status'] !== 'retired'): ?>
<div class="collapse mb-4" id="retire"><div class="card border-danger"><div class="card-body">
  <p class="mb-2">Retiring a system revokes its certificates at once, so its agent can no longer reach LinTune, and removes it from its groups. It cannot be undone; the machine would have to be enrolled again.</p>
  <form class="row g-2 align-items-end" method="post" action="/systems/<?= e($s['id']) ?>/retire"><?= Ui::csrf($csrf) ?>
    <div class="col-auto"><label class="form-label" for="confirm">Type <strong>retire</strong> to confirm</label><input class="form-control" id="confirm" name="confirm" autocomplete="off" required pattern="retire"></div>
    <div class="col-auto"><button class="btn btn-danger" type="submit">Retire this system</button></div>
  </form>
</div></div></div>
<?php endif; ?>

<div class="row g-4">
  <div class="col-xl-6">
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-circle-info me-2" aria-hidden="true"></i>Summary</div>
      <div class="card-body"><dl class="row mb-0 lt-dl">
        <dt class="col-sm-4">Operating system</dt><dd class="col-sm-8"><?= e($s['os_pretty'] ?: '—') ?></dd>
        <dt class="col-sm-4">Kernel</dt><dd class="col-sm-8 font-monospace"><?= e($s['kernel'] ?: '—') ?></dd>
        <dt class="col-sm-4">Hardware</dt><dd class="col-sm-8"><?= e(trim($fv('vendor') . ' ' . $fv('product_name')) ?: '—') ?></dd>
        <dt class="col-sm-4">Serial</dt><dd class="col-sm-8 font-monospace"><?= e($s['product_serial'] ?: '—') ?></dd>
        <dt class="col-sm-4">Processor</dt><dd class="col-sm-8"><?= e($fv('cpu_model') ?: '—') ?><?= $fv('cpu_count') !== '' ? ' (' . e($fv('cpu_count')) . ' threads)' : '' ?></dd>
        <dt class="col-sm-4">Memory</dt><dd class="col-sm-8"><?= $fv('memory_kb') !== '' ? Ui::bytes((int) $fv('memory_kb')) : '—' ?></dd>
        <dt class="col-sm-4">Secure Boot</dt><dd class="col-sm-8"><?= e(['true' => 'Enabled', '1' => 'Enabled', '' => 'Unknown'][$fv('secure_boot')] ?? 'Disabled') ?></dd>
        <dt class="col-sm-4">Restart needed</dt><dd class="col-sm-8"><?= ($f['reboot_required'] ?? false) === true ? '<span class="badge text-bg-warning">Yes</span>' : 'No' ?></dd>
        <dt class="col-sm-4">Uptime</dt><dd class="col-sm-8"><?= $fv('uptime_seconds') !== '' ? e(intdiv((int) $fv('uptime_seconds'), 86400) . ' days, ' . gmdate('G \h i \m\i\n', (int) $fv('uptime_seconds') % 86400)) : '—' ?></dd>
        <dt class="col-sm-4">Class</dt><dd class="col-sm-8">
          <?php if ($canManage && $s['status'] !== 'retired'): ?>
          <form class="d-flex gap-2" method="post" action="/systems/<?= e($s['id']) ?>/class"><?= Ui::csrf($csrf) ?>
            <label class="visually-hidden" for="class">Class</label>
            <select class="form-select form-select-sm w-auto" id="class" name="class">
              <option value="workstation"<?= $s['class'] === 'workstation' ? ' selected' : '' ?>>Workstation</option>
              <option value="server"<?= $s['class'] === 'server' ? ' selected' : '' ?>>Server</option>
            </select><button class="btn btn-sm btn-outline-secondary" type="submit">Set</button></form>
          <?php else: ?><?= e(ucfirst($s['class'])) ?><?php endif; ?></dd>
        <dt class="col-sm-4">Enrolled</dt><dd class="col-sm-8"><?= Ui::utc($s['enrolled_at']) ?></dd>
        <dt class="col-sm-4">Last seen</dt><dd class="col-sm-8"><?= Ui::time($s['last_seen_at']) ?></dd>
        <dt class="col-sm-4">Last inventory</dt><dd class="col-sm-8"><?= Ui::time($s['last_inventory_at']) ?></dd>
        <dt class="col-sm-4">Agent</dt><dd class="col-sm-8 font-monospace"><?= e($s['agent_version'] ?: '—') ?></dd>
        <dt class="col-sm-4">Policy generation</dt><dd class="col-sm-8">desired <?= e($s['desired_generation']) ?>, reported <?= e($s['reported_generation']) ?>
          <?php if ($report): ?><span class="ms-1 badge <?= $report['status'] === 'applied' ? 'text-bg-success' : 'text-bg-danger' ?>"><?= e($report['status']) ?></span><?php endif; ?></dd>
      </dl></div>
    </div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-tags me-2" aria-hidden="true"></i>Labels and asset record</div>
      <div class="card-body">
        <?php if ($asset): ?>
        <p class="small mb-2"><i class="fa-solid fa-barcode me-1" aria-hidden="true"></i>Asset <a class="font-monospace" href="/asset-register"><?= e($asset['serial']) ?></a><?= $asset['primary_user'] !== '' ? ', primary user ' . e($asset['primary_user']) : '' ?><?= $asset['group_name'] ? ', role ' . e($asset['group_name']) : '' ?>.</p>
        <?php endif; ?>
        <div class="d-flex flex-wrap gap-2 mb-2">
        <?php if (!$labels): ?><span class="small text-body-secondary">No labels.</span><?php endif; ?>
        <?php foreach ($labels as $k => $v): ?>
          <form class="d-inline" method="post" action="/systems/<?= e($s['id']) ?>/labels"><?= Ui::csrf($csrf) ?>
            <input type="hidden" name="op" value="remove"><input type="hidden" name="key" value="<?= e($k) ?>">
            <span class="badge lt-badge text-bg-secondary font-monospace"><?= e($k) ?>=<?= e($v) ?>
            <?php if ($canManage): ?><button class="btn btn-link btn-sm p-0 ms-1 text-reset lt-label-x" type="submit" aria-label="Remove label <?= e($k) ?>"><i class="fa-solid fa-xmark" aria-hidden="true"></i></button><?php endif; ?></span>
          </form>
        <?php endforeach; ?>
        </div>
        <?php if ($canManage && $s['status'] !== 'retired'): ?>
        <form class="row g-2" method="post" action="/systems/<?= e($s['id']) ?>/labels"><?= Ui::csrf($csrf) ?>
          <input type="hidden" name="op" value="set">
          <div class="col-5"><label class="visually-hidden" for="lkey">Label</label><input class="form-control form-control-sm font-monospace" id="lkey" name="key" placeholder="role" required pattern="[a-z][a-z0-9_.\-]{0,62}"></div>
          <div class="col-5"><label class="visually-hidden" for="lval">Value</label><input class="form-control form-control-sm" id="lval" name="value" placeholder="web" required maxlength="200"></div>
          <div class="col-2"><button class="btn btn-sm btn-outline-primary w-100" type="submit">Set</button></div>
        </form>
        <?php endif; ?>
      </div>
    </div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-layer-group me-2" aria-hidden="true"></i>Groups</div>
      <ul class="list-group list-group-flush">
        <?php foreach ($memberOf as $g): ?>
        <li class="list-group-item d-flex justify-content-between align-items-center">
          <a href="/groups/<?= e($g['id']) ?>"><?= e($g['name']) ?></a>
          <?php if ($canGroups): ?>
          <form method="post" action="/systems/<?= e($s['id']) ?>/groups"><?= Ui::csrf($csrf) ?>
            <input type="hidden" name="op" value="remove"><input type="hidden" name="group_id" value="<?= e($g['id']) ?>">
            <button class="btn btn-sm btn-outline-secondary" type="submit" aria-label="Remove from <?= e($g['name']) ?>"><i class="fa-solid fa-xmark" aria-hidden="true"></i></button></form>
          <?php endif; ?>
        </li>
        <?php endforeach; ?>
        <li class="list-group-item small text-body-secondary">Also in the built-in groups for all systems and all <?= e($s['class']) ?>s.</li>
      </ul>
      <?php if ($canGroups && $available && $s['status'] !== 'retired'): ?>
      <div class="card-body border-top">
        <form class="d-flex gap-2" method="post" action="/systems/<?= e($s['id']) ?>/groups"><?= Ui::csrf($csrf) ?>
          <input type="hidden" name="op" value="add">
          <label class="visually-hidden" for="group_id">Group</label>
          <select class="form-select" id="group_id" name="group_id"><?php foreach ($available as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select>
          <button class="btn btn-outline-primary text-nowrap" type="submit">Add to group</button></form>
      </div>
      <?php endif; ?>
    </div>

    <div class="card mb-4"><div class="card-body d-flex justify-content-between align-items-center gap-2">
      <span><i class="fa-solid fa-cubes me-2" aria-hidden="true"></i>Applications, repositories and what each assignment asks of this system</span>
      <span class="d-flex gap-2"><a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/applications">Effective applications</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/apps">Application configuration</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/patching">Patching</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/vulnerabilities">Vulnerabilities</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/configuration">Configuration</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/disks">Disks</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/printers">Printers</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/sessions">Sign-ins</a>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/support">Remote support</a><?php if ($auth->can('recordings.view')): ?>
      <a class="btn btn-sm btn-outline-primary text-nowrap" href="/systems/<?= e($s['id']) ?>/recordings">Recordings</a><?php endif; ?></span>
    </div></div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-hammer me-2" aria-hidden="true"></i>Break-glass account</div><div class="card-body">
      <?php if ($breakglass === null): ?>
        <p class="small mb-0">No break-glass password has been deposited yet. The system makes one when its manifest first names an escrow key.</p>
      <?php else: ?>
        <p class="small">A password unique to this system, made on it and sealed to the escrow key, which only the signing service holds. Deposited <?= Ui::utc($breakglass['deposited_at']) ?> (rotation <?= e($breakglass['rotation']) ?>).<?= $s['breakglass_last_login'] ? ' <strong>Last used ' . Ui::utc($s['breakglass_last_login']) . '.</strong>' : ' Never used.' ?></p>
        <?php if ($auth->can('breakglass.request')): ?>
        <form method="post" action="/systems/<?= e($s['id']) ?>/breakglass"><?= Ui::csrf($csrf) ?>
          <label class="form-label small" for="bg-reason">Why it is needed</label>
          <div class="d-flex gap-2"><input class="form-control form-control-sm" id="bg-reason" name="reason" required minlength="10" maxlength="300" placeholder="For example: agent stopped and the console needs repair">
          <button class="btn btn-sm btn-outline-danger text-nowrap" type="submit">Ask for it</button></div>
          <div class="form-text">A second global administrator must approve. Every retrieval raises an alert, and the password is changed afterwards.</div>
        </form>
        <?php endif; ?>
      <?php endif; ?>
      <?php if ($retrievals !== []): ?>
      <ul class="list-unstyled small mt-3 mb-0"><?php foreach ($retrievals as $x): ?><li><a href="/breakglass/<?= e($x['id']) ?>"><?= Ui::utc($x['requested_at']) ?></a> · <?= e($x['requested_by_name']) ?> · <?= e($x['state']) ?></li><?php endforeach; ?></ul>
      <?php endif; ?>
    </div></div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-certificate me-2" aria-hidden="true"></i>Agent certificates</div>
      <div class="table-responsive"><table class="table table-sm mb-0">
        <thead><tr><th scope="col">Serial</th><th scope="col">Issued</th><th scope="col">Expires</th><th scope="col">State</th></tr></thead>
        <tbody><?php foreach ($certificates as $c): ?>
          <tr><td class="font-monospace small"><?= e(substr($c['serial'], 0, 16)) ?></td><td><?= Ui::utc($c['issued_at']) ?></td><td><?= Ui::utc($c['not_after']) ?></td>
          <td><?= $c['revoked_at'] !== null ? '<span class="badge text-bg-danger">Revoked</span>' : (strtotime($c['not_after'] . ' UTC') < time() ? '<span class="badge text-bg-secondary">Expired</span>' : '<span class="badge text-bg-success">Valid</span>') ?></td></tr>
        <?php endforeach; ?></tbody>
      </table></div>
    </div>
  </div>

  <div class="col-xl-6">
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-network-wired me-2" aria-hidden="true"></i>Network</div>
      <div class="card-body">
        <h2 class="h6">Interfaces</h2>
        <ul class="list-unstyled small font-monospace">
        <?php foreach ((array) ($f['interfaces'] ?? []) as $i): if (!is_array($i)) { continue; } ?>
          <li><?= e($i['name'] ?? '') ?> <?= ($i['up'] ?? false) ? '' : '(down)' ?> <?= e(implode(', ', array_filter((array) ($i['addresses'] ?? []), 'is_string'))) ?></li>
        <?php endforeach; ?>
        </ul>
        <h2 class="h6">Listening ports</h2>
        <p class="small font-monospace mb-0"><?php
          $ports = [];
          foreach ((array) ($f['listening_ports'] ?? []) as $p) {
              if (is_array($p)) { $ports[] = ($p['port'] ?? '?') . '/' . ($p['protocol'] ?? '') . (($p['scope'] ?? '') === 'loopback' ? ' (local)' : ''); }
          }
          echo $ports ? e(implode('  ', array_unique($ports))) : '—';
        ?></p>
      </div>
    </div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-users me-2" aria-hidden="true"></i>Local accounts with a login shell</div>
      <div class="card-body small font-monospace"><?php
        $acc = [];
        foreach ((array) ($f['local_accounts'] ?? []) as $a) {
            if (is_array($a) && !preg_match('#/(nologin|false)$#', (string) ($a['shell'] ?? ''))) { $acc[] = ($a['name'] ?? '?') . ' (' . ($a['uid'] ?? '?') . ')'; }
        }
        echo $acc ? e(implode(', ', $acc)) : '—';
      ?></div>
    </div>

    <div class="card mb-4"><div class="card-header d-flex justify-content-between"><span><i class="fa-solid fa-box me-2" aria-hidden="true"></i>Installed packages</span><span class="badge text-bg-secondary"><?= e($package_count) ?></span></div>
      <div class="card-body">
        <form class="d-flex gap-2 mb-2" method="get" action="/systems/<?= e($s['id']) ?>" role="search">
          <label class="visually-hidden" for="pkg">Find a package</label>
          <input class="form-control form-control-sm" id="pkg" name="pkg" value="<?= e($pkgq) ?>" placeholder="Find a package">
          <button class="btn btn-sm btn-outline-secondary" type="submit">Find</button></form>
        <div class="lt-scroll"><table class="table table-sm small mb-0">
          <thead><tr><th scope="col">Package</th><th scope="col">Version</th><th scope="col">Arch</th><th scope="col">From</th></tr></thead>
          <tbody><?php foreach (array_slice($packages, 0, 500) as $p): ?><tr><td class="font-monospace"><?= e($p['name']) ?></td><td class="font-monospace"><?= e($p['version']) ?></td><td><?= e($p['arch']) ?></td><td><?= \LinTune\Console\Ui::component($p['component'] ?? null) ?></td></tr><?php endforeach; ?></tbody>
        </table></div>
        <?php if (count($packages) > 500): ?><p class="small text-body-secondary mt-2 mb-0">Showing the first 500. Narrow the search to see others.</p><?php endif; ?>
      </div>
    </div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-scroll me-2" aria-hidden="true"></i>History</div>
      <ul class="list-group list-group-flush">
      <?php foreach ($audit as $r): ?>
        <li class="list-group-item small d-flex justify-content-between gap-2"><span><?= Ui::action($r['action']) ?> <?= e($r['actor_name']) ?></span><span class="text-nowrap"><?= Ui::utc($r['at']) ?></span></li>
      <?php endforeach; ?>
      </ul>
    </div>
  </div>
</div>
