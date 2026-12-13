<?php use LinTune\Console\Ui; use LinTune\Domain\AppConfig; $can = $auth->can('config.manage');
$byApp = [];
foreach ($profiles as $p) {
    $byApp[$p['app']][] = $p;
} ?>
<h1 class="h3 mb-1">Application configuration</h1>
<p class="lt-lede">A profile sets the configuration of one application: keys in its configuration file, leaving the rest of the file as it is; whole files; and files made from templates, which take their values from <a href="/variables">variables and secrets</a> and from each system's facts. LinTune checks every change with the application's own check and reloads it once, and puts everything back if either fails. What each application allows is fixed in its definition, below, and not in a profile.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <h2 class="h5">Profiles</h2>
    <?php if ($profiles === []): ?><p class="text-body-secondary">No profiles yet. Create one for an application on the right.</p><?php endif; ?>
    <?php foreach ($byApp as $app => $list): $def = $definitions[$app] ?? null; ?>
    <div class="card mb-3"><div class="card-header"><?= e($def['title'] ?? $app) ?></div><ul class="list-group list-group-flush">
      <?php foreach ($list as $p): ?>
      <li class="list-group-item d-flex justify-content-between align-items-center gap-2"><span><a href="/app-config/<?= e($p['id']) ?>"><?= e($p['name']) ?></a>
        <span class="small text-body-secondary">revision <?= e($p['revision']) ?>, <?= count($p['items']) ?> <?= count($p['items']) === 1 ? 'item' : 'items' ?></span></span>
        <span class="small text-body-secondary">assigned <?= e($p['assignments']) ?> <?= (int) $p['assignments'] === 1 ? 'time' : 'times' ?></span></li>
      <?php endforeach; ?>
    </ul></div>
    <?php endforeach; ?>

    <h2 class="h5 mt-4">Systems</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">System</th><th scope="col">Applications as configured</th><th scope="col">Different</th><th scope="col">Failed</th><th scope="col">Not installed</th></tr></thead>
      <tbody>
      <?php foreach ($estate as $s): $old = !AppConfig::agentSupports($s['agent_version']); ?>
        <tr><td><a href="/systems/<?= e($s['id']) ?>/apps"><?= e($s['hostname'] ?: $s['id']) ?></a> <?= Ui::classIcon($s['class']) ?></td>
        <?php if ($old): ?><td colspan="4" class="small text-body-secondary">agent before <?= e(AppConfig::AGENT_MIN) ?></td>
        <?php elseif ($s['apps_reported_at'] === null): ?><td colspan="4" class="small text-body-secondary">nothing reported yet</td>
        <?php else: ?><td><?= e((int) $s['compliant'] + (int) $s['changed']) ?></td>
        <td><?= (int) $s['different'] > 0 ? '<span class="badge text-bg-warning">' . e($s['different']) . '</span>' : '' ?></td>
        <td><?= (int) $s['failed'] > 0 ? '<span class="badge text-bg-danger">' . e($s['failed']) . '</span>' : '' ?></td>
        <td class="small text-body-secondary"><?= (int) $s['not_installed'] > 0 ? e($s['not_installed']) : '' ?></td><?php endif; ?></tr>
      <?php endforeach; ?>
      <?php if ($estate === []): ?><tr><td colspan="5" class="text-body-secondary">No active systems.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <?php if ($can): ?>
    <div class="card mb-3"><div class="card-header">New profile</div><div class="card-body">
      <form method="post" action="/app-config"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="app">Application</label><select class="form-select" id="app" name="app">
          <?php foreach ($definitions as $id => $d): ?><option value="<?= e($id) ?>"><?= e($d['title']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" maxlength="80" required></div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" maxlength="500"></div>
        <button class="btn btn-primary" type="submit">Create</button>
      </form>
    </div></div>
    <?php endif; ?>
    <h2 class="h5">Applications LinTune defines</h2>
    <?php foreach ($definitions as $id => $d): ?>
    <details class="card mb-2"><summary class="card-header"><?= e($d['title']) ?></summary><div class="card-body small">
      <p><?= e($d['description']) ?></p>
      <?php if (!empty($d['check'])): ?><p class="mb-2">Checked with <span class="font-monospace"><?= e(implode(' ', $d['check'])) ?></span>.</p><?php endif; ?>
      <ul class="mb-0 ps-3"><?php foreach ($d['targets'] as $t): ?><li><strong><?= e($t['title']) ?></strong>: <span class="font-monospace"><?= e(AppConfig::describeTarget($t)) ?></span></li><?php endforeach; ?></ul>
    </div></details>
    <?php endforeach; ?>
  </div>
</div>
