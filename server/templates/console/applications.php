<?php use LinTune\Console\Ui; use LinTune\Domain\Applications; ?>
<h1 class="h3 mb-1">Applications</h1>
<p class="lt-lede">The catalogue says what each application is and where it comes from; an assignment gives it to one system, a group or every system, as required, available for people to install themselves, or prohibited. Packages are installed by each system’s own package manager, from the Ubuntu archive or a repository LinTune configures.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">Application</th><th scope="col">Package</th><th scope="col">Source</th><th scope="col">Assignments</th></tr></thead>
      <tbody>
      <?php foreach ($apps as $a): ?>
        <tr><td><a href="/applications/<?= e($a['id']) ?>"><?= e($a['name']) ?></a><?= $a['publisher'] !== '' ? '<div class="small text-body-secondary">' . e($a['publisher']) . '</div>' : '' ?></td>
        <td><span class="font-monospace"><?= e($a['package']) ?></span> <span class="badge text-bg-light"><?= e($a['kind'] === 'deb' ? 'deb' : 'snap') ?></span>
          <?= $a['version'] !== '' ? '<div class="small">version ' . e($a['version']) . ((int) $a['hold'] ? ', held' : '') . '</div>' : ((int) $a['hold'] ? '<div class="small">held</div>' : '') ?>
          <?= $a['channel'] !== '' ? '<div class="small">' . e($a['channel']) . ((int) $a['classic'] ? ', classic' : '') . '</div>' : '' ?></td>
        <td><?= $a['kind'] === 'snap' ? 'Snap Store' : ($a['repository_name'] ? '<a href="/repositories">' . e($a['repository_name']) . '</a>' : 'Ubuntu archive') ?></td>
        <td><?= e($a['assignments']) ?></td></tr>
      <?php endforeach; ?>
      <?php if ($apps === []): ?><tr><td colspan="4" class="text-body-secondary">The catalogue is empty. Add an application to begin.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <?php if ($auth->can('apps.manage')): ?>
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>Add an application</div><div class="card-body">
      <form method="post" action="/applications"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" required maxlength="100" placeholder="LibreOffice Writer"></div>
        <div class="row g-2 mb-2">
          <div class="col-5"><label class="form-label" for="kind">Kind</label><select class="form-select" id="kind" name="kind"><?php foreach (Applications::KINDS as $k => $v): ?><option value="<?= e($k) ?>"><?= e($v) ?></option><?php endforeach; ?></select></div>
          <div class="col-7"><label class="form-label" for="package">Package or snap name</label><input class="form-control font-monospace" id="package" name="package" required maxlength="100" placeholder="libreoffice-writer"></div>
        </div>
        <div class="mb-2"><label class="form-label" for="publisher">Publisher</label><input class="form-control" id="publisher" name="publisher" maxlength="100"></div>
        <div class="mb-2"><label class="form-label" for="repository_id">Repository, for a package</label><select class="form-select" id="repository_id" name="repository_id"><option value="">The Ubuntu archive</option><?php foreach ($repos as $r): ?><option value="<?= e($r['id']) ?>"><?= e($r['name']) ?></option><?php endforeach; ?></select></div>
        <div class="row g-2 mb-2">
          <div class="col-6"><label class="form-label" for="version">Version, to pin</label><input class="form-control font-monospace" id="version" name="version" maxlength="100" placeholder="any"></div>
          <div class="col-6"><label class="form-label" for="channel">Channel, for a snap</label><input class="form-control font-monospace" id="channel" name="channel" maxlength="100" placeholder="latest/stable"></div>
        </div>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="hold" value="1" id="hold"><label class="form-check-label" for="hold">Hold the package at its installed version</label></div>
        <div class="form-check mb-2"><input class="form-check-input" type="checkbox" name="classic" value="1" id="classic"><label class="form-check-label" for="classic">Classic confinement, for a snap</label></div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><textarea class="form-control" id="description" name="description" rows="2" maxlength="500"></textarea></div>
        <button class="btn btn-primary" type="submit">Add to the catalogue</button>
      </form>
    </div></div>
    <?php endif; ?>
    <div class="card"><div class="card-header"><i class="fa-solid fa-shield-halved me-2" aria-hidden="true"></i>Component policy</div><div class="card-body">
      <p class="small">Without a subscription, Canonical maintains the packages in main for free; universe is maintained by the community. A strict policy installs from main and restricted only, with the exceptions named, and from repositories LinTune configures.</p>
      <?php $total = array_sum(array_column($components, 'n')); ?>
      <?php if ($total > 0): ?><ul class="list-unstyled small mb-3"><?php foreach ($components as $c => $row): ?><li><?= Ui::component($c === 'unknown' ? null : $c) ?> <?= e($row['n']) ?> installed, on <?= e($row['systems']) ?> system<?= (int) $row['systems'] === 1 ? '' : 's' ?></li><?php endforeach; ?></ul><?php endif; ?>
      <?php if ($auth->can('apps.manage')): ?>
      <form method="post" action="/applications/policy"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="mode">Policy</label><select class="form-select" id="mode" name="mode"><option value="open"<?= $policy['mode'] === 'open' ? ' selected' : '' ?>>Open: any component</option><option value="strict"<?= $policy['mode'] === 'strict' ? ' selected' : '' ?>>Strict: main and restricted only</option></select></div>
        <div class="mb-2"><label class="form-label" for="exceptions">Exceptions approved by name</label><textarea class="form-control font-monospace" id="exceptions" name="exceptions" rows="3" placeholder="libpam-u2f nextcloud-desktop"><?= e(implode(' ', $policy['exceptions'])) ?></textarea></div>
        <button class="btn btn-outline-primary" type="submit">Save the policy</button>
      </form>
      <?php else: ?><p class="small mb-0">The policy is <?= e($policy['mode']) ?>.</p><?php endif; ?>
    </div></div>
  </div>
</div>
