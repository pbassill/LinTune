<?php use LinTune\Console\Ui; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/applications">Applications</a></li><li class="breadcrumb-item active" aria-current="page">Repositories</li></ol></nav>
<h1 class="h3 mb-1">Repositories</h1>
<p class="lt-lede">Places systems may take software from besides the Ubuntu archive, each with a signing key trusted for that repository alone. A system is given a repository only while an application it receives comes from it. The signing service signs only repositories whose keys its operator has named, so a new repository needs its key added there too.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if ($allow === null): ?><div class="alert alert-info small" role="status">The worker has not yet reported the signing service’s list of repository keys.</div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">Repository</th><th scope="col">Suites and components</th><th scope="col">Signing key</th><th scope="col">Priority</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($repos as $r): ?>
        <tr><td><strong><?= e($r['name']) ?></strong><div class="small font-monospace"><?= e($r['uri']) ?></div><?= $r['description'] !== '' ? '<div class="small text-body-secondary">' . e($r['description']) . '</div>' : '' ?></td>
        <td class="small font-monospace"><?= e($r['suites']) ?><?= $r['components'] !== '' ? ' · ' . e($r['components']) : '' ?></td>
        <td class="small"><?php foreach (explode(' ', $r['fingerprints']) as $fp): $ok = $allow !== null && in_array($fp, $allow['repository_keys'], true); ?>
          <div class="font-monospace text-break"><?= e(implode(' ', str_split($fp, 4))) ?></div>
          <?= $allow === null ? '' : ($ok ? '<span class="badge text-bg-success">Named by the signing service</span>' : '<span class="badge text-bg-warning">Not yet named by the signing service</span>') ?>
        <?php endforeach; ?></td>
        <td><?= e($r['priority']) ?></td>
        <td class="text-end"><?php if ($auth->can('apps.manage')): ?><form method="post" action="/repositories/<?= e($r['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit"<?= (int) $r['apps'] > 0 ? ' disabled title="Applications come from it"' : '' ?> data-confirm="Remove this repository?">Remove</button></form><?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($repos === []): ?><tr><td colspan="5" class="text-body-secondary">None yet: systems take software from the Ubuntu archive and the Snap Store only.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <?php if ($auth->can('apps.manage')): ?>
    <div class="card"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>Add a repository</div><div class="card-body">
      <form method="post" action="/repositories"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control font-monospace" id="name" name="name" required maxlength="41" pattern="[a-z0-9][a-z0-9-]*" placeholder="wazuh"></div>
        <div class="mb-2"><label class="form-label" for="uri">Address</label><input class="form-control font-monospace" id="uri" name="uri" required maxlength="300" placeholder="https://packages.wazuh.com/4.x/apt/"></div>
        <div class="row g-2 mb-2">
          <div class="col-6"><label class="form-label" for="suites">Suites</label><input class="form-control font-monospace" id="suites" name="suites" required placeholder="stable"></div>
          <div class="col-6"><label class="form-label" for="components">Components</label><input class="form-control font-monospace" id="components" name="components" placeholder="main"></div>
        </div>
        <div class="row g-2 mb-2">
          <div class="col-6"><label class="form-label" for="architectures">Architectures</label><input class="form-control font-monospace" id="architectures" name="architectures" placeholder="amd64"></div>
          <div class="col-6"><label class="form-label" for="priority">Priority</label><input class="form-control" id="priority" name="priority" type="number" min="1" max="990" value="500"></div>
        </div>
        <div class="mb-2"><label class="form-label" for="key">Public signing key, armoured</label><textarea class="form-control font-monospace small" id="key" name="key" rows="5" required placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea>
          <div class="form-text">Check its fingerprint against the one the publisher gives, by a separate route.</div></div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" maxlength="300"></div>
        <button class="btn btn-primary" type="submit">Add the repository</button>
      </form>
    </div></div>
    <?php endif; ?>
  </div>
</div>
