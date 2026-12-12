<?php use LinTune\Console\Ui; ?>
<ul class="nav nav-tabs mb-3"><li class="nav-item"><a class="nav-link" href="/user-groups">User groups and grants</a></li><li class="nav-item"><a class="nav-link active" aria-current="page" href="/sudo-roles">Sudo roles</a></li></ul>
<h1 class="h3 mb-1">Sudo roles</h1>
<p class="lt-lede">A sudo role is a list of commands that the sysadmin group may run as root, wherever a grant gives it the role. sudo always asks for the administrative account’s own password, logs what is typed, and forgets the password after five minutes; LinTune never writes NOPASSWD.</p>
<div class="row g-4">
  <div class="col-xl-8">
    <?php foreach ($roles as $r): ?>
    <div class="card mb-3"><div class="card-body">
      <div class="d-flex justify-content-between align-items-start gap-2">
        <div><h2 class="h5 font-monospace mb-1"><?= e($r['name']) ?></h2><p class="small text-body-secondary mb-2"><?= e($r['description']) ?> Used by <?= e($r['grant_count']) ?> grant<?= (int) $r['grant_count'] === 1 ? '' : 's' ?>.</p></div>
        <?php if ($auth->can('access.manage')): ?><form method="post" action="/sudo-roles/<?= e($r['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete this role and every grant that uses it?">Delete</button></form><?php endif; ?>
      </div>
      <pre class="small border rounded p-2 mb-0"><?= e(implode("\n", $r['command_list'])) ?></pre>
    </div></div>
    <?php endforeach; ?>
    <?php if ($roles === []): ?><p class="text-body-secondary">No sudo roles yet. Until sysadmin is granted one on a system, LinTune leaves root and SSH on that system as it found them.</p><?php endif; ?>
  </div>
  <?php if ($auth->can('access.manage')): ?>
  <div class="col-xl-4">
    <div class="card"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>New sudo role</div><div class="card-body">
      <form method="post" action="/sudo-roles"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control font-monospace" id="name" name="name" required maxlength="40" placeholder="web-operators"></div>
        <div class="mb-2"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" maxlength="500"></div>
        <div class="mb-3"><label class="form-label" for="commands">Commands, one per line</label><textarea class="form-control font-monospace small" id="commands" name="commands" rows="5" required placeholder="/usr/bin/systemctl restart apache2&#10;/usr/bin/journalctl"></textarea><div class="form-text">Full paths, or ALL for every command.</div></div>
        <button class="btn btn-primary" type="submit">Create role</button>
      </form>
    </div></div>
  </div>
  <?php endif; ?>
</div>
