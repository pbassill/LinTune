<?php use LinTune\Console\Ui;
$scope = fn(array $a) => match ($a['target_type']) { 'tenant' => 'every system', 'group' => 'group ' . ($a['target_name'] ?? '?'), default => 'system ' . ($a['target_name'] ?? '?') }; ?>
<h1 class="h3 mb-1">Configuration</h1>
<p class="lt-lede">Operating system settings are set through profiles built from the <a href="/configuration/catalogue">settings catalogue</a>. LinTune writes each setting as a drop-in file or a delimited block and leaves the distribution's own files as shipped. A setting is checked with the subsystem's own validator before it takes effect and reversed if it fails; a change to the firewall, the SSH server or name resolution is kept only once the system checks in afterwards. Assign a profile in audit mode first: agents then report what they would change and change nothing. For Cyber Essentials and the two hardening levels, use the <a href="/configuration/standards">standard configurations</a>, which are supplied ready to assign.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Profile</th><th scope="col">Settings</th><th scope="col">Revision</th><th scope="col">Assigned</th><th scope="col">Changed</th></tr></thead>
      <tbody>
      <?php foreach ($profiles as $p): ?>
        <tr><td><a href="/configuration/profiles/<?= e($p['id']) ?>"><?= e($p['name']) ?></a><?= $p['description'] !== '' ? '<div class="small text-body-secondary">' . e($p['description']) . '</div>' : '' ?></td>
        <td><?= count($p['settings']) ?></td><td><?= e($p['revision']) ?></td><td><?= e($p['assignments']) ?></td><td class="small"><?= Ui::time($p['updated_at']) ?></td></tr>
      <?php endforeach; ?>
      <?php if ($profiles === []): ?><tr><td colspan="5" class="text-body-secondary">No profiles yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
    <h2 class="h5 mt-4">Assignments</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Profile</th><th scope="col">Assigned to</th><th scope="col">Mode</th></tr></thead>
      <tbody>
      <?php foreach ($assignments as $a): ?>
        <tr><td><a href="/configuration/profiles/<?= e($a['profile_id']) ?>"><?= e($a['profile_name']) ?></a></td><td><?= e($scope($a)) ?></td>
        <td><span class="badge <?= $a['mode'] === 'enforce' ? 'text-bg-primary' : 'text-bg-secondary' ?>"><?= e($a['mode']) ?></span></td></tr>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><tr><td colspan="3" class="text-body-secondary">No profile is assigned yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <?php if ($auth->can('config.manage')): ?>
    <div class="card"><div class="card-header">New profile</div><div class="card-body">
      <form method="post" action="/configuration/profiles"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" required maxlength="80"></div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><textarea class="form-control" id="description" name="description" rows="2" maxlength="500"></textarea></div>
        <button class="btn btn-primary" type="submit">Create</button>
      </form>
    </div></div>
    <?php endif; ?>
  </div>
</div>
