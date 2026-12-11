<?php use LinTune\Console\Ui; $canManage = $auth->can('tokens.manage'); ?>
<h1 class="h3 mb-3">Enrolment</h1>
<p class="lt-lede">A system joins LinTune when its agent presents an enrolment token. The token carries the server's address and the fingerprint of the LinTune root key, so the agent can check that it is talking to your LinTune before it sends anything. Each token is shown once when created and only its hash is kept.</p>

<?php if ($created !== null): ?>
<div class="card border-success mb-4"><div class="card-body">
  <h2 class="h5"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>New token</h2>
  <p>Copy it now; it will not be shown again. On a freshly built Ubuntu machine with the agent package installed, run:</p>
  <pre class="lt-code user-select-all mb-2">sudo lintune-agent enrol --token '<?= e($created) ?>'</pre>
  <button class="btn btn-sm btn-outline-secondary" type="button" data-copy="<?= e($created) ?>"><i class="fa-solid fa-copy me-1" aria-hidden="true"></i>Copy token</button>
</div></div>
<?php endif; ?>

<?php if ($canManage): ?>
<div class="card mb-4"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>Create a token</div><div class="card-body">
  <form class="row g-3" method="post" action="/tokens"><?= Ui::csrf($csrf) ?>
    <div class="col-md-4"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" required maxlength="120" placeholder="e.g. Duxford workstation builds"></div>
    <div class="col-md-3"><label class="form-label" for="group_id">Place systems in</label>
      <select class="form-select" id="group_id" name="group_id"><option value="">No group</option><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-2"><label class="form-label" for="max_uses">Uses</label><input class="form-control" id="max_uses" name="max_uses" type="number" min="1" max="10000" value="1" required></div>
    <div class="col-md-3"><label class="form-label" for="hours">Valid for</label>
      <select class="form-select" id="hours" name="hours"><?php foreach ([1 => '1 hour', 24 => '24 hours', 168 => '7 days', 720 => '30 days', 2160 => '90 days'] as $h => $l): ?><option value="<?= e($h) ?>"<?= $h === 24 ? ' selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?></select></div>
    <div class="col-12"><div class="form-check">
      <input class="form-check-input" type="checkbox" id="mode" name="mode" value="observe">
      <label class="form-check-label" for="mode">Adopt existing systems in observe mode. Their agents report what they find and change nothing until you take them over.</label>
    </div></div>
    <div class="col-12"><div class="form-check">
      <input class="form-check-input" type="checkbox" id="pre_approved" name="pre_approved" value="1">
      <label class="form-check-label" for="pre_approved">Approve systems automatically. Leave this clear unless the token is used only inside a controlled build process; otherwise each system waits for an administrator to approve it.</label>
    </div></div>
    <div class="col-12"><button class="btn btn-primary" type="submit">Create token</button></div>
  </form>
</div></div>
<?php endif; ?>

<div class="table-responsive">
<table class="table align-middle">
  <thead><tr><th scope="col">Name</th><th scope="col">Group</th><th scope="col">Used</th><th scope="col">Approval</th><th scope="col">Expires</th><th scope="col">Created by</th><th scope="col"></th></tr></thead>
  <tbody>
  <?php if (!$tokens): ?><tr><td colspan="7" class="text-body-secondary">No tokens yet.</td></tr><?php endif; ?>
  <?php foreach ($tokens as $t):
      $dead = $t['revoked_at'] !== null || strtotime($t['expires_at'] . ' UTC') < time() || (int) $t['uses'] >= (int) $t['max_uses']; ?>
    <tr class="<?= $dead ? 'text-body-secondary' : '' ?>">
      <td><?= e($t['name']) ?><?php if ($t['purpose'] === 'build'): ?> <span class="badge text-bg-info">Build</span><?php endif; ?><?php if ($t['mode'] === 'observe'): ?> <span class="badge text-bg-secondary">Observe</span><?php endif; ?><?php if ($t['revoked_at'] !== null): ?> <span class="badge text-bg-danger">Revoked</span><?php elseif ($dead): ?> <span class="badge text-bg-secondary">Spent or expired</span><?php endif; ?></td>
      <td><?= e($t['group_name'] ?? '—') ?></td>
      <td><?= e($t['uses']) ?> of <?= e($t['max_uses']) ?></td>
      <td><?= (int) $t['pre_approved'] === 1 ? '<span class="badge text-bg-warning">Automatic</span>' : 'Manual' ?></td>
      <td><?= Ui::utc($t['expires_at']) ?></td>
      <td><?= e($t['creator'] ?? '—') ?></td>
      <td><?php if ($canManage && !$dead): ?><form method="post" action="/tokens/<?= e($t['id']) ?>/revoke"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit">Revoke</button></form><?php endif; ?></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table>
</div>
