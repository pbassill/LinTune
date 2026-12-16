<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-1"><i class="fa-solid fa-video me-2" aria-hidden="true"></i>Session recording</h1>
<p class="lt-lede">On the system groups chosen here, everything done through sudo is sent to LinTune's recorder as it happens: the output of every command, and the keystrokes too where chosen. The record leaves each system as it is made, so that nobody on the system, root included, can alter what has been sent. Recordings are kept for <?= (int) $retention ?> days. Viewing or downloading one is recorded in the audit log.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if ($recorder === null): ?><div class="alert alert-warning" role="status">The recorder is not configured: set <span class="font-monospace">recorder</span> in common.php to the name and port systems reach it at. Until then, no system is asked to record.</div><?php endif; ?>
<div class="row g-4 mb-4">
  <div class="<?= $canManage ? 'col-xl-8' : 'col-12' ?>">
    <h2 class="h5">Groups recorded</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Group</th><th scope="col">Systems</th><th scope="col">What is recorded</th><th scope="col">If the recorder cannot be reached</th><th scope="col">Since</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($groups as $g): ?>
        <tr><td><a href="/groups/<?= e($g['system_group_id']) ?>"><?= e($g['name']) ?></a></td>
        <td class="small"><?= (int) $g['systems'] ?></td>
        <td class="small"><?= (int) $g['record_input'] === 1 ? 'Output and keystrokes' : 'Output' ?></td>
        <td class="small"><?= (int) $g['strict'] === 1 ? 'Privilege is refused' : 'Commands run unrecorded' ?></td>
        <td class="small"><?= Ui::utc($g['created_at']) ?><div class="text-body-secondary">by <?= e($g['created_by_name']) ?></div></td>
        <td><?php if ($canManage): ?><form method="post" action="/recordings/groups/<?= e($g['system_group_id']) ?>/stop" class="d-flex flex-wrap gap-2" autocomplete="off"><?= Ui::csrf($csrf) ?><?= Ui::stepUp('code-stop-' . substr(md5($g['system_group_id']), 0, 8)) ?><button class="btn btn-sm btn-outline-danger" type="submit">Stop recording</button></form><?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($groups === []): ?><tr><td colspan="6" class="text-body-secondary">No group is recorded.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <?php if ($canManage): ?>
  <div class="col-xl-4">
    <form method="post" action="/recordings/groups" class="card" autocomplete="off"><div class="card-header">Record a group</div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <div class="mb-2"><label class="form-label" for="group">System group</label><select class="form-select" id="group" name="group" required>
        <option value="">Choose a group</option>
        <?php foreach ($allGroups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?>
      </select><div class="form-text">Choosing a group already recorded changes how it is recorded.</div></div>
      <div class="form-check mb-2"><input class="form-check-input" type="checkbox" id="input" name="input" value="1"><label class="form-check-label" for="input">Record keystrokes as well as output</label>
        <div class="form-text">The recorder leaves out what is typed at a password prompt; anything else typed is recorded.</div></div>
      <fieldset class="mb-3"><legend class="form-label fs-6">If the recorder cannot be reached</legend>
        <div class="form-check"><input class="form-check-input" type="radio" name="strict" id="strict-1" value="1" checked><label class="form-check-label" for="strict-1">Refuse privilege until it can</label></div>
        <div class="form-check"><input class="form-check-input" type="radio" name="strict" id="strict-0" value="0"><label class="form-check-label" for="strict-0">Let commands run unrecorded</label></div>
        <div class="form-text">The break-glass account does not use sudo, and stays available either way.</div>
      </fieldset>
      <div class="d-flex flex-wrap gap-2"><?= Ui::stepUp('code-rec') ?><button class="btn btn-primary" type="submit">Record the group</button></div>
    </div></form>
  </div>
  <?php endif; ?>
</div>
<?php if ($canView): ?>
<h2 class="h5">Recordings <span class="text-body-secondary fs-6">(<?= (int) $total ?>)</span></h2>
<?php $showSystem = true; require __DIR__ . '/_recording_rows.php'; ?>
<?php if ($total > $pageNo * 100): ?><a class="btn btn-sm btn-outline-secondary" href="/recordings?page=<?= $pageNo + 1 ?>">Older recordings</a><?php endif; ?>
<?php else: ?>
<p class="text-body-secondary">Recordings are shown to global administrators and auditors.</p>
<?php endif; ?>
