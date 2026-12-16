<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-1"><i class="fa-solid fa-user-gear me-2" aria-hidden="true"></i>Sign-in, mail and shares</h1>
<p class="lt-lede">What people find set up when they sign in to a workstation. A session profile names your mail service, from which each person's account in Thunderbird is made with their own address and name from the directory, and the network shares offered to them, which they reach with their own credentials, kept in their own keyring. A profile can also hold login and logout scripts, which run as the person once another administrator has approved them. Apply a profile to every workstation or to system groups.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="<?= $mayEdit ? 'col-xl-8' : 'col-12' ?>">
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Profile</th><th scope="col">Mail</th><th scope="col">Shares</th><th scope="col">Scripts</th><th scope="col">Applies</th></tr></thead>
      <tbody>
      <?php foreach ($profiles as $p): ?>
        <tr><td><a href="/session-profiles/<?= e($p['id']) ?>"><?= e($p['name']) ?></a><?php if ($p['description'] !== ''): ?><div class="small text-body-secondary"><?= e($p['description']) ?></div><?php endif; ?></td>
        <td class="small"><?= $p['imap_host'] !== null ? e($p['imap_host']) : '<span class="text-body-secondary">none</span>' ?></td>
        <td class="small"><?= count($p['shares']) ?></td>
        <td class="small"><?= (int) $p['scripts'] ?><?= (int) $p['pending'] > 0 ? ' <span class="badge text-bg-warning">' . (int) $p['pending'] . ' awaiting approval</span>' : '' ?></td>
        <td class="small"><?= (int) $p['assigned'] === 0 ? '<span class="text-body-secondary">nowhere yet</span>' : (int) $p['assigned'] . ' ' . ((int) $p['assigned'] === 1 ? 'place' : 'places') ?></td></tr>
      <?php endforeach; ?>
      <?php if ($profiles === []): ?><tr><td colspan="5" class="text-body-secondary">No session profiles yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
    <div class="card mb-4"><div class="card-body d-flex flex-wrap align-items-center gap-3">
      <div class="flex-grow-1"><strong>Login and logout scripts are <?= $scriptsOn ? 'on' : 'off' ?>.</strong>
        <div class="small text-body-secondary"><?= $scriptsOn ? 'Approved revisions are sent to workstations and run as each person signing in or out.' : 'No script is sent to any workstation, whatever is approved. Switching scripts on is for global administrators.' ?></div></div>
      <?php if ($mayApprove): ?>
      <form method="post" action="/session-scripts-switch" class="d-flex flex-wrap gap-2" autocomplete="off"><?= Ui::csrf($csrf) ?><input type="hidden" name="on" value="<?= $scriptsOn ? '0' : '1' ?>">
        <?= Ui::stepUp('code-scripts') ?><button class="btn btn-sm <?= $scriptsOn ? 'btn-outline-danger' : 'btn-outline-primary' ?>" type="submit"><?= $scriptsOn ? 'Switch scripts off' : 'Switch scripts on' ?></button></form>
      <?php endif; ?>
    </div></div>
    <h2 class="h5">Recent sign-ins</h2>
    <?php $showSystem = true; require __DIR__ . '/_session_runs.php'; ?>
  </div>
  <?php if ($mayEdit): ?>
  <div class="col-xl-4">
    <form method="post" action="/session-profiles" class="card" autocomplete="off"><div class="card-header">Add a session profile</div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" maxlength="80" required value="<?= e((string) ($old['name'] ?? '')) ?>"></div>
      <div class="mb-3"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" maxlength="300" value="<?= e((string) ($old['description'] ?? '')) ?>"></div>
      <p class="small text-body-secondary">Add the mail service and shares once it is made.</p>
      <button class="btn btn-primary" type="submit">Add the profile</button>
    </div></form>
  </div>
  <?php endif; ?>
</div>
