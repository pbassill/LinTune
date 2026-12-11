<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-3">Builds</h1>
<p class="lt-lede">Every machine is built from stock Ubuntu media. Choose what to build, and LinTune gives you an autoinstall file. Save it as <code>user-data</code>, beside an empty file called <code>meta-data</code>, on a small second USB stick whose filesystem is labelled <code>CIDATA</code>, and boot from unmodified Ubuntu media with both attached; or serve it to a network install. The installer runs without questions, installs the LinTune agent from LinTune's signed repository after checking the server against your root key, and the machine enrols itself at first boot, landing in the role you choose here or the one its asset record names.</p>

<div class="row g-4">
<div class="col-xl-5">
<div class="card"><div class="card-header"><i class="fa-solid fa-compact-disc me-2" aria-hidden="true"></i>Create a build file</div><div class="card-body">
  <form method="post" action="/builds"><?= Ui::csrf($csrf) ?>
    <div class="mb-3"><label class="form-label" for="target">What to build</label>
      <select class="form-select" id="target" name="target"><?php foreach ($targets as $k => $t): ?><option value="<?= e($k) ?>"><?= e($t['label']) ?></option><?php endforeach; ?></select></div>
    <div class="mb-3"><label class="form-label" for="group_id">Role</label>
      <select class="form-select" id="group_id" name="group_id"><option value="">From each machine's asset record, or assign later</option><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
    <div class="row g-3 mb-3">
      <div class="col-sm-4"><label class="form-label" for="machines">Machines</label><input class="form-control" id="machines" name="machines" type="number" min="1" max="500" value="1" required></div>
      <div class="col-sm-4"><label class="form-label" for="days">Valid for (days)</label><input class="form-control" id="days" name="days" type="number" min="1" max="30" value="7" required></div>
      <div class="col-sm-4"><label class="form-label" for="hostname">Hostname</label><input class="form-control font-monospace" id="hostname" name="hostname" placeholder="automatic" pattern="[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?"></div>
    </div>
    <fieldset class="border rounded p-3 mb-3"><legend class="fs-6 float-none w-auto px-1 mb-0">Interim administrator (optional)</legend>
      <p class="small text-body-secondary">Until LinTune manages accounts on systems (phase 2), the installer's only account is a build account whose password nobody knows. Name an interim administrator here if the machine must be reachable before then.</p>
      <div class="mb-2"><label class="form-label" for="admin_user">User name</label><input class="form-control font-monospace" id="admin_user" name="admin_user" pattern="[a-z][a-z0-9_\-]{0,31}" autocomplete="off"></div>
      <div class="mb-2"><label class="form-label" for="admin_password">Password</label><input class="form-control" id="admin_password" name="admin_password" type="password" minlength="12" autocomplete="new-password">
        <div class="form-text">Stored in the file only as a salted SHA-512 hash.</div></div>
      <div class="mb-0"><label class="form-label" for="admin_ssh_key">SSH public key</label><input class="form-control font-monospace" id="admin_ssh_key" name="admin_ssh_key" placeholder="sk-ssh-ed25519@openssh.com AAAA…"></div>
    </fieldset>
    <p class="small">The file contains a pre-approved enrolment token: anyone holding it can enrol a machine until it expires, so keep it as you would a key, and revoke the token under Enrolment when the builds are done.</p>
    <button class="btn btn-primary" type="submit"><i class="fa-solid fa-download me-1" aria-hidden="true"></i>Download autoinstall file</button>
  </form>
</div></div>
</div>
<div class="col-xl-7">
  <h2 class="h5">Machines built recently</h2>
  <div class="table-responsive"><table class="table align-middle">
    <thead><tr><th scope="col">System</th><th scope="col">Progress</th><th scope="col">Enrolled</th></tr></thead>
    <tbody>
    <?php if (!$systems): ?><tr><td colspan="3" class="text-body-secondary">No machines have been built with a build file yet.</td></tr><?php endif; ?>
    <?php foreach ($systems as $s): ?>
      <tr><td><?= Ui::classIcon($s['class']) ?> <a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: '(unnamed)') ?></a><div class="small text-body-secondary"><?= e($s['token_name']) ?></div></td>
      <td><ol class="lt-stages list-unstyled mb-0 small">
        <?php foreach ($stages as $i => $label): ?>
          <?php $done = $s['progress'][$i]; ?><li class="<?= $done ? 'lt-done' : 'lt-todo' ?>"><i class="fa-solid <?= $done ? 'fa-circle-check' : 'fa-circle' ?> me-1" aria-hidden="true"></i><?= e($label) ?><span class="visually-hidden"><?= $done ? ' (done)' : ' (waiting)' ?></span></li>
        <?php endforeach; ?></ol></td>
      <td class="text-nowrap"><?= Ui::time($s['enrolled_at']) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <p class="small text-body-secondary">The full eight-stage build of the specification (baseline, identity, security, tooling, patching and verification, with a signed build record) fills in as those parts of LinTune are built in phases 2 to 4.</p>
</div>
</div>
