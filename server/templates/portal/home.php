<?php
use LinTune\Domain\SshKeys;

$utc = fn(?string $t) => $t === null ? '—' : substr($t, 0, 16) . ' UTC';
$err = fn(string $s) => $error && $section === $s ? '<div class="alert alert-danger" role="alert">' . e($error) . '</div>' : '';
?>
<h1 class="h3 mb-1">Hello, <?= e($user['display_name']) ?></h1>
<p class="lt-lede">Your username is <span class="font-monospace"><?= e($user['username']) ?></span> at <?= e($user['tenant_name']) ?>. Your password last changed <?= e($utc($user['password_changed_at'])) ?>.</p>
<?php if ($error && $section === null): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>

<div class="row g-4">
  <div class="col-lg-6">
    <div class="card h-100" id="password"><div class="card-header"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Change your password</div><div class="card-body">
      <?= $err('password') ?>
      <p class="small text-body-secondary">The new password reaches every computer you use at its next check-in, usually within a few minutes. Your other portal sessions are signed out.</p>
      <form method="post" action="/password">
        <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <div class="mb-2"><label class="form-label" for="current">Current password</label><input class="form-control" id="current" name="current" type="password" required autocomplete="current-password"></div>
        <div class="row g-2 mb-2">
          <div class="col-sm-6"><label class="form-label" for="new">New password</label><input class="form-control" id="new" name="new" type="password" required minlength="12" autocomplete="new-password"></div>
          <div class="col-sm-6"><label class="form-label" for="again">The same again</label><input class="form-control" id="again" name="again" type="password" required minlength="12" autocomplete="new-password"></div>
        </div>
        <div class="mb-3"><label class="form-label" for="code">Authenticator code</label><input class="form-control font-monospace" id="code" name="code" maxlength="48" autocomplete="one-time-code" required></div>
        <button class="btn btn-primary" type="submit">Change password</button>
      </form>
    </div></div>
  </div>

  <div class="col-lg-6">
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-id-card me-2" aria-hidden="true"></i>Your access</div><div class="card-body">
      <?php if ($groups === []): ?>
        <p class="mb-0">You are not in any user group yet, so you cannot log in to any managed computer. Ask your IT team.</p>
      <?php else: ?>
        <p class="mb-2">You are in these user groups; each gives you access to the computers your IT team has granted it.</p>
        <p class="mb-0"><?php foreach ($groups as $g): ?><span class="badge text-bg-secondary me-1 font-monospace"><?= e($g['name']) ?></span><?php endforeach; ?></p>
      <?php endif; ?>
    </div></div>
    <div class="card" id="recovery"><div class="card-header"><i class="fa-solid fa-life-ring me-2" aria-hidden="true"></i>Recovery codes</div><div class="card-body">
      <?= $err('recovery') ?>
      <p>You have <strong><?= e($recovery) ?></strong> unused recovery code<?= $recovery === 1 ? '' : 's' ?>.<?php if ($recovery < 3): ?> <span class="text-warning-emphasis">Make new ones before you run out.</span><?php endif; ?></p>
      <form method="post" action="/recovery-codes" class="row g-2 align-items-end">
        <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <div class="col-sm-6"><label class="form-label" for="rcode">Authenticator code</label><input class="form-control font-monospace" id="rcode" name="code" inputmode="numeric" maxlength="7" autocomplete="one-time-code" required></div>
        <div class="col-sm-6"><button class="btn btn-outline-primary w-100" type="submit">Make new codes</button></div>
      </form>
    </div></div>
  </div>
</div>

<?php $keySelect = function (string $id) use ($held) {
    if ($held === []) {
        return '';
    }
    $o = '<label class="form-label small" for="' . e($id) . '">Which of your keys is it?</label><select class="form-select form-select-sm mb-2" id="' . e($id) . '" name="key_id">';
    foreach ($held as $k) {
        $o .= '<option value="' . e($k['id']) . '">' . e($k['model'] . ', serial ' . $k['serial']) . '</option>';
    }
    return $o . '</select>';
}; ?>
<?php if ($offers !== []): ?>
<h2 class="h4 mt-5 mb-1" id="applications"><i class="fa-solid fa-cubes me-2" aria-hidden="true"></i>Applications you can install</h2>
<p class="lt-lede">Your IT team has made these available. Choose one and it is installed on that computer within a few minutes, without needing administrative rights.</p>
<?= $err('applications') ?>
<?php foreach ($offers as $sid => $o): ?>
<div class="card mb-3"><div class="card-header"><i class="fa-solid fa-desktop me-2" aria-hidden="true"></i><?= e($o['hostname']) ?></div>
  <ul class="list-group list-group-flush">
  <?php foreach ($o['apps'] as $a): $on = $a['state'] === 'installed'; ?>
    <li class="list-group-item d-flex justify-content-between align-items-center gap-2">
      <span><strong><?= e($a['name']) ?></strong><?= $a['publisher'] !== '' ? ' <span class="small text-body-secondary">' . e($a['publisher']) . '</span>' : '' ?><?= $a['description'] !== '' ? '<div class="small">' . e($a['description']) . '</div>' : '' ?></span>
      <form method="post" action="/applications"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><input type="hidden" name="system_id" value="<?= e($sid) ?>"><input type="hidden" name="application_id" value="<?= e($a['application_id']) ?>">
        <input type="hidden" name="do" value="<?= $on ? 'remove' : 'install' ?>"><button class="btn btn-sm <?= $on ? 'btn-outline-secondary' : 'btn-primary' ?>" type="submit"><?= $on ? 'Remove' : 'Install' ?></button></form>
    </li>
  <?php endforeach; ?>
  </ul></div>
<?php endforeach; ?>
<?php endif; ?>

<h2 class="h4 mt-5 mb-1" id="security"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Your security keys</h2>
<p class="lt-lede">Your YubiKey is your second factor everywhere: a touch when you sign in to your computer, unlock it or use sudo; a touch to sign in here; and, for administrators, SSH to servers.</p>
<?= $err('security') ?>
<div class="row g-4">
  <div class="col-lg-4">
    <div class="card h-100"><div class="card-header">Keys you hold</div><div class="card-body">
      <?php if ($held === []): ?><p class="mb-0">None issued to you yet. Your IT team issues them.</p><?php endif; ?>
      <?php foreach ($held as $k): ?>
        <div class="d-flex justify-content-between align-items-center gap-2 mb-2"><span><?= e($k['model']) ?><br><span class="small font-monospace">serial <?= e($k['serial']) ?></span>
          <?php foreach ($k['advisories'] as $a): ?><span class="badge text-bg-warning"><?= e($a['id']) ?></span><?php endforeach; ?></span>
          <form method="post" action="/security/keys/<?= e($k['id']) ?>/lost"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Report this key lost? Everything it holds is withdrawn at once.">Report lost</button></form></div>
      <?php endforeach; ?>
    </div></div>
  </div>
  <div class="col-lg-4">
    <div class="card h-100"><div class="card-header">Signing in to your computer</div><div class="card-body">
      <?php foreach ($enrolments as $en): ?>
        <div class="border rounded p-2 mb-3" id="enrolment-<?= e($en['id']) ?>">
          <p class="small mb-2"><strong>A key was enrolled on <?= e($en['hostname'] !== '' ? $en['hostname'] : 'one of your computers') ?></strong> at <?= e(substr($en['created_at'], 0, 16)) ?> UTC. If you did this, type the code the LinTune app showed you to confirm it, by <?= e(substr($en['expires_at'], 11, 5)) ?> UTC.</p>
          <form method="post" action="/security/enrolments/<?= e($en['id']) ?>/confirm" class="mb-2"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
            <?= $keySelect('enrol-key-' . $en['id']) ?>
            <label class="form-label small" for="code-<?= e($en['id']) ?>">Code</label>
            <div class="input-group input-group-sm"><input class="form-control font-monospace text-uppercase" id="code-<?= e($en['id']) ?>" name="code" required maxlength="9" autocomplete="off" spellcheck="false">
            <button class="btn btn-primary" type="submit">Confirm</button></div>
          </form>
          <form method="post" action="/security/enrolments/<?= e($en['id']) ?>/reject"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><button class="btn btn-sm btn-outline-danger" type="submit">I did not do this</button></form>
        </div>
      <?php endforeach; ?>
      <?php foreach ($u2f as $c): ?>
        <div class="d-flex justify-content-between align-items-center gap-2 mb-2"><span class="small"><?= e($c['label'] !== '' ? $c['label'] : 'Security key') ?>, added <?= e(substr($c['created_at'], 0, 10)) ?></span>
          <form method="post" action="/security/u2f/<?= e($c['id']) ?>/revoke"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><button class="btn btn-sm btn-outline-secondary" type="submit">Remove</button></form></div>
      <?php endforeach; ?>
      <p class="small">The easiest way to enrol a key is from the LinTune app on your computer, under This computer: then confirm it here. Or, with your key plugged in to a LinTune computer, run this in a terminal, touch the key, and paste the line it prints:</p>
      <pre class="small border rounded p-2 user-select-all">pamu2fcfg -o pam://lintune -i pam://lintune</pre>
      <form method="post" action="/security/u2f"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <?= $keySelect('u2f-key') ?>
        <label class="visually-hidden" for="credential">The line pamu2fcfg printed</label>
        <textarea class="form-control font-monospace small mb-2" id="credential" name="credential" rows="2" required maxlength="6000" placeholder="<?= e($user['username']) ?>:…,…,es256,+presence"></textarea>
        <button class="btn btn-sm btn-outline-primary" type="submit">Enrol for computer sign-in</button>
      </form>
    </div></div>
  </div>
  <div class="col-lg-4">
    <div class="card h-100"><div class="card-header">Signing in to this portal</div><div class="card-body">
      <?php foreach ($webauthn as $w): ?>
        <div class="d-flex justify-content-between align-items-center gap-2 mb-2"><span class="small"><?= e($w['label']) ?><?= (int) $w['attested'] ? ' <i class="fa-solid fa-certificate text-success" title="Proved genuine" aria-label="Proved genuine"></i>' : '' ?>, added <?= e(substr($w['created_at'], 0, 10)) ?></span>
          <form method="post" action="/security/webauthn/<?= e($w['id']) ?>/revoke"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><button class="btn btn-sm btn-outline-secondary" type="submit">Remove</button></form></div>
      <?php endforeach; ?>
      <p class="small">Sign in here with a touch of your key instead of a code.</p>
      <form method="post" action="/security/webauthn"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <?= $keySelect('webauthn-key') ?>
        <button type="button" class="btn btn-sm btn-outline-primary" data-webauthn="create" data-options="<?= e(json_encode($registerOptions, JSON_UNESCAPED_SLASHES)) ?>"><i class="fa-solid fa-key me-1" aria-hidden="true"></i>Register this key</button>
        <div class="small mt-2" role="status" data-webauthn-status></div>
      </form>
    </div></div>
  </div>
</div>

<?php if ($admin !== null): ?>
<h2 class="h4 mt-5 mb-1" id="admin"><i class="fa-solid fa-user-gear me-2" aria-hidden="true"></i>Your administrative account</h2>
<p class="lt-lede">You administer systems with a separate account, <span class="font-monospace"><?= e($admin['username']) ?></span>. It is the only kind of account that may use sudo, and it signs in to servers with a security key and a certificate, never a password.</p>
<?php if ($admin['status'] !== 'active'): ?>
  <div class="alert alert-warning" role="status">Your administrative account is withdrawn<?= $admin['status_reason'] !== '' ? ' (' . e($admin['status_reason']) . ')' : '' ?>. Restoring it needs two administrators.</div>
<?php else: ?>
<div class="row g-4">
  <div class="col-lg-5">
    <div class="card h-100"><div class="card-header"><i class="fa-solid fa-unlock-keyhole me-2" aria-hidden="true"></i>Its password, for sudo</div><div class="card-body">
      <?= $err('admin') ?>
      <p class="small text-body-secondary">sudo asks for this password. It must differ from your everyday password. Last changed <?= e($utc($admin['password_changed_at'])) ?>.</p>
      <form method="post" action="/admin-password">
        <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <?php if ($admin['password_hash'] !== null): ?><div class="mb-2"><label class="form-label" for="acurrent">Its current password</label><input class="form-control" id="acurrent" name="current" type="password" required autocomplete="current-password"></div><?php endif; ?>
        <div class="mb-2"><label class="form-label" for="anew">New password</label><input class="form-control" id="anew" name="new" type="password" required minlength="12" autocomplete="new-password"></div>
        <div class="mb-2"><label class="form-label" for="aagain">The same again</label><input class="form-control" id="aagain" name="again" type="password" required minlength="12" autocomplete="new-password"></div>
        <div class="mb-3"><label class="form-label" for="acode">Authenticator code</label><input class="form-control font-monospace" id="acode" name="code" maxlength="48" autocomplete="one-time-code" required></div>
        <button class="btn btn-primary" type="submit">Set password</button>
      </form>
    </div></div>
  </div>
  <div class="col-lg-7">
    <div class="card h-100" id="keys"><div class="card-header"><i class="fa-solid fa-fingerprint me-2" aria-hidden="true"></i>Security keys for SSH</div><div class="card-body">
      <?= $err('keys') ?>
      <?php $live = array_filter($keys, fn($k) => $k['revoked_at'] === null); ?>
      <?php if ($live === []): ?>
        <p>No key registered yet. On your own computer, with your security key plugged in, make one:</p>
        <pre class="small border rounded p-2 user-select-all">ssh-keygen -t ed25519-sk -O verify-required -O resident -C "<?= e($admin['username']) ?>"</pre>
        <p class="small">Then paste the contents of the <span class="font-monospace">.pub</span> file below.</p>
      <?php else: ?>
        <div class="table-responsive"><table class="table table-sm align-middle">
          <thead><tr><th scope="col">Key</th><th scope="col">Added</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
          <tbody><?php foreach ($live as $k): ?>
            <tr><td><?= e($k['label'] !== '' ? $k['label'] : SshKeys::TYPES[$k['key_type']] ?? $k['key_type']) ?><div class="small font-monospace text-body-secondary text-break"><?= e($k['fingerprint']) ?></div></td>
            <td class="small"><?= e($utc($k['added_at'])) ?></td>
            <td class="text-end text-nowrap">
              <form method="post" action="/keys/<?= e($k['id']) ?>/certificate" class="d-inline"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><button class="btn btn-sm btn-primary" type="submit"><i class="fa-solid fa-certificate me-1" aria-hidden="true"></i>Get today’s certificate</button></form>
              <form method="post" action="/keys/<?= e($k['id']) ?>/revoke" class="d-inline"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Revoke this key? It can no longer be given certificates.">Revoke</button></form>
            </td></tr>
          <?php endforeach; ?></tbody>
        </table></div>
      <?php endif; ?>
      <form method="post" action="/keys" class="mt-2">
        <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <?= $keySelect('ssh-key-of') ?>
        <div class="mb-2"><label class="form-label" for="key">Public key</label><textarea class="form-control font-monospace small" id="key" name="key" rows="2" required maxlength="2000" placeholder="sk-ssh-ed25519@openssh.com AAAA…"></textarea></div>
        <div class="row g-2 align-items-end">
          <div class="col-sm-7"><label class="form-label" for="label">Label</label><input class="form-control" id="label" name="label" maxlength="100" placeholder="Blue YubiKey"></div>
          <div class="col-sm-5"><button class="btn btn-outline-primary w-100" type="submit">Register key</button></div>
        </div>
      </form>
    </div></div>
  </div>
</div>

<?php if ($certs !== []): ?>
<div class="card mt-4"><div class="card-header"><i class="fa-solid fa-certificate me-2" aria-hidden="true"></i>Your certificates</div><div class="card-body">
  <p class="small text-body-secondary">Save the certificate next to your key, as <span class="font-monospace">id_ed25519_sk-cert.pub</span>, and ssh uses it with the key. It lasts sixteen hours; every login still needs your security key and its PIN.</p>
  <div class="table-responsive"><table class="table table-sm align-middle">
    <thead><tr><th scope="col">Requested</th><th scope="col">Key</th><th scope="col">State</th><th scope="col">Valid until</th><th scope="col"><span class="visually-hidden">Download</span></th></tr></thead>
    <tbody><?php foreach ($certs as $c): $valid = $c['status'] === 'issued' && $c['valid_before'] > gmdate('Y-m-d H:i:s'); ?>
      <tr><td class="small"><?= e($utc($c['requested_at'])) ?></td><td class="small font-monospace text-break"><?= e($c['label'] !== '' ? $c['label'] : $c['fingerprint']) ?></td>
      <td><?= match ($c['status']) {
          'queued' => '<span class="badge text-bg-info">Being issued</span>',
          'issued' => $valid ? '<span class="badge text-bg-success">Valid</span>' : '<span class="badge text-bg-secondary">Expired</span>',
          default => '<span class="badge text-bg-danger" title="' . e($c['detail']) . '">Refused</span>',
      } ?></td>
      <td class="small"><?= e($utc($c['valid_before'])) ?></td>
      <td class="text-end"><?php if ($valid): ?><a class="btn btn-sm btn-outline-primary" href="/certificates/<?= e($c['id']) ?>"><i class="fa-solid fa-download me-1" aria-hidden="true"></i>Download</a><?php endif; ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
</div></div>
<?php endif; ?>
<?php endif; ?>
<?php endif; ?>
