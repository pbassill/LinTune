<?php use LinTune\Console\Ui; use LinTune\Domain\Sessions;
$v = fn(string $k) => e((string) ($old[$k] ?? $p[$k] ?? ''));
$sharesText = isset($old['shares']) ? (string) $old['shares'] : implode("\n", array_map(fn($s) => $s['name'] . ' = ' . $s['url'], $p['shares']));
$stateBadge = ['pending' => 'text-bg-warning', 'approved' => 'text-bg-success', 'rejected' => 'text-bg-danger', 'superseded' => 'text-bg-secondary', 'withdrawn' => 'text-bg-secondary']; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/session-profiles">Sign-in, mail and shares</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($p['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-user-gear me-2" aria-hidden="true"></i><?= e($p['name']) ?></h1>
<?php if ($p['description'] !== ''): ?><p class="lt-lede"><?= e($p['description']) ?></p><?php endif; ?>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-7">
    <form method="post" action="/session-profiles/<?= e($p['id']) ?>" class="card mb-4" autocomplete="off"><div class="card-header">Mail and shares</div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <fieldset <?= $mayEdit ? '' : 'disabled' ?>>
      <div class="row g-2 mb-3">
        <div class="col-md-6"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" maxlength="80" required value="<?= $v('name') ?>"></div>
        <div class="col-md-6"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" maxlength="300" value="<?= $v('description') ?>"></div>
      </div>
      <h2 class="h6">Mail account in Thunderbird</h2>
      <p class="small text-body-secondary">Made once for each person, from their address and name in the directory, the first time they sign in after it applies. They type their password in Thunderbird, which keeps it. Leave the servers empty for no mail account.</p>
      <div class="row g-2 mb-2">
        <div class="col-md-12"><label class="form-label" for="mail_label">Account label</label><input class="form-control" id="mail_label" name="mail_label" maxlength="60" value="<?= $v('mail_label') ?>" placeholder="Acme mail"></div>
        <div class="col-md-6"><label class="form-label" for="imap_host">Incoming server (IMAP)</label><input class="form-control font-monospace" id="imap_host" name="imap_host" maxlength="253" value="<?= $v('imap_host') ?>"></div>
        <div class="col-md-3"><label class="form-label" for="imap_port">Port</label><input class="form-control" id="imap_port" name="imap_port" inputmode="numeric" value="<?= $v('imap_port') ?: '993' ?>"></div>
        <div class="col-md-3"><label class="form-label" for="imap_security">Security</label><select class="form-select" id="imap_security" name="imap_security"><?php foreach (Sessions::SECURITY as $k => $l): ?><option value="<?= $k ?>"<?= ($old['imap_security'] ?? $p['imap_security'] ?? 'ssl') === $k ? ' selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></div>
        <div class="col-md-6"><label class="form-label" for="smtp_host">Outgoing server (SMTP)</label><input class="form-control font-monospace" id="smtp_host" name="smtp_host" maxlength="253" value="<?= $v('smtp_host') ?>"></div>
        <div class="col-md-3"><label class="form-label" for="smtp_port">Port</label><input class="form-control" id="smtp_port" name="smtp_port" inputmode="numeric" value="<?= $v('smtp_port') ?: '587' ?>"></div>
        <div class="col-md-3"><label class="form-label" for="smtp_security">Security</label><select class="form-select" id="smtp_security" name="smtp_security"><?php foreach (Sessions::SECURITY as $k => $l): ?><option value="<?= $k ?>"<?= ($old['smtp_security'] ?? $p['smtp_security'] ?? 'starttls') === $k ? ' selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></div>
        <div class="col-md-12"><label class="form-label" for="mail_login">People sign in to the mail service with</label><select class="form-select" id="mail_login" name="mail_login"><?php foreach (Sessions::LOGIN as $k => $l): ?><option value="<?= $k ?>"<?= ($old['mail_login'] ?? $p['mail_login'] ?? 'email') === $k ? ' selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></div>
      </div>
      <h2 class="h6 mt-3">Network shares</h2>
      <p class="small text-body-secondary">Offered in Files to each person, and mounted at sign-in once their keyring holds their credentials for it: the first time, Files asks and offers to remember them. One a line, as <span class="font-monospace">Name = address</span>, with smb://, davs:// or nfs://; no user names or passwords.</p>
      <label class="visually-hidden" for="shares">Shares</label>
      <textarea class="form-control font-monospace mb-3" id="shares" name="shares" rows="4" placeholder="Finance = smb://files.example.org/finance"><?= e($sharesText) ?></textarea>
      <?php if ($mayEdit): ?><button class="btn btn-primary" type="submit">Save the profile</button><?php endif; ?>
      </fieldset>
    </div></form>

    <div class="card mb-4"><div class="card-header">Login and logout scripts</div><div class="card-body">
      <?php if (!$scriptsOn): ?><div class="alert alert-info small" role="status">Scripts are switched off for your organisation, so none is sent, approved or not. A global administrator switches them on from the <a href="/session-profiles">sign-in, mail and shares</a> page.</div><?php endif; ?>
      <p class="small">Each script runs as the person, in their own session, with a time limit; what it prints is reported. Every revision waits for another administrator to approve it before it is sent.</p>
      <?php foreach ($scripts as $key => $revs): [$phase, $name] = explode('|', $key, 2); $current = null; foreach ($revs as $r) { if ($r['state'] === 'approved') { $current = $r; break; } } ?>
        <div class="border rounded p-2 mb-3">
          <div class="d-flex flex-wrap align-items-center gap-2 mb-1"><strong><?= e($name) ?></strong><span class="badge text-bg-light border"><?= $phase === 'login' ? 'At login' : 'At logout' ?></span>
            <?= $current ? '<span class="small text-body-secondary">revision ' . (int) $current['revision'] . ' in force</span>' : '<span class="small text-body-secondary">no revision in force</span>' ?>
            <?php if ($mayEdit && ($current || array_filter($revs, fn($r) => $r['state'] === 'pending'))): ?>
            <form method="post" action="/session-profiles/<?= e($p['id']) ?>/scripts/withdraw" class="ms-auto"><?= Ui::csrf($csrf) ?><input type="hidden" name="phase" value="<?= e($phase) ?>"><input type="hidden" name="name" value="<?= e($name) ?>"><button class="btn btn-sm btn-outline-danger" type="submit">Withdraw</button></form>
            <?php endif; ?></div>
          <?php foreach ($revs as $r): ?>
            <details class="mb-1"<?= $r['state'] === 'pending' ? ' open' : '' ?>><summary class="small">Revision <?= (int) $r['revision'] ?> <span class="badge <?= $stateBadge[$r['state']] ?>"><?= e(ucfirst($r['state'])) ?></span>
              by <?= e($r['author_name']) ?>, <?= Ui::utc($r['created_at']) ?><?= $r['decided_by_name'] ? '; ' . e($r['state'] === 'rejected' ? 'rejected' : 'approved') . ' by ' . e($r['decided_by_name']) : '' ?></summary>
              <div class="small text-body-secondary mt-1"><span class="font-monospace"><?= e($r['interpreter']) ?></span>, at most <?= (int) $r['timeout_seconds'] ?> s, SHA-256 <span class="font-monospace text-break"><?= e($r['sha256']) ?></span><?= $r['reason'] !== '' ? '<br>Note: ' . e($r['reason']) : '' ?></div>
              <pre class="lt-code small mt-1"><?= e($r['body']) ?></pre>
              <?php if ($r['state'] === 'pending' && $mayApprove && $r['author_id'] !== $admin['id']): ?>
              <form method="post" action="/session-scripts/<?= e($r['id']) ?>/decide" class="row g-2 align-items-end" autocomplete="off"><?= Ui::csrf($csrf) ?><input type="hidden" name="profile" value="<?= e($p['id']) ?>">
                <div class="col-md-5"><label class="form-label small" for="reason-<?= e($r['id']) ?>">Note <span class="text-body-secondary">(needed to reject)</span></label><input class="form-control form-control-sm" id="reason-<?= e($r['id']) ?>" name="reason" maxlength="300"></div>
                <div class="col-md-7 d-flex flex-wrap gap-2"><?= Ui::stepUp('code-dec-' . substr($r['id'], 0, 8)) ?>
                  <button class="btn btn-sm btn-success" type="submit" name="decision" value="approve">Approve</button><button class="btn btn-sm btn-outline-danger" type="submit" name="decision" value="reject">Reject</button></div>
              </form>
              <?php elseif ($r['state'] === 'pending'): ?><p class="small text-body-secondary mb-0">Waiting for a global administrator other than <?= e($r['author_name']) ?>.</p><?php endif; ?>
            </details>
          <?php endforeach; ?>
        </div>
      <?php endforeach; ?>
      <?php if ($scripts === []): ?><p class="text-body-secondary small">No scripts yet.</p><?php endif; ?>
      <?php if ($mayEdit): ?>
      <form method="post" action="/session-profiles/<?= e($p['id']) ?>/scripts" autocomplete="off"><?= Ui::csrf($csrf) ?>
        <h2 class="h6 mt-3">Propose a script, or a new revision of one</h2>
        <div class="row g-2 mb-2">
          <div class="col-md-4"><label class="form-label" for="s-name">Name</label><input class="form-control" id="s-name" name="name" maxlength="60" required value="<?= e((string) ($old['name'] ?? '')) ?>"><div class="form-text">The same name makes a new revision.</div></div>
          <div class="col-md-3"><label class="form-label" for="s-phase">When</label><select class="form-select" id="s-phase" name="phase"><option value="login">At login</option><option value="logout"<?= ($old['phase'] ?? '') === 'logout' ? ' selected' : '' ?>>At logout</option></select></div>
          <div class="col-md-3"><label class="form-label" for="s-interp">Interpreter</label><select class="form-select font-monospace" id="s-interp" name="interpreter"><?php foreach (Sessions::INTERPRETERS as $i): ?><option<?= ($old['interpreter'] ?? '') === $i ? ' selected' : '' ?>><?= $i ?></option><?php endforeach; ?></select></div>
          <div class="col-md-2"><label class="form-label" for="s-timeout">Seconds</label><input class="form-control" id="s-timeout" name="timeout" inputmode="numeric" value="<?= e((string) ($old['timeout'] ?? '60')) ?>"></div>
        </div>
        <label class="form-label" for="s-body">Script</label>
        <textarea class="form-control font-monospace mb-2" id="s-body" name="body" rows="8" required spellcheck="false"><?= e((string) ($old['body'] ?? "#!/bin/sh\n")) ?></textarea>
        <div class="d-flex flex-wrap gap-2"><?= Ui::stepUp('code-prop') ?><button class="btn btn-primary" type="submit">Propose for approval</button></div>
      </form>
      <?php endif; ?>
    </div></div>
  </div>
  <div class="col-xl-5">
    <div class="card mb-4"><div class="card-header">Applies to</div><div class="card-body">
      <ul class="list-unstyled mb-3">
      <?php foreach ($assignments as $a): ?>
        <li class="d-flex align-items-center gap-2 mb-1"><span class="flex-grow-1"><?= $a['target_type'] === 'tenant' ? 'Every workstation' : '<a href="/groups/' . e($a['target_id']) . '">' . e($a['group_name']) . '</a>' ?></span>
          <?php if ($mayEdit): ?><form method="post" action="/session-assignments/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-secondary" type="submit">Remove</button></form><?php endif; ?></li>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><li class="text-body-secondary small">Nowhere yet.</li><?php endif; ?>
      </ul>
      <?php if ($mayEdit): ?>
      <form method="post" action="/session-profiles/<?= e($p['id']) ?>/assignments" class="d-flex gap-2"><?= Ui::csrf($csrf) ?>
        <label class="visually-hidden" for="target">Where</label>
        <select class="form-select" id="target" name="target"><option value="tenant">Every workstation</option><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select>
        <button class="btn btn-outline-primary text-nowrap" type="submit">Apply</button></form>
      <p class="small text-body-secondary mt-2 mb-0">Applies to workstations alone. Where several profiles apply, a group's come before every workstation's: the first mail service counts, and every share and script is offered once.</p>
      <?php endif; ?>
    </div></div>
    <?php if ($mayEdit): ?>
    <form method="post" action="/session-profiles/<?= e($p['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-outline-danger btn-sm" type="submit">Delete the profile</button></form>
    <?php endif; ?>
  </div>
</div>
