<?php use LinTune\Console\Ui; use LinTune\Domain\SecurityKeys;
$badge = fn(string $s) => '<span class="badge ' . match ($s) { 'issued' => 'text-bg-success', 'stock' => 'text-bg-info', 'lost' => 'text-bg-danger', 'returned' => 'text-bg-secondary', default => 'text-bg-dark' } . '">' . e(SecurityKeys::STATUSES[$s]) . '</span>';
?>
<h1 class="h3 mb-1">Security keys</h1>
<p class="lt-lede">The register of YubiKeys: issued at the issuing station once each proves it is genuine, used for every factor a person needs, and withdrawn in one step if lost. Firmware cannot be updated, so each key’s version is checked against Yubico’s advisories.</p>
<?php if ($issued): ?>
<div class="card border-success mb-4"><div class="card-body">
  <h2 class="h5"><i class="fa-solid fa-circle-check me-2 text-success" aria-hidden="true"></i>Key <?= e($issued['serial']) ?> recorded</h2>
  <p class="mb-2">Its attestation verified: <span class="small font-monospace"><?= e($issued['attestation']) ?></span>.</p>
  <?php if ($issued['otp']): ?>
  <p class="mb-1">Programme its one-time password slot now, at this station, with the key still plugged in. The command holds the slot’s secret and is shown only once:</p>
  <pre class="small border rounded p-2 user-select-all mb-1" id="otp-command"><?= e($issued['otp']) ?></pre>
  <p class="small text-body-secondary mb-0">Only the self-service portal can check the codes; this console keeps no copy of the secret.</p>
  <?php endif; ?>
</div></div>
<?php endif; ?>
<div class="row g-3 mb-3">
  <?php foreach (['issued' => ['Issued', 'fa-user-check'], 'stock' => ['In stock', 'fa-box'], 'lost' => ['Lost', 'fa-triangle-exclamation'], 'returned' => ['Returned', 'fa-rotate-left'], 'affected' => ['Affected by an advisory', 'fa-bug']] as $k => [$label, $icon]): ?>
  <div class="col-6 col-md"><a class="card text-decoration-none h-100<?= $filter === $k ? ' border-primary' : '' ?><?= $k === 'affected' && $summary['affected'] > 0 ? ' border-warning' : '' ?>" href="/security-keys<?= $k !== 'affected' ? '?status=' . e($k) : '' ?>"><div class="card-body py-2">
    <div class="small text-body-secondary"><i class="fa-solid <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($label) ?></div><div class="fs-4"><?= e($summary[$k]) ?></div></div></a></div>
  <?php endforeach; ?>
</div>
<div class="row g-4">
  <div class="col-xl-8">
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">Serial</th><th scope="col">Model and firmware</th><th scope="col">Held by</th><th scope="col">State</th><th scope="col">Credentials</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody><?php foreach ($keys as $k): ?>
        <tr><td class="font-monospace"><?= e($k['serial']) ?><?= (int) $k['attested'] ? ' <i class="fa-solid fa-certificate text-success" title="Proved genuine: ' . e($k['attestation_subject']) . '" aria-label="Proved genuine"></i>' : ' <i class="fa-solid fa-circle-question text-warning" title="Not proved genuine" aria-label="Not proved genuine"></i>' ?></td>
        <td><?= e($k['model']) ?> <span class="font-monospace small"><?= e($k['firmware']) ?></span>
          <?php foreach ($k['advisories'] as $a): ?><div><a class="badge <?= $a['severity'] === 'low' ? 'text-bg-secondary' : 'text-bg-warning' ?> text-decoration-none" href="<?= e($a['url']) ?>" rel="noopener noreferrer" target="_blank"><?= e($a['id']) ?></a> <span class="small"><?= e($a['title']) ?></span></div><?php endforeach; ?></td>
        <td><?= $k['username'] ? '<a href="/users/' . e($k['user_id']) . '">' . e($k['display_name']) . '</a>' : '<span class="text-body-secondary">—</span>' ?><?= $k['otp_public_id'] ? '<div class="small text-body-secondary">One-time passwords</div>' : '' ?></td>
        <td><?= $badge($k['status']) ?><?= $k['status_reason'] !== '' ? '<div class="small text-body-secondary">' . e($k['status_reason']) . '</div>' : '' ?></td>
        <td><?= e($k['credentials']) ?></td>
        <?php $moves = array_filter(['lost' => 'Lost', 'returned' => 'Returned', 'destroyed' => 'Destroyed'], fn($to) => in_array($k['status'], ['lost' => ['issued', 'stock'], 'returned' => ['issued', 'lost'], 'destroyed' => ['stock', 'returned', 'lost', 'issued']][$to], true), ARRAY_FILTER_USE_KEY); ?>
        <td class="text-end"><?php if ($auth->can('keys.manage') && $moves !== []): ?>
          <form class="d-flex gap-1 justify-content-end" method="post" action="/security-keys/<?= e($k['id']) ?>/status"><?= Ui::csrf($csrf) ?>
            <label class="visually-hidden" for="to-<?= e($k['id']) ?>">Change</label>
            <select class="form-select form-select-sm w-auto" id="to-<?= e($k['id']) ?>" name="to">
              <?php foreach ($moves as $to => $l): ?><option value="<?= e($to) ?>"><?= e($l) ?></option><?php endforeach; ?>
            </select><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Change this key's state? Everything it holds is withdrawn.">Record</button></form>
        <?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($keys === []): ?><tr><td colspan="6" class="text-body-secondary">No keys here yet.</td></tr><?php endif; ?></tbody>
    </table></div>
    <h2 class="h5 mt-4">Advisories LinTune checks</h2>
    <ul class="small"><?php foreach ($advisories as $a): ?><li><a href="<?= e($a['url']) ?>" rel="noopener noreferrer" target="_blank"><?= e($a['id']) ?></a> (<?= e($a['cve']) ?>, <?= e($a['severity']) ?>): <?= e($a['title']) ?>. <?= e($a['note']) ?></li><?php endforeach; ?></ul>
  </div>
  <div class="col-xl-4">
    <?php if ($issueOptions !== null): ?>
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-id-badge me-2" aria-hidden="true"></i>Issuing station</div><div class="card-body">
      <?php if ($rootsPinned === 0): ?><div class="alert alert-warning small" role="alert">No attestation roots are pinned, so no key can prove it is genuine and none can be issued. Set <span class="font-monospace">attestation_roots</span> in the console’s configuration to Yubico’s FIDO attestation root.</div><?php endif; ?>
      <p class="small">Plug in the key, read its details with <span class="font-monospace">ykman info</span>, and enter them. The key then proves it was made by Yubico.</p>
      <form method="post" action="/security-keys"><?= Ui::csrf($csrf) ?>
        <div class="row g-2 mb-2">
          <div class="col-sm-6"><label class="form-label" for="serial">Serial number</label><input class="form-control font-monospace" id="serial" name="serial" required pattern="[0-9]{6,12}" inputmode="numeric"></div>
          <div class="col-sm-6"><label class="form-label" for="firmware">Firmware</label><input class="form-control font-monospace" id="firmware" name="firmware" required pattern="\d+\.\d+\.\d+" placeholder="5.7.1"></div>
        </div>
        <div class="mb-2"><label class="form-label" for="model">Model</label><input class="form-control" id="model" name="model" required maxlength="80" list="models"><datalist id="models"><?php foreach ($models as $m): ?><option value="<?= e($m) ?>"><?php endforeach; ?></datalist></div>
        <div class="mb-2"><label class="form-label" for="user_id">Issue to</label><select class="form-select" id="user_id" name="user_id"><option value="">Nobody yet: into stock</option><?php foreach ($people as $p): ?><option value="<?= e($p['id']) ?>"><?= e($p['display_name'] . ' (' . $p['username'] . ')') ?></option><?php endforeach; ?></select></div>
        <div class="form-check mb-3"><input class="form-check-input" type="checkbox" name="program_otp" value="1" id="program_otp" checked><label class="form-check-label" for="program_otp">Programme its one-time password slot for the portal</label></div>
        <?= Ui::keyButton('create', $issueOptions, 'Verify the key and record it') ?>
      </form>
    </div></div>
    <?php endif; ?>
    <div class="card"><div class="card-header"><i class="fa-solid fa-sliders me-2" aria-hidden="true"></i>Settings</div><div class="card-body">
      <?php if ($auth->can('access.manage')): ?>
      <form method="post" action="/security-keys/settings"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="min_key_firmware">Lowest firmware accepted at issue</label><input class="form-control font-monospace" id="min_key_firmware" name="min_key_firmware" value="<?= e($settings['min_key_firmware']) ?>" pattern="\d+\.\d+\.\d+"></div>
        <div class="form-check mb-2"><input class="form-check-input" type="checkbox" name="security_keys_required" value="1" id="security_keys_required"<?= (int) $settings['security_keys_required'] ? ' checked' : '' ?>><label class="form-check-label" for="security_keys_required">Require a security key at every workstation sign-in</label>
          <div class="form-text">Until this is on, someone with no key enrolled signs in with their password alone, so that keys can be issued first. Those with a key are always asked for it.</div></div>
        <div class="mb-3"><label class="form-label" for="breakglass_rotate_hours">Change a break-glass password this many hours after it is retrieved</label><input class="form-control" id="breakglass_rotate_hours" name="breakglass_rotate_hours" type="number" min="1" max="72" value="<?= e($settings['breakglass_rotate_hours']) ?>"></div>
        <div class="d-flex flex-wrap gap-2"><?= Ui::stepUp('code-ks') ?><button class="btn btn-outline-primary" type="submit">Save settings</button></div>
      </form>
      <?php else: ?>
      <p class="small mb-0">Keys need firmware <?= e($settings['min_key_firmware']) ?> or later. Security keys are <?= (int) $settings['security_keys_required'] ? 'required' : 'not yet required' ?> at workstation sign-in.</p>
      <?php endif; ?>
    </div></div>
  </div>
</div>
