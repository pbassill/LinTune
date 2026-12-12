<?php use LinTune\Domain\Patching; /** @var array $pf the policy's values */ $days = array_map('intval', explode(',', $pf['window_days'])); ?>
<div class="mb-2"><label class="form-label" for="pname">Name</label><input class="form-control" id="pname" name="name" value="<?= e($pf['name']) ?>" required maxlength="100" placeholder="Servers, nightly"></div>
<div class="mb-2"><label class="form-label" for="stage">Ring</label><select class="form-select" id="stage" name="stage"><?php foreach (Patching::STAGES as $k => $v): ?><option value="<?= e($k) ?>"<?= $pf['stage'] === $k ? ' selected' : '' ?>><?= e($v) ?><?= $k === 'pilot' ? ': installs each new snapshot first' : ': installs snapshots the gate has passed' ?></option><?php endforeach; ?></select></div>
<fieldset class="mb-2"><legend class="form-label fs-6">Window days (UTC)</legend><div class="d-flex flex-wrap gap-2">
<?php foreach (Patching::DAYS as $i => $d): ?><div class="form-check"><input class="form-check-input" type="checkbox" name="days[]" value="<?= e($i) ?>" id="d<?= e($i) ?>"<?= in_array($i, $days, true) ? ' checked' : '' ?>><label class="form-check-label" for="d<?= e($i) ?>"><?= e($d) ?></label></div><?php endforeach; ?>
</div></fieldset>
<div class="row g-2 mb-2">
  <div class="col-6"><label class="form-label" for="window_start">Opens at (UTC)</label><input class="form-control" id="window_start" name="window_start" type="time" value="<?= e($pf['window_start']) ?>" required></div>
  <div class="col-6"><label class="form-label" for="window_hours">For hours</label><input class="form-control" id="window_hours" name="window_hours" type="number" min="1" max="24" value="<?= e($pf['window_hours']) ?>" required></div>
</div>
<div class="row g-2 mb-2">
  <div class="col-6"><label class="form-label" for="other_updates">Other updates</label><select class="form-select" id="other_updates" name="other_updates"><option value="weekly"<?= $pf['other_updates'] === 'weekly' ? ' selected' : '' ?>>Weekly</option><option value="daily"<?= $pf['other_updates'] === 'daily' ? ' selected' : '' ?>>Daily</option></select></div>
  <div class="col-6"><label class="form-label" for="other_weekday">On, if weekly</label><select class="form-select" id="other_weekday" name="other_weekday"><?php foreach (Patching::DAYS as $i => $d): ?><option value="<?= e($i) ?>"<?= (int) $pf['other_weekday'] === $i ? ' selected' : '' ?>><?= e($d) ?></option><?php endforeach; ?></select></div>
</div>
<div class="row g-2 mb-2">
  <div class="col-6"><label class="form-label" for="reboot_days_workstation">Restart a workstation within days</label><input class="form-control" id="reboot_days_workstation" name="reboot_days_workstation" type="number" min="1" max="30" value="<?= e($pf['reboot_days_workstation']) ?>"></div>
  <div class="col-6"><label class="form-label" for="reboot_days_server">Restart a server within days</label><input class="form-control" id="reboot_days_server" name="reboot_days_server" type="number" min="1" max="30" value="<?= e($pf['reboot_days_server']) ?>"></div>
</div>
<div class="form-check mb-2"><input class="form-check-input" type="checkbox" name="restart_services" value="1" id="restart_services"<?= (int) $pf['restart_services'] ? ' checked' : '' ?>><label class="form-check-label" for="restart_services">Restart services still running replaced code, in the window</label></div>
<div class="form-check mb-2"><input class="form-check-input" type="checkbox" name="firmware" value="1" id="firmware"<?= (int) ($pf['firmware'] ?? 1) ? ' checked' : '' ?>><label class="form-check-label" for="firmware">Apply firmware updates through fwupd, in the window, including the Secure Boot revocation list</label></div>
<div class="mb-3"><label class="form-label" for="pdesc">Description</label><input class="form-control" id="pdesc" name="description" value="<?= e($pf['description']) ?>" maxlength="300"></div>
<p class="form-text">Security updates are taken at every run. A workstation that was off during its window patches shortly after it next starts. A server restarts in its window once its restart is due; a workstation’s users are warned each day, and a quarter of an hour before.</p>
