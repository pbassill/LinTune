<?php use LinTune\Console\Ui; use LinTune\Core\Util;
$type = (string) ($in['target_type'] ?? ($system !== null ? 'system' : 'group'));
$back = Util::isUuid($back) ? '/configuration/standard-assignments/' . $back : '/configuration/exceptions'; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/configuration/exceptions">Exceptions</a></li><li class="breadcrumb-item active" aria-current="page">Ask for an exception</li></ol></nav>
<h1 class="h3 mb-1">Ask for an exception</h1>
<p class="lt-lede">To <?= e($std['name']) ?>: <strong><?= e($def['title']) ?></strong> <span class="font-monospace small">(<?= e($sid) ?>)</span>. While the exception is in force, the standard does not set this; a profile still can. It takes effect only once a second administrator approves it.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row"><div class="col-lg-7">
<form method="post" action="/configuration/exceptions"><?= Ui::csrf($csrf) ?>
  <input type="hidden" name="standard" value="<?= e($std['id']) ?>"><input type="hidden" name="setting_id" value="<?= e($sid) ?>"><input type="hidden" name="back" value="<?= e((string) ($in['back'] ?? '')) ?>">
  <fieldset class="mb-3"><legend class="form-label fs-6">Applies to</legend>
    <?php if ($system !== null): ?>
    <div class="form-check"><input class="form-check-input" type="radio" name="target_type" id="t-system" value="system"<?= $type === 'system' ? ' checked' : '' ?>><label class="form-check-label" for="t-system">This system only: <?= e($system['hostname'] ?: $system['id']) ?></label></div>
    <input type="hidden" name="system_id" value="<?= e($system['id']) ?>">
    <?php endif; ?>
    <div class="form-check"><input class="form-check-input" type="radio" name="target_type" id="t-group" value="group"<?= $type === 'group' ? ' checked' : '' ?>><label class="form-check-label" for="t-group">Every system in a group<?= $system !== null ? ' it belongs to' : '' ?></label></div>
    <select class="form-select mt-1" id="group_id" name="group_id" aria-label="Group"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"<?= ($in['group_id'] ?? '') === $g['id'] ? ' selected' : '' ?>><?= e($g['name']) ?></option><?php endforeach; ?></select>
  </fieldset>
  <div class="mb-3"><label class="form-label" for="reason">Reason</label><textarea class="form-control" id="reason" name="reason" rows="3" minlength="10" maxlength="500" required><?= e((string) ($in['reason'] ?? '')) ?></textarea>
    <div class="form-text">Why this system cannot meet the setting, and what reduces the risk meanwhile. It appears in every report that covers the system.</div></div>
  <div class="row g-3 mb-3">
    <div class="col-md-7"><label class="form-label" for="owner_id">Owner of the risk</label><select class="form-select" id="owner_id" name="owner_id"><?php foreach ($owners as $o): ?><option value="<?= e($o['id']) ?>"<?= ($in['owner_id'] ?? $admin['id']) === $o['id'] ? ' selected' : '' ?>><?= e($o['display_name']) ?> (<?= e($o['username']) ?>)</option><?php endforeach; ?></select></div>
    <div class="col-md-5"><label class="form-label" for="expires">Ends on (UTC)</label><input class="form-control" type="date" id="expires" name="expires" min="<?= e(gmdate('Y-m-d', time() + 86400)) ?>" max="<?= e($max) ?>" value="<?= e((string) ($in['expires'] ?? gmdate('Y-m-d', time() + 90 * 86400))) ?>" required></div>
  </div>
  <button class="btn btn-primary" type="submit">Ask for approval</button> <a class="btn btn-link" href="<?= e($back) ?>">Cancel</a>
</form>
</div></div>
