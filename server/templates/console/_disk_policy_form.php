<?php use LinTune\Domain\Disks; /** @var array $p */ ?>
<div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" required maxlength="80" value="<?= e($p['name']) ?>"<?= $can ? '' : ' disabled' ?>></div>
<div class="mb-2"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" maxlength="300" value="<?= e($p['description']) ?>"<?= $can ? '' : ' disabled' ?>></div>
<div class="mb-2"><label class="form-label" for="unlock">At boot, volumes unlock</label><select class="form-select" id="unlock" name="unlock"<?= $can ? '' : ' disabled' ?>>
  <?php foreach (Disks::UNLOCK as $k => $label): ?><option value="<?= e($k) ?>"<?= $p['unlock_method'] === $k ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select>
  <div class="form-text">Bound to the TPM, a volume opens only on this machine with its boot chain unaltered. The root volume can use the TPM at boot only where the initial filesystem is built by dracut, as on Ubuntu 26.04.</div></div>
<div class="mb-2"><label class="form-label" for="pcrs">PCRs the TPM binding is sealed to</label><input class="form-control font-monospace" id="pcrs" name="pcrs" maxlength="40" value="<?= e($p['pcrs'] !== '' ? $p['pcrs'] : '7') ?>"<?= $can ? '' : ' disabled' ?>>
  <div class="form-text">7, the Secure Boot state, survives kernel updates. Add others only where you know they will stay stable.</div></div>
<div class="mb-2"><label class="form-label" for="require_enc">Must be encrypted</label><select class="form-select" id="require_enc" name="require_enc"<?= $can ? '' : ' disabled' ?>>
  <?php foreach (Disks::REQUIRE as $k => $label): ?><option value="<?= e($k) ?>"<?= $p['require_enc'] === $k ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
<div class="mb-3"><label class="form-label" for="offline_days">Withdraw TPM unlocking after this many days out of contact</label><input class="form-control" type="number" id="offline_days" name="offline_days" min="0" max="365" value="<?= e($p['offline_days']) ?>"<?= $can ? '' : ' disabled' ?>>
  <div class="form-text">0 switches it off. Otherwise a machine kept offline that long needs its recovery key to start, which also catches a laptop left in a drawer.</div></div>
