<?php use LinTune\Console\Ui; use LinTune\Domain\Disks;
$state = ['managed' => ['text-bg-success', 'managed'], 'awaiting_handover' => ['text-bg-warning', 'awaiting handover'], 'unmanaged' => ['text-bg-secondary', 'no policy'],
    'luks1' => ['text-bg-warning', 'LUKS1'], 'failed' => ['text-bg-danger', 'failed']];
$tpm = ['enrolled' => 'bound', 'at_next_start' => 'bound, from the next start', 'not_at_boot' => 'not usable at boot', 'unavailable' => 'no TPM', 'withdrawn' => 'withdrawn', 'not_wanted' => 'not used'];
$kinds = ['handover' => 'Handed over', 'recovery_enrolled' => 'Recovery key made', 'recovery_rotated' => 'Recovery key replaced', 'recovery_broken' => 'Recovery key stopped working',
    'tpm_enrolled' => 'Bound to the TPM', 'tpm_withdrawn' => 'TPM binding withdrawn', 'failed' => 'Failed']; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: 'System') ?></a></li><li class="breadcrumb-item active" aria-current="page">Disks</li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-hard-drive me-2" aria-hidden="true"></i>Disks of <?= e($s['hostname'] ?: $s['id']) ?></h1>
<p class="lt-lede"><?= $policy !== null ? 'Policy <a href="/disk-encryption/policies/' . e($policy['id']) . '">' . e($policy['name']) . '</a>.' : 'No disk encryption policy applies to this system.' ?>
<?= $s['disks_reported_at'] ? ' Last reported ' . Ui::time($s['disks_reported_at']) . '.' : '' ?><?= $s['disk_tpm'] !== null ? ($s['disk_tpm'] ? ' It has a TPM 2.0.' : ' It has no TPM.') : '' ?><?= $s['disk_initrd'] ? ' Its initial filesystem is built by ' . e($s['disk_initrd']) . '.' : '' ?>
<?= !Disks::agentSupports($s['agent_version']) ? ' <strong>Its agent is older than ' . e(Disks::AGENT_MIN) . ' and does not manage disks.</strong>' : '' ?></p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>

<?php foreach ($volumes as $v): [$cls, $label] = $state[$v['state']]; ?>
<div class="card mb-3" id="vol-<?= e($v['uuid']) ?>"><div class="card-header d-flex flex-wrap gap-2 align-items-center">
  <span class="fw-semibold font-monospace"><?= e($v['device']) ?></span><span class="badge <?= $cls ?>"><?= e($label) ?></span>
  <span class="small text-body-secondary"><?= $v['mounts'] ? e(implode(', ', $v['mounts'])) : 'not mounted' ?><?= $v['root'] ? ', the root filesystem' : '' ?> · LUKS<?= e($v['luks']) ?> <?= e($v['cipher']) ?></span></div>
  <div class="card-body">
    <?php if ($v['detail'] !== ''): ?><p class="small mb-2"><?= e($v['detail']) ?></p><?php endif; ?>
    <dl class="row small mb-2">
      <dt class="col-sm-3">Key slots</dt><dd class="col-sm-9"><?php foreach ($v['slots'] as $k): ?><span class="badge <?= $k['owner'] === 'lintune' ? 'text-bg-primary' : 'text-bg-secondary' ?> me-1"><?= e($k['id']) ?>: <?= e($k['type']) ?><?= $k['owner'] === 'lintune' ? '' : ', not LinTune’s' ?></span><?php endforeach; ?></dd>
      <dt class="col-sm-3">Recovery key</dt><dd class="col-sm-9"><?php if ($v['recovery_slot'] > 0): ?>slot <?= e($v['recovery_slot']) ?>, <?= $v['recovery_in_escrow'] ? 'in escrow' . ($v['escrow'] ? ' since ' . Ui::utc($v['escrow']['deposited_at']) : '') . ($v['recovery_proved'] ? '; last found unchanged ' . Ui::time($v['recovery_proved']) : '') : '<span class="text-warning-emphasis">waiting to reach escrow</span>' ?><?php else: ?><span class="text-body-secondary">none yet</span><?php endif; ?></dd>
      <dt class="col-sm-3">TPM</dt><dd class="col-sm-9"><?= e($tpm[$v['tpm']]) ?><?= $v['tpm_detail'] !== '' ? ': ' . e($v['tpm_detail']) : '' ?></dd>
    </dl>
    <?php if ($v['escrow'] !== null && $auth->can('breakglass.request')): ?>
    <details><summary class="small">Read the recovery key</summary>
      <form class="mt-2" method="post" action="/systems/<?= e($s['id']) ?>/disks/retrieve"><?= Ui::csrf($csrf) ?><input type="hidden" name="uuid" value="<?= e($v['uuid']) ?>">
        <label class="form-label small" for="reason-<?= e($v['uuid']) ?>">Why is it needed?</label>
        <input class="form-control mb-2" id="reason-<?= e($v['uuid']) ?>" name="reason" minlength="10" maxlength="300" required>
        <button class="btn btn-sm btn-outline-danger" type="submit">Ask for the recovery key</button>
        <span class="small text-body-secondary ms-2">A second global administrator approves; the key is shown once, and replaced afterwards.</span>
      </form></details>
    <?php endif; ?>
  </div></div>
<?php endforeach; ?>
<?php if ($volumes === []): ?><p class="text-body-secondary">No encrypted volumes reported.</p><?php endif; ?>

<?php if ($unencrypted !== []): ?>
<h2 class="h5 mt-4">Not encrypted</h2>
<ul class="list-group small mb-4"><?php foreach ($unencrypted as $u): ?><li class="list-group-item"><span class="font-monospace"><?= e($u['mount']) ?></span> on <span class="font-monospace"><?= e($u['device']) ?></span> <?= $u['fstype'] !== '' ? '(' . e($u['fstype']) . ')' : '' ?></li><?php endforeach; ?></ul>
<?php endif; ?>

<?php if ($retrievals !== []): ?>
<h2 class="h5 mt-4">Recovery keys read</h2>
<ul class="list-unstyled small"><?php foreach ($retrievals as $x): ?><li><a href="/disk-retrievals/<?= e($x['id']) ?>"><?= Ui::utc($x['requested_at']) ?></a>, <?= e($x['requested_by_name']) ?>: <?= e($x['state']) ?>. <?= e($x['reason']) ?></li><?php endforeach; ?></ul>
<?php endif; ?>

<h2 class="h5 mt-4">What the agent did</h2>
<ul class="list-group small">
  <?php foreach ($events as $ev): ?><li class="list-group-item"><strong><?= e($kinds[$ev['kind']] ?? $ev['kind']) ?></strong>, <?= Ui::utc($ev['at']) ?>: <?= e($ev['detail']) ?></li><?php endforeach; ?>
  <?php if ($events === []): ?><li class="list-group-item text-body-secondary">Nothing yet.</li><?php endif; ?>
</ul>
