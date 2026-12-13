<?php use LinTune\Console\Ui; use LinTune\Domain\Disks; $can = $auth->can('config.manage'); ?>
<h1 class="h3 mb-1">Disk encryption</h1>
<p class="lt-lede">LinTune manages LUKS2 volumes. For each volume it holds a key slot of its own, sealed on the system, and with it keeps a recovery key in escrow, sealed to your escrow key so that the server cannot read it, binds the volume to the TPM where the policy asks, and reports every key slot it did not make. It is given its way into a volume once, by the build's one-time passphrase or with <span class="font-monospace">sudo lintune disk handover</span> at the machine. Reading a recovery key needs a second administrator's approval, and the system replaces it afterwards.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <h2 class="h5">Systems</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">System</th><th scope="col">Policy</th><th scope="col">Encrypted volumes</th><th scope="col">Recovery keys in escrow</th><th scope="col">Bound to the TPM</th><th scope="col">Not encrypted</th></tr></thead>
      <tbody>
      <?php foreach ($estate as $s): $old = !Disks::agentSupports($s['agent_version']); ?>
        <tr><td><a href="/systems/<?= e($s['id']) ?>/disks"><?= e($s['hostname'] ?: $s['id']) ?></a> <?= Ui::classIcon($s['class']) ?></td>
        <td class="small"><?= $s['policy'] !== null ? '<a href="/disk-encryption/policies/' . e($s['policy_id']) . '">' . e($s['policy']) . '</a>' : '<span class="text-body-secondary">none</span>' ?></td>
        <td><?= $old ? '<span class="small text-body-secondary">agent before ' . e(Disks::AGENT_MIN) . '</span>' : ($s['disks_reported_at'] === null ? '<span class="small text-body-secondary">not yet reported</span>' : e($s['volumes']) . ($s['waiting'] > 0 ? ' <span class="badge text-bg-warning">' . e($s['waiting']) . ' awaiting handover</span>' : '')) ?></td>
        <td><?= $s['managed'] > 0 ? e($s['escrowed']) . ' of ' . e($s['managed']) : '' ?></td>
        <td><?= $s['managed'] > 0 ? e($s['tpm_bound']) . ($s['disk_tpm'] === 0 || $s['disk_tpm'] === '0' ? ' <span class="small text-body-secondary">(no TPM)</span>' : '') : '' ?></td>
        <td class="small"><?= $s['unencrypted'] !== null ? '<span class="' . ($s['require'] !== null && $s['require'] !== 'none' ? 'text-danger-emphasis' : 'text-body-secondary') . '">' . e($s['unencrypted']) . '</span>' : '' ?></td></tr>
      <?php endforeach; ?>
      <?php if ($estate === []): ?><tr><td colspan="6" class="text-body-secondary">No active systems.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <div class="card mb-3"><div class="card-header">Policies</div><ul class="list-group list-group-flush">
      <?php foreach ($policies as $p): ?>
      <li class="list-group-item"><a href="/disk-encryption/policies/<?= e($p['id']) ?>"><?= e($p['name']) ?></a>
        <div class="small text-body-secondary"><?= e(Disks::UNLOCK[$p['unlock_method']]) ?><?= $p['unlock_method'] === 'tpm2' ? ', PCR ' . e($p['pcrs']) : '' ?><?= (int) $p['offline_days'] > 0 ? '; withdrawn after ' . e($p['offline_days']) . ' days out of contact' : '' ?>; assigned <?= e($p['assignments']) ?> time<?= (int) $p['assignments'] === 1 ? '' : 's' ?></div></li>
      <?php endforeach; ?>
      <?php if ($policies === []): ?><li class="list-group-item text-body-secondary">No policies yet.</li><?php endif; ?>
    </ul></div>
    <?php if ($can): ?>
    <div class="card"><div class="card-header">New policy</div><div class="card-body">
      <form method="post" action="/disk-encryption/policies"><?= Ui::csrf($csrf) ?>
        <?php $p = ['name' => '', 'description' => '', 'unlock_method' => 'tpm2', 'pcrs' => '7', 'require_enc' => 'all', 'offline_days' => 0]; require __DIR__ . '/_disk_policy_form.php'; ?>
        <button class="btn btn-primary" type="submit">Create</button>
      </form>
    </div></div>
    <?php endif; ?>
  </div>
</div>
