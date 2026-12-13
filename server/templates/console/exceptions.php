<?php use LinTune\Console\Ui;
$can = $auth->can('config.manage');
$states = ['pending' => ['text-bg-warning', 'waiting for approval'], 'approved' => ['text-bg-success', 'in force'], 'expired' => ['text-bg-secondary', 'expired'],
    'revoked' => ['text-bg-secondary', 'ended early'], 'rejected' => ['text-bg-secondary', 'rejected']]; ?>
<h1 class="h3 mb-1">Exceptions</h1>
<p class="lt-lede">An exception disapplies one setting of a standard configuration for one system or group. It records the reason, the person who owns the risk and an expiry date, and takes effect only once a second administrator approves it on the <a href="/approvals">approvals page</a>. The owner is told by mail a week before it ends; when it ends, the setting is enforced again. Ask for one from a standard's readiness view.</p>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Setting</th><th scope="col">Applies to</th><th scope="col">Reason</th><th scope="col">Owner of the risk</th><th scope="col">Ends</th><th scope="col">State</th><th scope="col"><span class="visually-hidden">Action</span></th></tr></thead>
  <tbody>
  <?php foreach ($exceptions as $x): [$cls, $label] = $states[$x['state']]; ?>
    <tr><td><?= e($catalogue[$x['setting_id']]['title'] ?? $x['setting_id']) ?><div class="small text-body-secondary"><?= e($standards[$x['standard']]['name'] ?? $x['standard']) ?> · <span class="font-monospace"><?= e($x['setting_id']) ?></span></div></td>
    <td><?= e($x['target_type'] === 'group' ? 'group ' : 'system ') ?><?= e($x['target_name'] ?? '?') ?></td>
    <td class="small"><?= e($x['reason']) ?><div class="text-body-secondary">asked by <?= e($x['requested_by_name']) ?>, <?= Ui::utc($x['requested_at']) ?></div></td>
    <td><?= e($x['owner_name']) ?></td><td class="small text-nowrap"><?= e(substr((string) $x['expires_at'], 0, 10)) ?></td>
    <td><span class="badge <?= $cls ?>"><?= e($label) ?></span></td>
    <td class="text-end"><?php if ($can && in_array($x['state'], ['pending', 'approved'], true)): ?><form method="post" action="/configuration/exceptions/<?= e($x['id']) ?>/revoke"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger text-nowrap" type="submit" data-confirm="<?= $x['state'] === 'pending' ? 'Withdraw this request?' : 'End this exception now? The setting is enforced again at the next check-in.' ?>"><?= $x['state'] === 'pending' ? 'Withdraw' : 'End now' ?></button></form><?php endif; ?></td></tr>
  <?php endforeach; ?>
  <?php if ($exceptions === []): ?><tr><td colspan="7" class="text-body-secondary">No exceptions.</td></tr><?php endif; ?>
  </tbody>
</table></div>
