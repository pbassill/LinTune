<?php use LinTune\Console\Ui;
$codeField = fn(string $id) => '<label class="visually-hidden" for="' . e($id) . '">Your authenticator code</label><input class="form-control form-control-sm font-monospace lt-code-input" id="' . e($id) . '" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" placeholder="Your code" required>';
?>
<h1 class="h3 mb-1">Approvals</h1>
<p class="lt-lede">Changes that give root need two people: one global administrator asks, and a different one approves with a fresh authenticator code. A request lapses after seven days.</p>
<div class="table-responsive"><table class="table align-middle">
  <thead><tr><th scope="col">Waiting for approval</th><th scope="col">Asked by</th><th scope="col">When</th><th scope="col"><span class="visually-hidden">Decision</span></th></tr></thead>
  <tbody><?php foreach ($pending as $p): $own = $p['requested_by'] === $admin['id']; ?>
    <tr><td><?= e($p['summary']) ?><div class="small text-body-secondary"><?= e($kinds[$p['kind']] ?? $p['kind']) ?></div></td><td><?= e($p['requested_by_name']) ?></td><td class="small"><?= Ui::utc($p['requested_at']) ?></td>
    <td class="text-end"><?php if ($auth->can('access.approve')): ?>
      <div class="d-flex flex-wrap gap-2 justify-content-end">
      <?php if (!$own): ?><form class="d-flex gap-2" method="post" action="/approvals/<?= e($p['id']) ?>/approve"><?= Ui::csrf($csrf) ?><?= $codeField('code-a-' . $p['id']) ?><button class="btn btn-sm btn-success text-nowrap" type="submit">Approve</button></form>
      <?php else: ?><span class="small text-body-secondary align-self-center">You asked; another administrator approves.</span><?php endif; ?>
      <form class="d-flex gap-2" method="post" action="/approvals/<?= e($p['id']) ?>/reject"><?= Ui::csrf($csrf) ?><?= $codeField('code-r-' . $p['id']) ?><button class="btn btn-sm btn-outline-danger" type="submit"><?= $own ? 'Withdraw' : 'Reject' ?></button></form>
      </div>
    <?php endif; ?></td></tr>
  <?php endforeach; ?>
  <?php if ($pending === []): ?><tr><td colspan="4" class="text-body-secondary">Nothing is waiting.</td></tr><?php endif; ?></tbody>
</table></div>
<h2 class="h5 mt-4">Recently decided</h2>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Request</th><th scope="col">Asked by</th><th scope="col">Decided by</th><th scope="col">Decision</th><th scope="col">When</th></tr></thead>
  <tbody><?php foreach ($decided as $p): ?>
    <tr><td><?= e($p['summary']) ?></td><td><?= e($p['requested_by_name']) ?></td><td><?= e($p['decided_by_name'] ?? '') ?></td>
    <td><?= $p['state'] === 'approved' ? '<span class="badge text-bg-success">Approved</span>' : '<span class="badge text-bg-secondary">Rejected</span>' ?></td><td class="small"><?= Ui::utc($p['decided_at']) ?></td></tr>
  <?php endforeach; ?>
  <?php if ($decided === []): ?><tr><td colspan="5" class="text-body-secondary">None yet.</td></tr><?php endif; ?></tbody>
</table></div>
