<?php use LinTune\Console\Ui; ?>
<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
  <h1 class="h3 mb-0">Audit record</h1>
  <a class="btn btn-outline-secondary" href="/audit?verify=1"><i class="fa-solid fa-link me-1" aria-hidden="true"></i>Verify the chain</a>
</div>
<?php if ($verify !== null): ?>
  <?php if ($verify[0]): ?>
  <div class="alert alert-success" role="status"><i class="fa-solid fa-circle-check me-2" aria-hidden="true"></i>The chain is intact: all <?= e($verify[1]) ?> entries link to the one before.</div>
  <?php else: ?>
  <div class="alert alert-danger" role="alert"><i class="fa-solid fa-circle-xmark me-2" aria-hidden="true"></i>The chain is broken at entry <?= e($verify[1]) ?>. The record has been altered outside LinTune and should be investigated.</div>
  <?php endif; ?>
<?php endif; ?>
<form class="row g-2 mb-3" method="get" action="/audit" role="search">
  <div class="col-sm-5 col-lg-3"><label class="visually-hidden" for="action">Action</label><input class="form-control" id="action" name="action" value="<?= e($action) ?>" placeholder="Action, e.g. system. or auth."></div>
  <div class="col-auto"><button class="btn btn-outline-secondary" type="submit">Filter</button></div>
</form>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">#</th><th scope="col">When (UTC)</th><th scope="col">Action</th><th scope="col">By</th><th scope="col">Target</th><th scope="col">Detail</th><th scope="col">From</th></tr></thead>
  <tbody>
  <?php foreach ($rows as $r): ?>
    <tr><td class="font-monospace small"><?= e($r['seq']) ?></td><td class="text-nowrap small"><?= e(substr($r['at'], 0, 19)) ?></td><td><?= Ui::action($r['action']) ?></td>
    <td><?= e($r['actor_name']) ?> <span class="small text-body-secondary">(<?= e($r['actor_type']) ?>)</span></td>
    <td class="small"><?php if ($r['target_type'] === 'system'): ?><a href="/systems/<?= e($r['target_id']) ?>">system <?= e(substr($r['target_id'], 0, 8)) ?></a><?php else: ?><?= e($r['target_type'] . ' ' . substr($r['target_id'], 0, 8)) ?><?php endif; ?></td>
    <td class="small font-monospace text-break"><?= e($r['detail'] === '{}' ? '' : $r['detail']) ?></td><td class="small font-monospace"><?= e($r['ip']) ?></td></tr>
  <?php endforeach; ?>
  </tbody>
</table></div>
<?php if (count($rows) === 100): ?><a class="btn btn-outline-secondary" href="/audit?before=<?= e(end($rows)['seq']) ?>&amp;action=<?= e(rawurlencode($action)) ?>">Older entries</a><?php endif; ?>
