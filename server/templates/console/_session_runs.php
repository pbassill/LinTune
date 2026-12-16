<?php use LinTune\Console\Ui;
/** @var array $runs @var bool $showSystem */
$badge = fn(string $o) => match ($o) { 'done' => 'text-bg-success', 'failed' => 'text-bg-danger', default => 'text-bg-secondary' };
$kinds = ['script' => 'Script', 'share' => 'Share', 'mail' => 'Mail account']; ?>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">When</th><?php if ($showSystem): ?><th scope="col">Workstation</th><?php endif; ?><th scope="col">Person</th><th scope="col">What</th><th scope="col">Outcome</th></tr></thead>
  <tbody>
  <?php foreach ($runs as $x): ?>
    <tr><td class="small text-nowrap"><?= Ui::utc($x['at']) ?><div class="text-body-secondary"><?= $x['phase'] === 'login' ? 'at login' : 'at logout' ?></div></td>
    <?php if ($showSystem): ?><td class="small"><a href="/systems/<?= e($x['system_id']) ?>/sessions"><?= e($x['hostname']) ?></a></td><?php endif; ?>
    <td class="small font-monospace"><?= e($x['username']) ?></td>
    <td class="small"><?= e($kinds[$x['kind']] ?? $x['kind']) ?>: <?= e($x['name']) ?><?= $x['revision'] !== null ? ' <span class="text-body-secondary">(revision ' . (int) $x['revision'] . ')</span>' : '' ?></td>
    <td class="small"><span class="badge <?= $badge($x['outcome']) ?>"><?= e(ucfirst($x['outcome'])) ?></span><?= $x['exit_value'] !== null && (int) $x['exit_value'] !== 0 ? ' exit ' . (int) $x['exit_value'] : '' ?>
      <?php if ($x['output'] !== ''): ?><details class="mt-1"><summary>Output</summary><pre class="lt-code small mb-0"><?= e($x['output']) ?></pre></details><?php endif; ?></td></tr>
  <?php endforeach; ?>
  <?php if ($runs === []): ?><tr><td colspan="<?= $showSystem ? 5 : 4 ?>" class="text-body-secondary">Nothing reported yet.</td></tr><?php endif; ?>
  </tbody>
</table></div>
