<?php use LinTune\Console\Ui; use LinTune\Domain\Recordings;
/** @var array $recordings @var bool $showSystem */ ?>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Started</th><?php if ($showSystem): ?><th scope="col">System</th><?php endif; ?><th scope="col">Who, as whom</th><th scope="col">Command</th><th scope="col">Lasted</th><th scope="col">Exit</th></tr></thead>
  <tbody>
  <?php foreach ($recordings as $x): ?>
    <tr><td class="small text-nowrap"><a href="/recordings/<?= e($x['id']) ?>"><?= Ui::utc($x['started_at']) ?></a></td>
    <?php if ($showSystem): ?><td class="small"><a href="/systems/<?= e($x['system_id']) ?>"><?= e($x['system_hostname']) ?></a></td><?php endif; ?>
    <td class="small"><span class="font-monospace"><?= e($x['submit_user']) ?></span> as <span class="font-monospace"><?= e($x['run_user']) ?></span><?= (int) $x['has_input'] === 1 ? ' <i class="fa-solid fa-keyboard ms-1" title="Keystrokes recorded" aria-hidden="true"></i><span class="visually-hidden">, with keystrokes</span>' : '' ?></td>
    <td class="small font-monospace text-break"><?= e(mb_strimwidth($x['command'], 0, 120, '…')) ?></td>
    <td class="small text-nowrap"><?= e(Recordings::duration($x['duration_ms'] !== null ? (int) $x['duration_ms'] : null)) ?><?= (int) $x['complete'] === 0 ? '<div class="text-body-secondary">not finished</div>' : '' ?></td>
    <td class="small"><?= $x['exit_value'] === null ? '' : e((string) $x['exit_value']) ?></td></tr>
  <?php endforeach; ?>
  <?php if ($recordings === []): ?><tr><td colspan="<?= $showSystem ? 6 : 5 ?>" class="text-body-secondary">No recordings yet.</td></tr><?php endif; ?>
  </tbody>
</table></div>
