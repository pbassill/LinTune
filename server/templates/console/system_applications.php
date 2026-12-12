<?php use LinTune\Console\Ui; use LinTune\Domain\Applications; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: 'System') ?></a></li><li class="breadcrumb-item active" aria-current="page">Applications</li></ol></nav>
<h1 class="h3 mb-1">Applications on <?= e($s['hostname'] ?: $s['id']) ?></h1>
<p class="lt-lede">What every assignment that reaches this system asks of it, which one won and why, and what the agent last reported. It is a member of <?= e(implode(', ', $eff['groups'])) ?>.</p>
<?php if (!$eff['supported']): ?><div class="alert alert-warning" role="alert">This system’s agent (<?= e($s['agent_version'] ?: 'unknown version') ?>) is older than <?= e(Applications::AGENT_MIN) ?> and does not understand software policy, so none is sent to it. Update the agent from the LinTune repository.</div><?php endif; ?>
<?php if ($s['mode'] === 'observe'): ?><div class="alert alert-info" role="status">This system is in observe mode: it is sent no policy until it is taken over.</div><?php endif; ?>
<div class="table-responsive"><table class="table align-middle">
  <thead><tr><th scope="col">Application</th><th scope="col">Asks for</th><th scope="col">Decided by</th><th scope="col">Overrode</th><th scope="col">Last reported</th></tr></thead>
  <tbody>
  <?php foreach ($eff['rows'] as $r): ?>
    <tr><td><a href="/applications/<?= e($r['app']['id']) ?>"><?= e($r['app']['name']) ?></a><div class="small font-monospace"><?= e($r['app']['package']) ?></div></td>
    <td><?= Ui::intent($r['intent'], $r['mode']) ?><div class="small"><?= e(match ($r['state']) { 'present' => 'installed', 'absent' => 'removed', default => 'offered, not chosen' }) ?></div></td>
    <td class="small"><?= e($r['from']) ?></td>
    <td class="small"><?= $r['overridden'] ? e(implode('; ', $r['overridden'])) : '—' ?></td>
    <td class="small"><?php if ($r['reported']): ?><span class="badge <?= match ($r['reported']['outcome'] ?? '') { 'failed' => 'text-bg-danger', 'would_change' => 'text-bg-warning', 'changed' => 'text-bg-success', default => 'text-bg-light' } ?>"><?= e(str_replace('_', ' ', (string) ($r['reported']['outcome'] ?? ''))) ?></span> <?= e((string) ($r['reported']['detail'] ?? '')) ?><?php else: ?>—<?php endif; ?></td></tr>
  <?php endforeach; ?>
  <?php if ($eff['rows'] === []): ?><tr><td colspan="5" class="text-body-secondary">No application is assigned to this system or its groups.</td></tr><?php endif; ?>
  </tbody>
</table></div>
<?php if ($eff['repositories']): ?>
<h2 class="h5 mt-4">Repositories it was given</h2>
<ul class="small"><?php foreach ($eff['repositories'] as $r): ?><li><span class="font-monospace"><?= e($r['id']) ?></span>: <?= e(str_replace('_', ' ', (string) $r['outcome'])) ?> <?= e((string) ($r['detail'] ?? '')) ?></li><?php endforeach; ?></ul>
<?php endif; ?>
<p class="small text-body-secondary">Component policy: <?= e($eff['policy']['mode']) ?><?= $eff['policy']['allowed'] ? ', with exceptions ' . e(implode(', ', $eff['policy']['allowed'])) : '' ?>.</p>
