<?php use LinTune\Console\Ui; use LinTune\Domain\Configuration;
$badge = function (?array $r): string {
    if ($r === null) {
        return '<span class="badge text-bg-secondary">not yet reported</span>';
    }
    [$cls, $label] = match ($r['state']) {
        'compliant' => ['text-bg-success', 'in effect'],
        'changed' => ['text-bg-success', 'changed to this'],
        'provisional' => ['text-bg-info', 'provisional'],
        'different' => [$r['mode'] === 'audit' ? 'text-bg-warning' : 'text-bg-danger', $r['mode'] === 'audit' ? 'differs' : 'not in effect'],
        'failed' => ['text-bg-danger', 'failed'],
        'reverted' => ['text-bg-danger', 'reversed'],
        'pending_restart' => ['text-bg-warning', 'at next start'],
        'not_applicable' => ['text-bg-secondary', 'not applicable'],
        default => ['text-bg-secondary', 'unknown'],
    };
    return '<span class="badge ' . $cls . '">' . e($label) . '</span>';
};
$scope = fn(array $w) => match ($w['scope']) { 'tenant' => 'every system', 'group' => 'a group', default => 'this system' };
$kinds = ['drift' => 'Changed by hand', 'corrected' => 'Put right', 'reverted' => 'Reversed', 'confirmed' => 'Confirmed', 'failed' => 'Failed']; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: 'System') ?></a></li><li class="breadcrumb-item active" aria-current="page">Configuration</li></ol></nav>
<h1 class="h3 mb-1">Effective configuration of <?= e($s['hostname'] ?: $s['id']) ?></h1>
<p class="lt-lede">Every setting in force on this system, where it comes from, what overrides what, and what the agent last found<?= $s['settings_reported_at'] ? ' (' . Ui::time($s['settings_reported_at']) . ')' : '' ?>.<?= !Configuration::agentSupports($s['agent_version']) ? ' <strong>This system\'s agent is older than ' . e(Configuration::AGENT_MIN) . ' and is sent no settings.</strong>' : '' ?></p>

<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Setting</th><th scope="col">Value</th><th scope="col">From</th><th scope="col">On the system</th></tr></thead>
  <tbody>
  <?php foreach ($resolved as $id => $r): $def = $catalogue[$id]; $w = $r['winner']; $rep = $reported[$id] ?? null; ?>
    <tr><td><?= e($def['title']) ?><div class="small font-monospace text-body-secondary"><?= e($id) ?></div></td>
    <td class="small font-monospace"><?= nl2br(e(mb_strimwidth(Configuration::display($def, $w['value']), 0, 300, '…'))) ?></td>
    <td class="small"><a href="<?= $w['standard'] !== null ? '/configuration/standard-assignments/' . e($w['assignment_id']) : '/configuration/profiles/' . e($w['profile_id']) ?>"><?= e($w['profile']) ?></a>, for <?= e($scope($w)) ?> <span class="badge <?= $w['mode'] === 'enforce' ? 'text-bg-primary' : 'text-bg-secondary' ?>"><?= e($w['mode']) ?></span>
      <?php foreach ($r['others'] as $o): ?><div class="text-body-secondary"><?= $o['conflict'] ? '<span class="badge text-bg-warning">overridden</span> ' : 'also ' ?><?= e($o['profile']) ?>: <span class="font-monospace"><?= e(mb_strimwidth(Configuration::display($def, $o['value']), 0, 40, '…')) ?></span></div><?php endforeach; ?></td>
    <td class="small"><?= $badge($rep) ?><?php if ($rep !== null && $rep['current'] !== null && $rep['state'] !== 'compliant'): ?><div class="font-monospace text-body-secondary">found: <?= e(mb_strimwidth((string) $rep['current'], 0, 60, '…')) ?></div><?php endif; ?><?= $rep !== null && $rep['detail'] ? '<div class="text-body-secondary">' . e($rep['detail']) . '</div>' : '' ?></td></tr>
  <?php endforeach; ?>
  <?php if ($resolved === []): ?><tr><td colspan="4" class="text-body-secondary">No profile reaches this system.</td></tr><?php endif; ?>
  </tbody>
</table></div>

<?php if ($exceptions !== []): ?>
<h2 class="h5 mt-4">Exceptions in force</h2>
<ul class="list-group small">
  <?php foreach ($exceptions as $x): ?>
  <li class="list-group-item"><strong><?= e($catalogue[$x['setting_id']]['title'] ?? $x['setting_id']) ?></strong> is not set by <?= e(\LinTune\Domain\Standards::all()[$x['standard']]['name'] ?? $x['standard']) ?> on this <?= e($x['target_type']) ?> until <?= e(substr((string) $x['expires_at'], 0, 10)) ?>. <?= e($x['owner']) ?> owns the risk. <span class="text-body-secondary"><?= e($x['reason']) ?></span></li>
  <?php endforeach; ?>
</ul>
<?php endif; ?>

<h2 class="h5 mt-4">What the agent noticed</h2>
<ul class="list-group small">
  <?php foreach ($events as $ev): $ids = json_decode((string) $ev['settings'], true) ?: []; ?>
  <li class="list-group-item"><strong><?= e($kinds[$ev['kind']] ?? $ev['kind']) ?></strong>, <?= Ui::utc($ev['at']) ?>: <?= e($ev['detail']) ?><?= $ids ? '<div class="font-monospace text-body-secondary">' . e(implode(', ', $ids)) . '</div>' : '' ?></li>
  <?php endforeach; ?>
  <?php if ($events === []): ?><li class="list-group-item text-body-secondary">Nothing yet.</li><?php endif; ?>
</ul>
