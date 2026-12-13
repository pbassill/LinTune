<?php use LinTune\Console\Ui; use LinTune\Domain\AppConfig;
$defs = AppConfig::definitions();
$badge = fn(string $st) => match ($st) {
    'compliant' => 'text-bg-success', 'changed' => 'text-bg-primary', 'different' => 'text-bg-warning', 'failed' => 'text-bg-danger', default => 'text-bg-secondary',
};
$label = fn(array $it) => $it['kind'] === 'set' ? AppConfig::keyText($it['key']) : (($it['name'] ?? '') !== '' ? $it['name'] : '(the whole file)'); ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></a></li><li class="breadcrumb-item active" aria-current="page">Application configuration</li></ol></nav>
<h1 class="h3 mb-1">Application configuration</h1>
<p class="lt-lede">What each profile assigned to <?= e($s['hostname'] ?: 'this system') ?> sets, which one wins where two set the same file or key, and what the agent last reported<?= $s['apps_reported_at'] ? ', ' . Ui::time($s['apps_reported_at']) : '' ?>.</p>
<?php if (!AppConfig::agentSupports($s['agent_version'])): ?><div class="alert alert-info" role="status">This system's agent is older than <?= e(AppConfig::AGENT_MIN) ?> and is not sent application configuration until it is updated.</div><?php endif; ?>
<?php if ($missing !== []): ?><div class="alert alert-warning" role="status"><strong>Not defined for this system:</strong> <?= e(implode(', ', array_map(fn($r, $apps) => $r . ' (' . implode(', ', array_unique($apps)) . ')', array_keys($missing), $missing))) ?>. Items that use them fail here until they are set on the <a href="/variables">variables page</a>.</div><?php endif; ?>
<?php foreach ($resolved as $app => $slots): $rep = $reported[$app] ?? null; $repItems = [];
    foreach ($rep['items'] ?? [] as $ri) { $repItems[$ri['target'] . "\0" . $ri['item']] = $ri; } ?>
<div class="card mb-3"><div class="card-header d-flex justify-content-between align-items-center gap-2"><span><?= e($defs[$app]['title'] ?? $app) ?></span>
  <?php if ($rep): ?><span><span class="badge <?= $badge($rep['state']) ?>"><?= e(str_replace('_', ' ', $rep['state'])) ?></span> <span class="small text-body-secondary"><?= e($rep['detail']) ?></span></span><?php else: ?><span class="small text-body-secondary">not yet reported</span><?php endif; ?></div>
  <div class="table-responsive"><table class="table table-sm align-middle mb-0">
    <thead><tr><th scope="col">Where</th><th scope="col">Item</th><th scope="col">From</th><th scope="col">State</th></tr></thead><tbody>
    <?php foreach ($slots as $r): $w = $r['winner']; $it = $w['item']; $t = $defs[$app]['targets'][$it['target']] ?? null; $ri = $repItems[$it['target'] . "\0" . $label($it)] ?? null; ?>
      <tr><td class="small"><?= e($t['title'] ?? $it['target']) ?></td>
      <td><span class="font-monospace small"><?= e($label($it)) ?></span><?= $it['kind'] === 'set' ? (!empty($it['remove']) ? ' <span class="small text-body-secondary">removed</span>' : ' = <span class="font-monospace small">' . e(mb_strimwidth(is_string($it['value']) ? $it['value'] : (string) json_encode($it['value'], JSON_UNESCAPED_SLASHES), 0, 80, '…')) . '</span>') : ' <span class="small text-body-secondary">' . e(AppConfig::KINDS[$it['kind']]) . '</span>' ?>
        <?php if ($ri && ($ri['files'] ?? []) !== []): ?><div class="small text-body-secondary font-monospace"><?= e(implode(', ', $ri['files'])) ?></div><?php endif; ?></td>
      <td class="small"><a href="/app-config/<?= e($w['profile_id']) ?>"><?= e($w['profile']) ?></a> <span class="badge <?= $w['mode'] === 'enforce' ? 'text-bg-primary' : 'text-bg-secondary' ?>"><?= e($w['mode']) ?></span>
        <?php foreach ($r['others'] as $o): ?><div class="text-body-secondary">also <?= e($o['profile']) ?><?= $o['conflict'] ? ' <span class="badge text-bg-warning">conflict</span>' : '' ?></div><?php endforeach; ?></td>
      <td class="small"><?= $ri ? '<span class="badge ' . $badge($ri['state']) . '">' . e(str_replace('_', ' ', $ri['state'])) . '</span>' . ($ri['detail'] !== '' ? '<div class="text-body-secondary">' . e($ri['detail']) . '</div>' : '') : '<span class="text-body-secondary">not yet reported</span>' ?></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
</div>
<?php endforeach; ?>
<?php if ($resolved === []): ?><p class="text-body-secondary">No application configuration is assigned to this system.</p><?php endif; ?>

<div class="row g-4 mt-1">
  <div class="col-xl-6">
    <h2 class="h5">Variables in force</h2>
    <table class="table table-sm align-middle"><thead><tr><th scope="col">Name</th><th scope="col">Set for</th></tr></thead><tbody>
    <?php foreach ($variables as $v): ?><tr><td class="font-monospace small"><?= e(($v['kind'] === 'secret' ? 'secret.' : 'var.') . $v['name']) ?></td>
      <td class="small"><?= e(['tenant' => 'every system', 'group' => 'a group it is in', 'system' => 'this system'][$v['scope_type']]) ?><?= $v['kind'] === 'secret' ? ', sealed' : '' ?></td></tr><?php endforeach; ?>
    <?php if ($variables === []): ?><tr><td colspan="2" class="text-body-secondary">None.</td></tr><?php endif; ?>
    </tbody></table>
    <p class="small text-body-secondary"><?= $s['secrets_key'] ? 'Secrets are sealed to this system\'s key ' . e(substr(hash('sha256', (string) base64_decode((string) $s['secrets_key'])), 0, 16)) . '.' : 'This system has not reported its key for secrets yet; it does so with its first application configuration report.' ?></p>
  </div>
  <div class="col-xl-6">
    <h2 class="h5">Recent events</h2>
    <ul class="list-group small">
    <?php foreach ($events as $ev): ?><li class="list-group-item"><span class="badge <?= $ev['kind'] === 'failed' ? 'text-bg-danger' : 'text-bg-warning' ?>"><?= e($ev['kind']) ?></span> <?= Ui::time($ev['at']) ?>: <?= e(implode(', ', $ev['items'])) ?><?= $ev['detail'] !== '' ? '<div class="text-body-secondary">' . e($ev['detail']) . '</div>' : '' ?></li><?php endforeach; ?>
    <?php if ($events === []): ?><li class="list-group-item text-body-secondary">None.</li><?php endif; ?>
    </ul>
  </div>
</div>
