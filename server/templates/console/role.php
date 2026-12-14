<?php use LinTune\Console\Ui;
$r = $plan['role'];
$action = [
    'present' => ['text-bg-success', 'in place'],
    'assign' => ['text-bg-primary', 'to assign'],
    'add' => ['text-bg-primary', 'to add and assign'],
    'blocked' => ['text-bg-warning', 'waits for its repository'],
    'conflict' => ['text-bg-danger', 'assigned otherwise here'],
    'listed' => ['text-bg-light border', 'listed'],
];
$byNeed = [];
foreach ($plan['items'] as $row) {
    $byNeed[$row['role']][$row['item']['need']][] = $row;
}
$todo = count(array_filter($plan['items'], fn($i) => in_array($i['action'], ['add', 'assign'], true)))
    + ($plan['group'] === null ? 1 : 0) + count($plan['universe'])
    + count(array_filter($plan['profiles'], fn($p) => $p['id'] === null || !$p['assigned']))
    + count(array_filter($plan['standards'], fn($s) => !$s['assigned']))
    + count(array_filter($plan['login'], fn($l) => !$l['granted'])); ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/roles">Roles</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($r['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($r['name']) ?> <span class="badge text-bg-secondary align-middle"><?= e($r['class']) ?></span></h1>
<p class="lt-lede"><?= e($r['description']) ?><?php if (count($plan['chain']) > 1): ?> It carries everything of the <?= e(implode(' and the ', array_map(fn($c) => $c['name'], array_slice($plan['chain'], 0, -1)))) ?> as well.<?php endif; ?></p>
<?php if ($error !== null): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if ($done !== null): ?>
<div class="alert alert-success" role="status"><p class="fw-semibold mb-1"><i class="fa-solid fa-circle-check me-2" aria-hidden="true"></i>The role has been adopted.</p>
  <ul class="mb-0 small"><?php foreach ($done as $line): ?><li><?= e($line) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <?php foreach ($byNeed as $roleName => $needs): ?>
    <h2 class="h5 mt-2"><?= e(count($byNeed) > 1 ? 'From the ' . $roleName : 'Tooling') ?></h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Need</th><th scope="col">Tool</th><th scope="col">Source</th><th scope="col">Here</th></tr></thead>
      <tbody>
      <?php foreach ($needs as $need => $rows): foreach ($rows as $i => $row): $it = $row['item']; [$cls, $label] = $action[$row['action']]; ?>
        <tr>
          <td class="small"><?= $i === 0 ? e($need) : '' ?></td>
          <td><?= e($it['name']) ?><?php if (isset($it['package'])): ?> <span class="font-monospace small text-body-secondary"><?= e($it['package']) ?></span><?php endif; ?>
            <?php if (!empty($it['note'])): ?><div class="small text-body-secondary"><?= e($it['note']) ?></div><?php endif; ?></td>
          <td class="small text-nowrap"><?= e($sources[$row['kind']] ?? $row['kind']) ?></td>
          <td><span class="badge <?= e($cls) ?>"><?= e($label) ?></span><?php if ($row['app'] !== null): ?> <a class="small" href="/applications/<?= e($row['app']['id']) ?>">open</a><?php endif; ?></td>
        </tr>
      <?php endforeach; endforeach; ?>
      </tbody>
    </table></div>
    <?php endforeach; ?>
  </div>
  <div class="col-xl-4">
    <div class="card mb-4"><div class="card-header">The role here</div><div class="card-body small">
      <h2 class="h6">System group</h2>
      <p><?php if ($plan['group'] === null): ?><?= e($r['group']) ?>, to be made.<?php else: ?><a href="/groups/<?= e($plan['group']['id']) ?>"><?= e($plan['group']['name']) ?></a><?php endif; ?></p>
      <?php if ($plan['repositories'] !== []): ?>
      <h2 class="h6">Publishers' repositories</h2>
      <ul class="list-unstyled">
        <?php foreach ($plan['repositories'] as $rid => $x): $d = $x['def']; ?>
        <li class="mb-2"><?= e($d['title']) ?>, from <?= e($d['publisher']) ?>:
          <?php if ($x['here'] !== null): ?><span class="badge text-bg-success">added as <?= e($x['here']['name']) ?></span>
          <?php else: ?><span class="badge text-bg-warning">not added</span>
          <div class="text-body-secondary">Add it under <a href="/repositories">Repositories</a> with the address <span class="font-monospace user-select-all"><?= e($d['uri']) ?></span>, suite <span class="font-monospace"><?= e($d['suites']) ?></span><?= $d['components'] !== '' ? ', component <span class="font-monospace">' . e($d['components']) . '</span>' : '' ?>, and the publisher's key from <span class="font-monospace user-select-all"><?= e($d['key_url']) ?></span>, after checking its fingerprint against <a href="<?= e($d['instructions']) ?>" rel="noopener noreferrer">the publisher's instructions</a>. The signing service's operator must name the same key.</div>
          <?php endif; ?></li>
        <?php endforeach; ?>
      </ul>
      <?php endif; ?>
      <?php if ($plan['universe'] !== []): ?>
      <h2 class="h6">Universe packages to admit</h2>
      <p>Adoption adds these to the <a href="/applications">component policy</a>'s packages approved by name, where a critical or high flaw without a free fix is raised like any other: <span class="font-monospace"><?= e(implode(' ', $plan['universe'])) ?></span>.</p>
      <?php endif; ?>
      <h2 class="h6">Configuration</h2>
      <ul class="list-unstyled">
        <?php foreach ($plan['profiles'] as $p): ?>
        <li>The profile <?= $p['id'] !== null ? '<a href="/configuration/profiles/' . e($p['id']) . '">' . e($p['def']['name']) . '</a>' : e($p['def']['name']) ?>,
          <?= e(count($p['def']['settings'])) ?> settings: <?= $p['id'] === null ? 'to be made and assigned' : ($p['assigned'] ? 'assigned' : 'to be assigned; your revision is kept') ?></li>
        <?php endforeach; ?>
        <?php foreach ($plan['standards'] as $sid => $s): ?>
        <li><?= e($s['name']) ?>: <?= $s['assigned'] ? 'assigned' : 'to be assigned in audit mode' ?></li>
        <?php endforeach; ?>
        <?php if ($plan['profiles'] === [] && $plan['standards'] === []): ?><li class="text-body-secondary">None.</li><?php endif; ?>
      </ul>
      <h2 class="h6">Who may log in</h2>
      <ul class="list-unstyled mb-0">
        <?php foreach ($plan['login'] as $name => $l): ?>
        <li>The user group <?= e($name) ?>: <?= $l['granted'] ? 'may log in' : ($l['group'] === null ? 'to be made and granted' : 'to be granted') ?><?= !$l['granted'] && !$mayGrant ? ', by an administrator who manages access' : '' ?></li>
        <?php endforeach; ?>
        <?php if ($plan['login'] === []): ?><li class="text-body-secondary">No one: there is no interactive login.</li><?php endif; ?>
      </ul>
    </div></div>
    <?php if ($mayAdopt): ?>
    <form method="post" action="/roles/<?= e($r['id']) ?>/adopt" class="card"><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <p class="small"><?= $todo === 0 ? 'Everything the role carries is in place.' : 'Adopting adds what is marked to add, makes nothing twice and changes nothing already here. Applications are required for the group in enforce mode, so its machines install them at their next check-in; standards start in audit mode.' ?></p>
      <div class="d-flex flex-wrap gap-2"><?= Ui::stepUp('code-role') ?><button class="btn btn-primary" type="submit"<?= $todo === 0 ? ' disabled' : '' ?>><?= $plan['group'] === null ? 'Adopt the role' : 'Add what is missing' ?></button></div>
    </div></form>
    <?php endif; ?>
  </div>
</div>
