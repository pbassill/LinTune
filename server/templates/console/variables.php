<?php use LinTune\Console\Ui; use LinTune\Domain\AppConfig;
$can = $auth->can('config.manage');
$scope = fn(array $v) => match ($v['scope_type']) { 'tenant' => 'Every system', 'group' => 'Group ' . ($v['scope_name'] ?? '?'), default => 'System ' . ($v['scope_name'] ?? '?') };
$shown = function ($v): string {
    $text = is_array($v) ? (string) json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : AppConfig::valueForm($v)[1];
    return mb_strimwidth(str_replace("\n", ' ⏎ ', $text), 0, 120, '…');
}; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/app-config">Application configuration</a></li><li class="breadcrumb-item active" aria-current="page">Variables and secrets</li></ol></nav>
<h1 class="h3 mb-1">Variables and secrets</h1>
<p class="lt-lede">Templates and values take their values from variables, as <span class="font-monospace">{{var.name}}</span>. A variable set for one system wins over one set for a group, a group of higher priority over a lower, and a group over every system. A secret, used as <span class="font-monospace">{{secret.name}}</span>, is sealed to the signing service's key the moment the console receives it, and is never stored or shown in the clear: the signing service seals it again to the key of each system that needs it, so that a secret read from one system's manifest is of no use on another.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Name</th><th scope="col">For</th><th scope="col">Value</th><th scope="col">Changed</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($variables as $v): ?>
        <tr><td><span class="font-monospace"><?= e(($v['kind'] === 'secret' ? 'secret.' : 'var.') . $v['name']) ?></span><?= $v['description'] !== '' ? '<div class="small text-body-secondary">' . e($v['description']) . '</div>' : '' ?></td>
        <td class="small"><?= e($scope($v)) ?></td>
        <td class="small font-monospace"><?= $v['kind'] === 'secret' ? '<span class="badge text-bg-secondary"><i class="fa-solid fa-lock me-1" aria-hidden="true"></i>sealed, version ' . e($v['version']) . '</span>' : e($shown($v['value'])) ?></td>
        <td class="small"><?= e($v['updated_by']) ?>, <?= Ui::time($v['updated_at']) ?></td>
        <td><?php if ($can): ?><form method="post" action="/variables/<?= e($v['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete <?= e($v['name']) ?> here? Templates that use it fail on the systems it was set for until it is set again.">Delete</button></form><?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($variables === []): ?><tr><td colspan="5" class="text-body-secondary">No variables yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <?php if ($can): $f = $form; ?>
    <div class="card mb-3"><div class="card-header">Set a variable</div><div class="card-body">
      <form method="post" action="/variables"><?= Ui::csrf($csrf) ?><input type="hidden" name="kind" value="value">
        <div class="mb-2"><label class="form-label" for="v-name">Name</label><input class="form-control font-monospace" id="v-name" name="name" maxlength="40" pattern="[a-z][a-z0-9_]{0,39}" value="<?= e(($f['kind'] ?? '') !== 'secret' ? ($f['name'] ?? '') : '') ?>" required><div class="form-text">Setting a name that exists for the same systems changes it.</div></div>
        <?php require __DIR__ . '/_variable_scope.php'; ?>
        <div class="mb-2"><label class="form-label" for="v-type">Kind of value</label><select class="form-select" id="v-type" name="type"><?php foreach (AppConfig::VALUE_TYPES as $k => $label): ?><option value="<?= e($k) ?>"<?= ($f['type'] ?? '') === $k ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="v-value">Value</label><textarea class="form-control font-monospace" id="v-value" name="value" rows="3"><?= e(($f['kind'] ?? '') !== 'secret' ? ($f['value'] ?? '') : '') ?></textarea></div>
        <div class="mb-3"><label class="form-label" for="v-desc">Description</label><input class="form-control" id="v-desc" name="description" maxlength="200"></div>
        <button class="btn btn-primary" type="submit">Save</button>
      </form>
    </div></div>
    <div class="card"><div class="card-header"><i class="fa-solid fa-lock me-2" aria-hidden="true"></i>Set a secret</div><div class="card-body">
      <?php if (!$secretsKey): ?><div class="alert alert-warning small" role="status">The signing service has no secrets key for this tenant, or the worker has not reported it yet. Its operator makes one with <span class="font-monospace">lintune-rootkey secrets-init</span>.</div><?php endif; ?>
      <form method="post" action="/variables" autocomplete="off"><?= Ui::csrf($csrf) ?><input type="hidden" name="kind" value="secret">
        <div class="mb-2"><label class="form-label" for="s-name">Name</label><input class="form-control font-monospace" id="s-name" name="name" maxlength="40" pattern="[a-z][a-z0-9_]{0,39}" value="<?= e(($f['kind'] ?? '') === 'secret' ? ($f['name'] ?? '') : '') ?>" required></div>
        <?php $prefix = 's'; require __DIR__ . '/_variable_scope.php'; unset($prefix); ?>
        <div class="mb-2"><label class="form-label" for="s-secret">Secret</label><input class="form-control font-monospace" type="password" id="s-secret" name="secret" maxlength="4096" autocomplete="new-password" required><div class="form-text">It cannot be shown again, by anyone. To change it, set it again.</div></div>
        <div class="mb-3"><label class="form-label" for="s-desc">Description</label><input class="form-control" id="s-desc" name="description" maxlength="200"></div>
        <button class="btn btn-primary" type="submit"<?= $secretsKey ? '' : ' disabled' ?>>Seal and save</button>
      </form>
    </div></div>
    <?php endif; ?>
  </div>
</div>
