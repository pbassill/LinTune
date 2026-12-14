<?php use LinTune\Domain\Configuration;
$range = function (array $s): string {
    return match ($s['type']) {
        'bool' => 'on or off',
        'int' => 'from ' . $s['min'] . ' to ' . $s['max'],
        'enum' => implode(', ', $s['values']),
        'list' => isset($s['values']) ? 'any of ' . implode(', ', $s['values']) : 'a list, up to ' . ($s['max_items'] ?? '?'),
        'rules' => 'firewall rules, each with its reason',
        'text' => 'text, up to ' . ($s['max_length'] ?? '?') . ' characters',
        default => 'a line of text',
    };
};
$way = fn($d) => is_array($d) ? 'strictest first: ' . implode(', ', $d) : match ($d) { 'true' => 'on', 'false' => 'off', 'higher' => 'higher', 'lower' => 'lower', default => '—' }; ?>
<h1 class="h3 mb-1">Settings catalogue</h1>
<p class="lt-lede">Every setting LinTune can manage, described as data. The profile forms are built from it, and the signing service and each agent check every value against it before anything acts on it. Where two profiles of equal standing set the same setting, the stricter value applies.</p>
<?php foreach ($domains as $domain => $settings): ?>
<h2 class="h5 mt-4" id="<?= e($domain) ?>"><?= e(Configuration::DOMAINS[$domain] ?? $domain) ?></h2>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Setting</th><th scope="col">Values</th><th scope="col">Stricter</th><th scope="col">How</th></tr></thead>
  <tbody>
  <?php foreach ($settings as $id => $s): ?>
    <tr><td><?= e($s['title']) ?><div class="small font-monospace text-body-secondary"><?= e($id) ?></div><div class="small text-body-secondary"><?= e($s['description']) ?></div>
      <?= !empty($s['function']) ? '<div class="small text-warning-emphasis"><i class="fa-solid fa-triangle-exclamation me-1" aria-hidden="true"></i>' . e($s['function']) . '</div>' : '' ?></td>
    <td class="small"><?= e($range($s)) ?></td><td class="small"><?= e($way($s['stricter'])) ?></td>
    <td class="small"><span class="font-monospace"><?= e($s['provider']) ?></span><?= !empty($s['connectivity']) ? '<div><span class="badge text-bg-info">kept after a check-in</span></div>' : '' ?><?= !empty($s['check_only']) ? '<div><span class="badge text-bg-secondary">checked only</span></div>' : '' ?></td></tr>
  <?php endforeach; ?>
  </tbody>
</table></div>
<?php endforeach; ?>
