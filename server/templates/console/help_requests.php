<?php use LinTune\Console\Ui; use LinTune\Domain\HelpDesk;
$badge = fn(string $s) => match ($s) { 'open' => 'text-bg-warning', 'answered' => 'text-bg-success', default => 'text-bg-secondary' }; ?>
<h1 class="h3 mb-1"><i class="fa-solid fa-life-ring me-2" aria-hidden="true"></i>Help requests</h1>
<p class="lt-lede">People ask for help from the LinTune app on their computer. An answer here reaches them on that computer at its next check-in, usually within five minutes, and stays there for them to read. Each request says which computer it came from, so that you can look at it, or offer remote support, from the system's page.</p>
<ul class="nav nav-pills mb-3">
  <?php foreach (['open' => 'Waiting', 'answered' => 'Answered', 'closed' => 'Closed', 'all' => 'All'] as $k => $label): ?>
  <li class="nav-item"><a class="nav-link<?= $status === $k ? ' active' : '' ?>"<?= $status === $k ? ' aria-current="page"' : '' ?> href="/help-requests?status=<?= e($k) ?>"><?= e($label) ?></a></li>
  <?php endforeach; ?>
</ul>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Asked</th><th scope="col">Person</th><th scope="col">Computer</th><th scope="col">About</th><th scope="col">Request</th><th scope="col">State</th></tr></thead>
  <tbody>
  <?php foreach ($requests as $h): ?>
    <tr><td class="small text-nowrap"><?= Ui::utc($h['created_at']) ?></td>
    <td><?= e($h['display_name']) ?><div class="small text-body-secondary font-monospace"><?= e($h['username']) ?></div></td>
    <td class="small"><a href="/systems/<?= e($h['system_id']) ?>"><?= e($h['hostname'] ?: $h['system_id']) ?></a></td>
    <td class="small"><?= e($topics[$h['topic']] ?? $h['topic']) ?></td>
    <td class="small"><a href="/help-requests/<?= e($h['id']) ?>"><?= e(mb_strimwidth(preg_replace('/\s+/', ' ', $h['message']), 0, 90, '…')) ?></a></td>
    <td><span class="badge <?= $badge($h['status']) ?>"><?= e(HelpDesk::STATUSES[$h['status']]) ?></span></td></tr>
  <?php endforeach; ?>
  <?php if ($requests === []): ?><tr><td colspan="6" class="text-body-secondary"><?= $status === 'open' ? 'Nobody is waiting for an answer.' : 'No requests here.' ?></td></tr><?php endif; ?>
  </tbody>
</table></div>
