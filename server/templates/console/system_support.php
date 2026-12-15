<?php use LinTune\Console\Ui; use LinTune\Domain\Support;
$can = $auth->can('support.open');
$host = $s['hostname'] ?: $s['id'];
$workstation = ($s['class'] ?? '') === 'workstation';
$badge = fn(string $st) => match ($st) { 'connected' => 'text-bg-primary', 'granted', 'requested' => 'text-bg-info', 'failed' => 'text-bg-danger', default => 'text-bg-secondary' }; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($host) ?></a></li><li class="breadcrumb-item active" aria-current="page">Remote support</li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-headset me-2" aria-hidden="true"></i>Remote support for <?= e($host) ?></h1>
<p class="lt-lede">No managed system listens on the network for support. A session lets this system connect out to LinTune's relay, and a sysadmin connect to it from the other side, for the time you choose. What passes is the sysadmin's own SSH connection, made with their security key and LinTune certificate, encrypted from end to end; the relay cannot read it.<?php if ($workstation): ?> A session may instead be at a person's desktop: they are asked first, by name and reason, and nothing is shared unless they allow it, viewing first and control only if they agree to that too. They may end it at any moment.<?php endif; ?> Every session is recorded here and in the audit record.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if ($opened !== null && $opened['kind'] === 'desktop'): ?>
<div class="card border-primary mb-4"><div class="card-header">Session opened: keep this code</div><div class="card-body">
  <p>The workstation takes the session up at its next check-in, within a minute, and asks the person through the desktop companion. Once they allow it, this page shows the user name, password and certificate fingerprint their computer made for the session; reload it to see them. Then, from a machine with the <span class="font-monospace">lintune</span> command, carry your remote desktop client to their screen with:</p>
  <pre class="lt-code user-select-all mb-2" id="support-command">lintune support forward <?= e($relay) ?> <?= e($opened['code']) ?></pre>
  <p class="small text-body-secondary mb-0">The code is shown only now, and works for this session alone. The session carries one connection: if your client disconnects, open a new session.</p>
</div></div>
<?php elseif ($opened !== null): ?>
<div class="card border-primary mb-4"><div class="card-header">Session opened: connect with this</div><div class="card-body">
  <p>The system takes the session up at its next check-in, within a minute. Then, from a machine with the <span class="font-monospace">lintune</span> command, connect as your administrative account:</p>
  <pre class="lt-code user-select-all mb-2" id="support-command">ssh -o ProxyCommand='lintune support connect <?= e($relay) ?> <?= e($opened['code']) ?>' -o HostKeyAlias=<?= e($host) ?> you-adm@<?= e($host) ?></pre>
  <p class="small text-body-secondary mb-0">The code is shown only now, and works for this session alone; anyone who has it can reach the system's SSH server, which still asks for your security key and certificate. Replace <span class="font-monospace">you-adm</span> with your administrative account.</p>
</div></div>
<?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <h2 class="h5">Sessions</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Opened</th><th scope="col">By, for, why</th><th scope="col">State</th><th scope="col">Lasted</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($sessions as $x): ?>
        <tr><td class="small"><?= Ui::utc($x['requested_at']) ?></td>
        <td class="small"><?= $x['kind'] === 'desktop' ? '<i class="fa-solid fa-display me-1" aria-hidden="true"></i><span class="visually-hidden">Desktop: </span>' : '' ?><?= e($x['opened_by_name']) ?><?= $x['person'] !== '' ? ', for ' . e($x['person']) : '' ?><?= $x['account'] ? ' <span class="font-monospace">(' . e($x['account']) . ')</span>' : '' ?><div class="text-body-secondary"><?= e($x['reason']) ?></div>
          <?php if (isset($creds[$x['id']])): $c = $creds[$x['id']]; ?>
          <details class="mt-1" open><summary>Connect to <?= e($x['person']) ?>'s screen</summary>
            <p class="mb-1 mt-1">With <span class="font-monospace">lintune support forward</span> running with this session's code:</p>
            <pre class="lt-code user-select-all mb-1">xfreerdp /v:127.0.0.1:3390 /u:<?= e($c['username']) ?> /p:<?= e($c['password']) ?> /cert:fingerprint:sha256:<?= e($c['fingerprint']) ?></pre>
            <p class="text-body-secondary mb-0">Any remote desktop client will do: check that the certificate's SHA-256 fingerprint is <span class="font-monospace text-break"><?= e($c['fingerprint']) ?></span>. These are shown to you alone and forgotten when the session ends.</p>
          </details>
          <?php endif; ?></td>
        <td class="small"><span class="badge <?= $badge($x['state']) ?>"><?= e(Support::STATES[$x['state']]) ?></span><?= $x['consent'] ? '<div>' . e(Support::CONSENT[$x['consent']]) . '</div>' : '' ?><?= $x['detail'] !== '' ? '<div class="text-body-secondary">' . e($x['detail']) . '</div>' : '' ?>
          <?= in_array($x['state'], ['granted', 'connected'], true) && $x['not_after'] ? '<div class="text-body-secondary">until ' . Ui::utc($x['not_after']) . '</div>' : '' ?></td>
        <td class="small"><?= e(Support::duration($x)) ?><?= $x['ended_by'] ? '<div class="text-body-secondary">ended by ' . e($x['ended_by']) . '</div>' : '' ?></td>
        <td><?php if ($can && in_array($x['state'], ['requested', 'granted', 'connected'], true)): ?><form method="post" action="/support-sessions/<?= e($x['id']) ?>/end"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit">End</button></form><?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($sessions === []): ?><tr><td colspan="5" class="text-body-secondary">No sessions yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <?php if ($can): ?>
    <div class="card"><div class="card-header">Open a session</div><div class="card-body">
      <?php if (!Support::agentSupports($s['agent_version'])): ?><div class="alert alert-info small" role="status">This system's agent is older than <?= e(Support::AGENT_MIN) ?>, which first offers remote support.</div>
      <?php elseif ($workstation && !Support::agentSupports($s['agent_version'], 'desktop')): ?><div class="alert alert-info small" role="status">This workstation's agent is older than <?= e(Support::DESKTOP_MIN) ?>, which first offers support at a person's desktop.</div><?php endif; ?>
      <?php if ($relay === null): ?><div class="alert alert-warning small" role="status">The support relay is not configured: set <span class="font-monospace">support_relay</span> in common.php.</div><?php endif; ?>
      <form method="post" action="/systems/<?= e($s['id']) ?>/support" autocomplete="off"><?= Ui::csrf($csrf) ?>
        <?php if ($workstation): ?>
        <fieldset class="mb-2"><legend class="form-label fs-6">What kind</legend>
          <div class="form-check"><input class="form-check-input" type="radio" name="kind" id="kind-desktop" value="desktop" checked><label class="form-check-label" for="kind-desktop">A person's desktop, with their agreement</label></div>
          <div class="form-check"><input class="form-check-input" type="radio" name="kind" id="kind-ssh" value="ssh"><label class="form-check-label" for="kind-ssh">The command line (SSH)</label></div>
        </fieldset>
        <div class="mb-2"><label class="form-label" for="account">Whose desktop</label><select class="form-select" id="account" name="account">
          <option value="">Choose a person</option>
          <?php foreach ($people as $pp): ?><option value="<?= e($pp['username']) ?>"><?= e($pp['display_name'] ?: $pp['username']) ?> (<?= e($pp['username']) ?>)</option><?php endforeach; ?>
        </select><div class="form-text">Those who may sign in to this workstation. They are asked first, and it is their screen that is shared.</div></div>
        <?php endif; ?>
        <div class="mb-2"><label class="form-label" for="reason">Why</label><input class="form-control" id="reason" name="reason" maxlength="500" required><?= $workstation ? '<div class="form-text">The person is shown this, with your name.</div>' : '' ?></div>
        <div class="mb-2"><label class="form-label" for="person">For whom <span class="text-body-secondary">(if anyone)</span></label><input class="form-control" id="person" name="person" maxlength="200"></div>
        <div class="mb-3"><label class="form-label" for="minutes">For how long</label><select class="form-select" id="minutes" name="minutes"><?php foreach (Support::MINUTES as $m): ?><option value="<?= $m ?>"<?= $m === 60 ? ' selected' : '' ?>><?= $m < 60 ? $m . ' minutes' : ($m / 60) . ' hour' . ($m > 60 ? 's' : '') ?></option><?php endforeach; ?></select><?= $workstation ? '<div class="form-text">At a person\'s desktop, up to two hours.</div>' : '' ?></div>
        <div class="d-flex flex-wrap gap-2"><?= Ui::stepUp('code-sup') ?><button class="btn btn-primary" type="submit">Open the session</button></div>
      </form>
    </div></div>
    <?php endif; ?>
  </div>
</div>
