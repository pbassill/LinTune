<?php use LinTune\Console\Ui; use LinTune\Domain\HelpDesk; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/help-requests">Help requests</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($h['display_name']) ?>, <?= Ui::utc($h['created_at']) ?></li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-life-ring me-2" aria-hidden="true"></i><?= e($topics[$h['topic']] ?? $h['topic']) ?></h1>
<p class="lt-lede">From <?= e($h['display_name']) ?> (<span class="font-monospace"><?= e($h['username']) ?></span>) on <a href="/systems/<?= e($h['system_id']) ?>"><?= e($h['hostname']) ?></a>, <?= Ui::utc($h['created_at']) ?>.
<span class="badge <?= $h['status'] === 'open' ? 'text-bg-warning' : ($h['status'] === 'answered' ? 'text-bg-success' : 'text-bg-secondary') ?>"><?= e(HelpDesk::STATUSES[$h['status']]) ?></span></p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-7">
    <div class="card mb-3"><div class="card-header">What they asked</div><div class="card-body"><p class="mb-0" style="white-space: pre-wrap"><?= e($h['message']) ?></p></div></div>
    <?php if ($h['reply'] !== null): ?>
    <div class="card mb-3"><div class="card-header">The answer, from <?= e($h['replied_by_name']) ?> at <?= Ui::utc($h['replied_at']) ?></div><div class="card-body"><p class="mb-0" style="white-space: pre-wrap"><?= e($h['reply']) ?></p></div></div>
    <?php endif; ?>
  </div>
  <div class="col-xl-5">
    <?php if ($mayAnswer): ?>
    <form method="post" action="/help-requests/<?= e($h['id']) ?>" class="card mb-3"><div class="card-header"><?= $h['reply'] === null ? 'Answer' : 'Answer again' ?></div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <label class="form-label" for="hr-reply">Your answer</label>
      <textarea class="form-control mb-2" id="hr-reply" name="reply" rows="7" maxlength="<?= HelpDesk::REPLY_MAX ?>" aria-describedby="hr-reply-help"><?= e($draft) ?></textarea>
      <div class="form-text mb-3" id="hr-reply-help">Plain text. They read it in the LinTune app on <?= e($h['hostname']) ?>, under Help. A new answer replaces the one before.</div>
      <div class="d-flex flex-wrap gap-2">
        <button class="btn btn-primary" type="submit" name="action" value="reply">Send the answer</button>
        <button class="btn btn-outline-primary" type="submit" name="action" value="reply_close">Send and close</button>
      </div>
    </div></form>
    <form method="post" action="/help-requests/<?= e($h['id']) ?>"><?= Ui::csrf($csrf) ?>
      <?php if ($h['status'] === 'closed'): ?><button class="btn btn-outline-secondary" type="submit" name="action" value="reopen">Open it again</button>
      <?php else: ?><button class="btn btn-outline-secondary" type="submit" name="action" value="close">Close without an answer</button><?php endif; ?>
    </form>
    <?php endif; ?>
    <p class="small text-body-secondary mt-3">To look at the computer with them, offer <a href="/systems/<?= e($h['system_id']) ?>/support">remote support</a> from the system's page.</p>
  </div>
</div>
