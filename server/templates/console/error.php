<div class="row justify-content-center"><div class="col-lg-6">
  <div class="card"><div class="card-body">
    <h1 class="h4"><i class="fa-solid fa-triangle-exclamation me-2" aria-hidden="true"></i><?= $status === 404 ? 'Not found' : ($status === 403 ? 'Not permitted' : 'Something went wrong') ?></h1>
    <p class="mb-3"><?= e($message) ?></p>
    <a class="btn btn-primary" href="/">Return to the overview</a>
  </div></div>
</div></div>
