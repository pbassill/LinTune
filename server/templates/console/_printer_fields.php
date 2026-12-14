<?php $v = fn(string $k, string $d = '') => (string) ($old[$k] ?? ($p[$k] ?? $d)); ?>
<div class="mb-3"><label class="form-label" for="pr-name">Name</label>
  <input class="form-control font-monospace" id="pr-name" name="name" maxlength="40" required pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,39}" value="<?= e($v('name')) ?>" aria-describedby="pr-name-help">
  <div class="form-text" id="pr-name-help">The queue's name in CUPS: letters, digits, dot, dash and underscore.</div></div>
<div class="mb-3"><label class="form-label" for="pr-desc">Description</label>
  <input class="form-control" id="pr-desc" name="description" maxlength="127" value="<?= e($v('description')) ?>" aria-describedby="pr-desc-help">
  <div class="form-text" id="pr-desc-help">What people see in the print dialogue.</div></div>
<div class="mb-3"><label class="form-label" for="pr-loc">Location</label>
  <input class="form-control" id="pr-loc" name="location" maxlength="127" value="<?= e($v('location')) ?>"></div>
<div class="mb-3"><label class="form-label" for="pr-uri">Address</label>
  <input class="form-control font-monospace" id="pr-uri" name="uri" maxlength="500" required value="<?= e($v('uri')) ?>" placeholder="ipps://printer.example.org/ipp/print" aria-describedby="pr-uri-help">
  <div class="form-text" id="pr-uri-help">ipps:// or ipp:// for most printers made in the last ten years; socket:// or lpd:// for older ones.</div></div>
<div class="mb-3"><label class="form-label" for="pr-driver">Driver</label>
  <input class="form-control font-monospace" id="pr-driver" name="driver" maxlength="200" value="<?= e($v('driver', 'everywhere')) ?>" aria-describedby="pr-driver-help">
  <div class="form-text" id="pr-driver-help"><span class="font-monospace">everywhere</span> for a driverless printer; otherwise the model's name as <span class="font-monospace">lpinfo -m</span> lists it on a system with the driver, whose package must be deployed too.</div></div>
