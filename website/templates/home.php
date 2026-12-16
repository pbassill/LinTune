<?php use LinTuneSite\Site;
$old ??= [];
$error ??= null;
$interest = (string) ($old['interest'] ?? '');
$manages = [
    ['fa-user-shield', 'People and sign-in', 'built', 'Create, change and remove accounts on every machine from one directory. Administrators sign in with security keys, and everyone with a second factor.'],
    ['fa-key', 'Privilege', 'built', 'Only the sysadmin group can become root. Granting it needs a second person, and a break-glass password for each machine is sealed until it is needed.'],
    ['fa-cubes', 'Applications', 'built', 'Assign packages and snaps to one machine, a group or everyone. People install what you allow from their own portal.'],
    ['fa-rotate', 'Patching', 'built', 'Each day\'s snapshot of the Ubuntu archive goes to pilot machines first, then to the rest in their own maintenance windows.'],
    ['fa-shield-virus', 'Vulnerabilities', 'built', 'Every machine is matched against Ubuntu\'s advisories and the flaws known to be exploited, so you see what to fix first.'],
    ['fa-sliders', 'Configuration and standards', 'built', 'Settings come from a shared catalogue and are checked before they apply. Cyber Essentials and two levels of hardening are ready to assign.'],
    ['fa-hard-drive', 'Disk encryption', 'built', 'Disks unlocked by each machine\'s TPM, with recovery keys held in escrow that the server itself cannot read.'],
    ['fa-gears', 'Application configuration', 'built', 'Set keys in an application\'s own configuration file, or place whole files and templates, with secrets sealed to each machine. Every change is checked before it applies.'],
    ['fa-window-maximize', 'Desktops, browsers and documents', 'built', 'Set the desktop, the browsers, Thunderbird and LibreOffice from typed policy people cannot change: approved extensions only, no remote content in mail, no macros.'],
    ['fa-id-card', 'Roles and standard tooling', 'built', 'Office, penetration testing and SOC workstations ready to adopt, each with every tool its people need and where it comes from.'],
    ['fa-user-gear', 'Mail and shares at sign-in', 'built', 'Each person finds their mail account in Thunderbird and the team\'s shares in Files when they sign in, with their passwords kept in their own keyring, and approved login scripts run as them.'],
    ['fa-headset', 'Remote support', 'built', 'Reach any machine through a relay for a session you open, or help someone at their desktop once they allow it, with nothing listening on the network, every session in the audit record and privileged work recorded where you choose.'],
    ['fa-shield-halved', 'Security controls', 'planned', 'USB device control, malware protection, and the Wazuh agent deployed and kept in step.'],
];
$tags = ['built' => 'Available now', 'next' => 'Being built', 'planned' => 'Planned']; ?>
<section class="lt-hero">
  <div class="lt-wrap lt-hero-grid">
    <div class="lt-hero-text">
      <h1>Every Ubuntu machine you run, managed from one place.</h1>
      <p class="lt-lede">LinTune is open-source device management for Ubuntu workstations and servers: people and sign-in, applications, daily patching, configuration and the standards you are assessed against. A machine accepts a change only when it is signed by keys your organisation holds.</p>
      <div class="lt-actions">
        <a class="lt-btn" href="#join">Join the mailing list</a>
        <a class="lt-btn lt-btn-quiet" href="<?= Site::e($config['github']) ?>"><i class="fa-brands fa-github" aria-hidden="true"></i> Read the source code</a>
      </div>
      <p class="lt-small lt-muted">LinTune is being built in the open. It is not yet ready for production use; join the list to hear when it is.</p>
    </div>
    <figure class="lt-manifest" aria-labelledby="manifest-caption">
      <div class="lt-manifest-paper">
        <p class="lt-manifest-head"><span>Manifest for ws-dux-014</span><span>generation 412</span></p>
        <dl class="lt-manifest-body">
          <div><dt>accounts</dt><dd>14 people, 3 administrators</dd></div>
          <div><dt>root</dt><dd>sysadmin group, security key</dd></div>
          <div><dt>applications</dt><dd>firefox, libreoffice, nextcloud-desktop</dd></div>
          <div><dt>patching</dt><dd>snapshot 20261213T040000Z, window 02:00</dd></div>
          <div><dt>settings</dt><dd>Cyber Essentials, enforced<br>Level 1 hardening, audit</dd></div>
        </dl>
        <div class="lt-seal" aria-hidden="true"><img src="/assets/img/seal.svg" alt="" width="56" height="56"><span>Signed<br>Ed25519</span></div>
        <p class="lt-manifest-foot">Checked by the machine before anything is applied.</p>
      </div>
      <figcaption id="manifest-caption">An illustration of what LinTune sends one workstation.</figcaption>
    </figure>
  </div>
</section>

<section class="lt-section" id="manages">
  <div class="lt-wrap">
    <h2>What it manages</h2>
    <p class="lt-intro">The work of keeping an estate of Ubuntu machines as you decided, from the first boot to the day each machine is retired.</p>
    <ul class="lt-manages">
      <?php foreach ($manages as [$icon, $name, $state, $text]): ?>
      <li class="lt-state-<?= $state ?>">
        <i class="fa-solid <?= $icon ?>" aria-hidden="true"></i>
        <div><h3><?= Site::e($name) ?> <span class="lt-tag"><?= Site::e($tags[$state]) ?></span></h3><p><?= Site::e($text) ?></p></div>
      </li>
      <?php endforeach; ?>
    </ul>
  </div>
</section>

<section class="lt-section lt-section-alt" id="how">
  <div class="lt-wrap">
    <h2>How a change reaches a machine</h2>
    <p class="lt-intro">The console where you make a change cannot sign it. That is the point.</p>
    <ol class="lt-steps">
      <li><h3>You decide</h3><p>Make the change in the console. Try it in audit mode first and LinTune shows what would change on each machine before anything does.</p></li>
      <li><h3>It is signed</h3><p>A separate signing service, which the console cannot reach, checks every value against strict rules and signs the result.</p></li>
      <li><h3>The machine checks</h3><p>Each machine verifies the signature against keys from your organisation's own key ceremony, and refuses anything else.</p></li>
      <li><h3>It reports back</h3><p>What changed, what was already right, and anything changed by hand since, which it puts right if you have asked it to.</p></li>
    </ol>
  </div>
</section>

<section class="lt-section" id="console">
  <div class="lt-wrap">
    <h2>The console</h2>
    <p class="lt-intro">Light, dark, or a VT100 terminal, as you prefer. These are from the current build.</p>
    <div class="lt-shots">
      <figure class="lt-shot-main"><img src="/assets/img/readiness.webp" alt="The readiness view for Level 1 hardening, showing settings met and settings that would change, by requirement" width="1440" height="900" loading="lazy"><figcaption>Readiness for a standard: what is met, what would change, and what each change would affect.</figcaption></figure>
      <figure><img src="/assets/img/vulnerabilities.webp" alt="The vulnerability page, listing flaws in order of attention" width="1150" height="719" loading="lazy"><figcaption>Vulnerabilities, in the order to fix them.</figcaption></figure>
      <figure><img src="/assets/img/configuration.webp" alt="The effective configuration of one server: each setting, where it comes from, and its state" width="1150" height="719" loading="lazy"><figcaption>What is in force on one machine, and why.</figcaption></figure>
    </div>
  </div>
</section>

<section class="lt-section lt-section-alt" id="run">
  <div class="lt-wrap">
    <h2>Two ways to run it</h2>
    <p class="lt-intro">The same software either way. The difference is who looks after the server.</p>
    <div class="table-responsive">
      <table class="lt-compare">
        <thead><tr><td></td><th scope="col">Host it yourself</th><th scope="col">LinTune Cloud</th></tr></thead>
        <tbody>
          <tr><th scope="row">Cost</th><td><strong>Free</strong>, and open source</td><td>A low monthly price for each machine, published before launch</td></tr>
          <tr><th scope="row">The server</th><td>On your own Ubuntu servers</td><td>Run, patched, backed up and watched over for you</td></tr>
          <tr><th scope="row">On each machine</th><td>The open-source LinTune agent</td><td>The same open-source LinTune agent</td></tr>
          <tr><th scope="row">Updates</th><td>From LinTune's signed repository, when you choose</td><td>Applied to the server for you</td></tr>
          <tr><th scope="row">Help</th><td>Through the project on GitHub</td><td>From the people who build LinTune</td></tr>
          <tr><th scope="row">Suits</th><td>Organisations with servers of their own and someone to look after them</td><td>Businesses that would rather manage their machines than a server</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="lt-section" id="status">
  <div class="lt-wrap lt-status-grid">
    <div>
      <h2>Progress</h2>
      <p class="lt-intro">LinTune is built in ten phases, each published as it is finished. Version 0.21.0 completes the fifth: remote support, at the command line and, with the person's agreement, at their desktop, recording of sessions on chosen groups of systems, desktop settings, typed policy for the browsers, mail and office suite, roles with their standard tooling, printers, the desktop companion, and each person's mail account, network shares and approved scripts set up as they sign in. The sixth, security controls, is next.</p>
      <p><a href="<?= Site::e($config['github']) ?>/blob/main/docs/STATUS.md">Read exactly what works today</a></p>
    </div>
    <ol class="lt-phases">
      <li class="lt-done">Foundations, signing and enrolling an estate</li>
      <li class="lt-done">People, security keys and privilege</li>
      <li class="lt-done">Applications, daily patching and vulnerabilities</li>
      <li class="lt-done">Configuration, standards and disk encryption</li>
      <li class="lt-done">Workstation tooling and remote support</li>
      <li>Security controls and Wazuh</li>
      <li>Assurance reports and approvals</li>
      <li>Servers and sites</li>
      <li>Service providers and their clients</li>
      <li>Verified trust and the first stable release</li>
    </ol>
  </div>
</section>

<section class="lt-section lt-join" id="join">
  <div class="lt-wrap lt-join-grid">
    <div>
      <h2>Hear when it is ready</h2>
      <p>We will email you when LinTune is ready to install and when LinTune Cloud opens. Nothing else, and every message has a link to leave the list.</p>
    </div>
    <form class="lt-form" method="post" action="/join#join" novalidate>
      <?php if ($error !== null): ?><div class="lt-error" role="alert" id="join-error"><?= Site::e($error) ?></div><?php endif; ?>
      <input type="hidden" name="token" value="<?= Site::e($token) ?>">
      <div class="lt-trap" aria-hidden="true"><label for="website">Leave this empty</label><input id="website" name="website" tabindex="-1" autocomplete="off"></div>
      <label class="form-label" for="email">Email address</label>
      <input class="form-control" type="email" id="email" name="email" required maxlength="254" autocomplete="email" value="<?= Site::e((string) ($old['email'] ?? '')) ?>"<?= $error !== null ? ' aria-describedby="join-error"' : '' ?>>
      <fieldset class="mt-3">
        <legend class="form-label">How would you like to run it?</legend>
        <?php foreach (Site::INTERESTS as $value => $label): ?>
        <div class="form-check form-check-inline"><input class="form-check-input" type="radio" name="interest" id="i-<?= $value ?>" value="<?= $value ?>"<?= $interest === $value || ($interest === '' && $value === 'both') ? ' checked' : '' ?>><label class="form-check-label" for="i-<?= $value ?>"><?= Site::e($label) ?></label></div>
        <?php endforeach; ?>
      </fieldset>
      <div class="form-check mt-3"><input class="form-check-input" type="checkbox" name="consent" id="consent" value="yes"<?= ($old['consent'] ?? '') === 'yes' ? ' checked' : '' ?>><label class="form-check-label" for="consent">Email me about LinTune's release. I can leave at any time.</label></div>
      <button class="lt-btn mt-3" type="submit">Join the mailing list</button>
      <p class="lt-small lt-muted mt-3 mb-0">We will send a link to confirm your address first. <a href="/privacy">How we handle your details</a>.</p>
    </form>
  </div>
</section>
