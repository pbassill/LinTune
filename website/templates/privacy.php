<?php use LinTuneSite\Site; $o = $config['operator']; ?>
<section class="lt-section lt-message">
  <div class="lt-wrap lt-narrow lt-prose">
    <h1>Privacy</h1>
    <p class="lt-lede">This site keeps one thing about you, and only if you give it: the email address you join the mailing list with.</p>

    <h2>Who is responsible</h2>
    <p><?= Site::e($o['name']) ?><?= ($o['company'] ?? '') !== '' ? ', ' . Site::e($o['company']) : '' ?>, is the controller of the mailing list<?= ($o['ico'] ?? '') !== '' ? ', registered with the Information Commissioner\'s Office under number ' . Site::e($o['ico']) : '' ?>. Write to <a href="mailto:<?= Site::e($o['email']) ?>"><?= Site::e($o['email']) ?></a><?= ($o['address'] ?? '') !== '' ? ' or to ' . Site::e($o['address']) : '' ?> about anything on this page.</p>

    <h2>What we keep, and why</h2>
    <p>When you join, we keep your email address, which way you would like to run LinTune, the moment you asked and the moment you confirmed, and the version of the wording you agreed to. We keep them because you asked us to, so that we can tell you when LinTune is ready to install and when LinTune Cloud opens. We use them for nothing else, and we do not share them with anyone.</p>
    <p>Until you follow the link we send, your address is held as unconfirmed. If you do not follow it within seven days, it is deleted.</p>

    <h2>What we do not keep</h2>
    <p>This site sets no tracking or advertising cookies, and loads nothing from any other site. One cookie, which holds no information about you, protects the form from being sent by another site; it lasts until you close your browser. If you choose a colour theme, your browser remembers it; we never see it. To limit abuse of the form, we count recent requests by a scrambled form of your network address and email address, and delete the count after a day.</p>

    <h2>How long</h2>
    <p>Until you leave the list, or until we close it, whichever comes first. Every message has a link to leave, and leaving deletes your address at once.</p>

    <h2>Your rights</h2>
    <p>You can ask what we hold about you, have it corrected or deleted, and withdraw your agreement at any time. If you are unhappy with how we have handled your details, you can complain to the Information Commissioner's Office at <a href="https://ico.org.uk/make-a-complaint/">ico.org.uk</a>.</p>

    <p class="lt-small lt-muted">Last changed <?= Site::e(Site::CONSENT_VERSION) ?>.</p>
  </div>
</section>
