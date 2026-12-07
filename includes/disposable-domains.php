<?php
/**
 * Bekannte Wegwerf-E-Mail-Dienste (Registrierung, Einstellung „disposable“).
 * Geprüft wird die Domain und jede übergeordnete Domain (abc.mailinator.com → mailinator.com).
 * Erweiterbar per Filter fgr_antispam_disposable_domains.
 */
defined( 'ABSPATH' ) || exit;

return [
    '10minutemail.com', '10minutemail.net', '10minutemail.de', '20minutemail.com', '33mail.com',
    'anonbox.net', 'byom.de',
    'discard.email', 'discardmail.com', 'discardmail.de', 'dispostable.com', 'dropmail.me',
    'einrot.com', 'emailondeck.com', 'emltmp.com', 'fakeinbox.com', 'fakemail.net',
    'getairmail.com', 'getnada.com', 'guerrillamail.biz', 'guerrillamail.com', 'guerrillamail.de',
    'guerrillamail.info', 'guerrillamail.net', 'guerrillamail.org', 'guerrillamailblock.com', 'grr.la',
    'harakirimail.com', 'inboxbear.com', 'incognitomail.org', 'jetable.org', 'mail-temp.com',
    'mail.tm', 'mailcatch.com', 'maildrop.cc', 'mailinator.com', 'mailinator.net', 'mailinator2.com',
    'mailnesia.com', 'mailnull.com', 'mailpoof.com', 'mailsac.com', 'mailtemp.net', 'mintemail.com',
    'mohmal.com', 'moakt.com', 'mytemp.email', 'mytrashmail.com', 'nada.email', 'nospam.ze.tc',
    'sharklasers.com', 'spam4.me', 'spambog.com', 'spambog.de', 'spambox.us', 'spamgourmet.com',
    'spamex.com', 'spoofmail.de', 'tempail.com', 'tempinbox.com', 'tempmail.com', 'tempmail.de',
    'tempmail.net', 'tempmail.plus', 'tempmailo.com', 'tempr.email', 'temp-mail.io', 'temp-mail.org',
    'throwawaymail.com', 'tmail.ws', 'tmailor.com', 'tmpmail.net', 'tmpmail.org', 'trash-mail.com',
    'trash-mail.de', 'trashmail.com', 'trashmail.de', 'trashmail.io', 'trashmail.net', 'trbvm.com',
    'wegwerfemail.de', 'wegwerfmail.de', 'wegwerfmail.net', 'wegwerfmail.org', 'yopmail.com',
    'yopmail.fr', 'yopmail.net', 'cool.fr.nf', 'jetable.fr.nf', 'courriel.fr.nf', 'moncourrier.fr.nf',
    'zetmail.com', 'emailfake.com', 'fexbox.org', 'fexpost.com', 'mailforspam.com', 'mvrht.net',
    'spamherelots.com', 'sofort-mail.de', 'trashinbox.com', 'cuvox.de', 'dayrep.com', 'fleckens.hu',
    'gustr.com', 'jourrapide.com', 'rhyta.com', 'superrito.com', 'teleworm.us', 'armyspy.com',
];
