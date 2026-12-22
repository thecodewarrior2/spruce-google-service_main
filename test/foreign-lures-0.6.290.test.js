'use strict';
// 0.6.290: (1) it-notice-outside knows more IT-desk wording, in English and other languages, but not the phrases vendors'
// own notices use; (2) foreign-account-lure: an account or payment problem in Spanish, Portuguese, French, German or
// Italian, linking elsewhere, from a first-time, unconfirmed or free-mail sender; (3) address-in-subject: the reader's
// address in the subject from an unconfirmed sender or free mail. Every sender, domain and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const ORG = 'maple-schools.example', USER = `kim.madeup@${ORG}`;
const NOW = Date.UTC(2026, 11, 22, 12);
const SENDER = 'notices@quillfern-madeup.example';
const AWAY = 'https://login.thornvale-madeup.example/start';

function email({ subject, body, from = SENDER, link = AWAY, dmarc = null, reply = false }) {
    const dom = from.split('@')[1];
    const auth = dmarc ? [`Authentication-Results: mx.google.com; dkim=pass header.i=@${dom}; spf=pass smtp.mailfrom=${from}; dmarc=${dmarc} (p=REJECT sp=REJECT dis=NONE) header.from=${dom}`] : [];
    const html = `<p>${body}</p>${link ? `<p><a href="${link}">Continue</a></p>` : ''}`;
    return Buffer.from([`From: Notices <${from}>`, `To: ${USER}`, `Subject: ${subject}`, `Message-ID: <m1@${dom}>`,
        ...(reply ? [`In-Reply-To: <earlier@${ORG}>`, `References: <earlier@${ORG}>`] : []),
        ...auth, 'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', html, ''].join('\r\n'));
}
async function kinds(o, ctx = {}) {
    const r = await analyze(await readMessage(email(o), { ownDomains: [ORG] }), { mailbox: USER, orgDomains: [ORG], firstTime: true, now: NOW, ...ctx });
    return Object.fromEntries(r.signals.filter(s => s.kind && s.weight).map(s => [s.kind, s.weight]));
}

test('it-notice-outside: more IT-desk wording, in English and other languages', async () => {
    for (const [subject, body] of [
        ['Email Quota', 'Dear user, please upgrade your mail quota within 24 hours to keep receiving messages.'],
        ['Please Contact The IT Service Desk', 'Your sign-in needs attention. Contact the IT service desk using the link below.'],
        ['Security notice', 'We believe someone has your password. Review it now.'],
        ['Mailbox notice', 'Your mailbox will be shut down today unless you confirm it.'],
        ['Advertencia', 'Advertencia de desactivación de su correo electrónico. Confirme hoy.'],
        ['Messagerie', 'Vous avez 6 e-mails mis en quarantaine. Lire les messages bloqués.'],
        ['Postfach', 'Ihr Postfach ist voll. Bitte jetzt erweitern.'],
    ]) assert.equal((await kinds({ subject, body }))['it-notice-outside'], 2, subject);
});

test('it-notice-outside: not the phrases vendors\' own notices use', async () => {
    for (const body of [
        'If you no longer use this workspace, your account will be deleted after 90 days of inactivity.',
        'For help with your order, call the service desk at the number on your invoice.',
        'Planning your Office 365 migration? Our team can help.',
        'Message blocked: the attachment type is not allowed by your filter settings.',
        'To leave this group, click Remove. Your e-mail address will be deleted from this group\'s mailing list.',
    ]) assert.equal((await kinds({ subject: 'Notice', body }))['it-notice-outside'], undefined, body);
});

test('foreign-account-lure: an account or payment problem in another language, linking elsewhere', async () => {
    for (const [subject, body] of [
        ['Tu cuenta se encuentra temporalmente suspendida', 'Estimado cliente, el cobro mensual ha sido rechazado. Actualice sus datos.'],
        ['Multa no pagada', 'Tienes una multa de tráfico no pagada. Para ver la notificación visite el enlace.'],
        ['Existen obligaciones tributarias', 'Consulte su documento en el portal.'],
        ['Aviso', 'Sua conta foi bloqueada temporariamente. Atualize seus dados.'],
        ['Alerte', 'Votre compte a été bloqué. Vos photos seront supprimées ce soir.'],
        ['Wichtig', 'Ihr Konto wurde gesperrt. Bestätigen Sie Ihre Kontoinformationen.'],
    ]) assert.equal((await kinds({ subject, body }))['foreign-account-lure'], 2, subject);
});

test('foreign-account-lure: not without a link elsewhere, in a reply, or from a known confirmed sender', async () => {
    const o = { subject: 'Tu cuenta está suspendida', body: 'El pago fue rechazado.' };
    assert.equal((await kinds(o))['foreign-account-lure'], 2);
    assert.equal((await kinds({ ...o, link: null }))['foreign-account-lure'], undefined, 'no link');
    assert.equal((await kinds({ ...o, reply: true }))['foreign-account-lure'], undefined, 'a reply');
    assert.equal((await kinds({ ...o, dmarc: 'pass' }, { firstTime: false }))['foreign-account-lure'], undefined, 'a confirmed sender writing before');
    assert.equal((await kinds({ subject: 'Reunión de padres', body: 'La reunión de padres es el jueves a las 6. Más información en el enlace.' }))['foreign-account-lure'], undefined, 'an ordinary Spanish notice');
});

test('address-in-subject: the reader\'s address in the subject, only from an unconfirmed sender or free mail', async () => {
    const o = { subject: `Your mailbox ${USER} expires today`, body: 'Keep your messages.', link: null };
    assert.equal((await kinds(o))['address-in-subject'], 1);
    assert.equal((await kinds({ ...o, dmarc: 'pass' }))['address-in-subject'], undefined, 'a confirmed vendor');
    assert.equal((await kinds({ ...o, from: 'someone@gmail.com', dmarc: 'pass' }))['address-in-subject'], 1, 'free mail');
    assert.equal((await kinds({ ...o, reply: true }))['address-in-subject'], undefined, 'a reply');
    assert.equal((await kinds({ ...o, subject: 'Your mailbox expires today' }))['address-in-subject'], undefined);
});
