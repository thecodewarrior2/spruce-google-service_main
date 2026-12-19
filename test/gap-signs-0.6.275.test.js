'use strict';
// (0.6.275) Signs for tricks the other checks let through (src/engine/gap-signs.js), and attachments read further: calendar
// invitations, file names with a direction mark, links in SVG pictures that run code. Every sender, address, domain and
// email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const G = require('../src/engine/gap-signs');
const A = require('../src/engine/attachments');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `lee.testwood@${ORG}`;
const DAY = 86400000, NOW = Date.UTC(2026, 11, 19, 12);

function mail({ from = 'Pat Madeup <pat@supplier-madeup.example>', dmarc = 'pass', subject = 'Proposal for review', body = '', replyTo = null, inReplyTo = null, att = null } = {}) {
    const dom = /@([^>]+)>?$/.exec(from)[1];
    const head = [`From: ${from}`, `To: ${USER}`, `Subject: ${subject}`, 'Message-ID: <m1@mailhost-madeup.example>',
        `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'} header.i=@${dom}; spf=${dmarc === 'pass' ? 'pass' : 'fail'} smtp.mailfrom=${dom}; dmarc=${dmarc} (p=NONE) header.from=${dom}`,
        ...(replyTo ? [`Reply-To: ${replyTo}`] : []), ...(inReplyTo ? [`In-Reply-To: ${inReplyTo}`] : []), 'MIME-Version: 1.0'];
    if (!att) return readMessage(Buffer.from([...head, 'Content-Type: text/html', '', body, ''].join('\r\n')), { ownDomains: [ORG] });
    const b = 'b-madeup';
    return readMessage(Buffer.from([...head, `Content-Type: multipart/mixed; boundary="${b}"`, '', `--${b}`, 'Content-Type: text/html', '', body,
        `--${b}`, `Content-Type: ${att.type}; name="${att.name}"`, `Content-Disposition: attachment; filename="${att.name}"`, 'Content-Transfer-Encoding: base64', '',
        Buffer.from(att.content).toString('base64'), `--${b}--`, ''].join('\r\n')), { ownDomains: [ORG] });
}
const run = async (o, ctx = {}) => analyze(await mail(o), Object.assign({ mailbox: USER, orgDomains: [ORG], intel: null, now: NOW }, ctx));
const sign = (r, kind) => (r.signals || []).find(x => x.kind === kind);

test('pages anyone can put up are recognised; a company\'s own site isn\'t', () => {
    for (const u of ['https://proposal-madeup.canva.site/', 'https://x-madeup.pages.dev/login', 'https://sites.google.com/view/madeup-doc', 'https://docs.google.com/forms/d/e/1FAIpQ/viewform',
        'https://forms.office.com/r/AbCdEf', 'https://madeup-app.web.app/']) assert.ok(G.userPageOf(E, u), u);
    for (const u of ['https://www.supplier-madeup.example/catalogue', 'https://docs.google.com/document/d/1AbC/edit', 'https://drive.google.com/file/d/1AbC/view']) assert.equal(G.userPageOf(E, u), '', u);
});

test('user-page-lure: a document or sign-in lure on a page anyone can put up, from an unconfirmed or first-time sender', async () => {
    const body = '<p>Please review the attached proposal. <a href="https://proposal-madeup.canva.site/">View document</a></p>';
    assert.equal(sign(await run({ dmarc: 'fail', body }), 'user-page-lure').weight, 3);
    assert.equal(sign(await run({ body }, { firstTime: true }), 'user-page-lure').weight, 2);
    assert.equal(sign(await run({ body }), 'user-page-lure'), undefined, 'a confirmed sender that has written before');
    assert.equal(sign(await run({ dmarc: 'fail', body: '<p>Our spring newsletter: <a href="https://news-madeup.canva.site/">read it here</a></p>' }), 'user-page-lure'), undefined, 'no lure wording');
});

test('a request for money or a password from a free-mail account, not a reply, counts 3; as a reply, or from a company, 1', async () => {
    const body = '<p>Please update my direct deposit information before Friday\'s payroll. I will send the new bank account details.</p>';
    const free = await run({ from: 'Kim Samplefield <someone@gmail.com>', subject: 'Direct deposit', body });
    assert.equal(sign(free, 'high-risk-request').weight, 3);
    assert.ok(free.aiFacts5.gapSigns.includes('free-mail-request'));
    const reply = await run({ from: 'Kim Samplefield <someone@gmail.com>', subject: 'Re: Direct deposit', body, inReplyTo: '<x1@maple-schools.example>' }, { threadSize: 3 });
    assert.equal(sign(reply, 'high-risk-request').weight, 1);
    assert.equal(sign(await run({ body }), 'high-risk-request').weight, 1);
});

test('link-carries-reader: the reader\'s address in a link (plain, %-encoded, base64), not a tracker, unsubscribe or the sender\'s own site', async () => {
    assert.ok(G.carriesAddress(`https://kit-madeup.example/o/?e=${encodeURIComponent(USER)}`, USER));
    assert.ok(G.carriesAddress(`https://kit-madeup.example/#${Buffer.from(USER).toString('base64')}`, USER));
    assert.ok(G.carriesAddress(`https://kit-madeup.example/x/${Buffer.from('id=' + USER).toString('base64')}`, USER));
    assert.ok(!G.carriesAddress('https://kit-madeup.example/o/?e=someone.else@maple-schools.example', USER));
    const r = await run({ dmarc: 'fail', body: `<p>Your mailbox needs attention. <a href="https://kit-madeup.example/auth#${Buffer.from(USER).toString('base64')}">Review</a></p>` });
    assert.equal(sign(r, 'link-carries-reader').weight, 3);
    const own = await run({ body: `<p>News. <a href="https://www.supplier-madeup.example/r?u=${encodeURIComponent(USER)}">Read</a></p>` });
    assert.equal(sign(own, 'link-carries-reader'), undefined);
    const unsub = await run({ dmarc: 'fail', body: `<p>News. <a href="https://kit-madeup.example/unsubscribe?u=${encodeURIComponent(USER)}">Unsubscribe</a></p>` });
    assert.equal(sign(unsub, 'link-carries-reader'), undefined);
});

test('reply-to-personal and role-name-outside', async () => {
    const body = '<p>Please process the attached invoice and confirm the new bank account details for payment.</p>';
    assert.equal(sign(await run({ replyTo: 'someone@outlook.com', body }), 'reply-to-personal').weight, 3);
    assert.equal(sign(await run({ replyTo: 'someone@outlook.com', body: '<p>Our catalogue is attached.</p>' }), 'reply-to-personal'), undefined, 'no request');
    assert.equal(sign(await run({ from: 'Payroll Department <someone@gmail.com>', body: '<p>Hello.</p>' }), 'role-name-outside').weight, 2);
    assert.equal(sign(await run({ from: 'IT Help Desk <helpdesk@itsupport-madeup.example>', dmarc: 'fail', body: '<p>Hello.</p>' }), 'role-name-outside').weight, 2);
    assert.equal(sign(await run({ from: 'Maple Schools Benefits <anyone@gmail.com>', body: '<p>Hello.</p>' }), 'role-name-outside').weight, 2, 'the organization\'s name');
    assert.equal(sign(await run({ from: 'Payroll Department <payroll@paycompany-madeup.example>', body: '<p>Hello.</p>' }), 'role-name-outside'), undefined, 'a company Gmail confirmed');
});

test('sender-pattern-break: a sender with standing, writing unlike its usual mail, asking for something', async () => {
    const doc = { first: NOW - 400 * DAY, days: 40, count: 60, prof: { dkim: [], via: [], reply: [], links: [] } };
    const body = '<p>We have changed banks. Please update our bank account details for the next payment.</p>';
    const r = await run({ body, replyTo: 'billing@other-bank-madeup.example' }, { standingDoc: doc });
    assert.equal(sign(r, 'sender-pattern-break').weight, 2);
    assert.equal(sign(await run({ body: '<p>Our holiday hours.</p>', replyTo: 'billing@other-bank-madeup.example' }, { standingDoc: doc }), 'sender-pattern-break'), undefined, 'nothing asked');
});

test('a calendar invitation\'s description and links are read', async () => {
    const ics = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'BEGIN:VEVENT', 'SUMMARY:Payroll review', 'DESCRIPTION:Your payroll access expires today.\\nConfirm at https://payroll-madeup.pages.dev/confirm',
        ' now to keep access.', 'LOCATION:Online', 'URL:https://meet-madeup.example/room', 'END:VEVENT', 'END:VCALENDAR', ''].join('\r\n');
    const r = await run({ dmarc: 'fail', body: '<p>You have been invited.</p>', att: { type: 'text/calendar', name: 'invite.ics', content: ics } });
    assert.ok(sign(r, 'user-page-lure'), 'the invitation\'s link is judged with the email');
});

test('a file name with a direction mark, and an SVG link that runs code', async () => {
    const r = await run({ dmarc: 'fail', body: '<p>Scan attached.</p>', att: { type: 'application/octet-stream', name: 'Scan_\u202Efdp.html', content: '<html><body>Hi</body></html>' } });
    assert.equal(sign(r, 'rtlo-filename').weight, 4);
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="javascript:location=\'https://x-madeup.example\'"><text>Open</text></a></svg>';
    const s = await run({ dmarc: 'fail', body: '<p>Invoice attached.</p>', att: { type: 'image/svg+xml', name: 'invoice.svg', content: svg } });
    assert.equal(sign(s, 'svg-active').weight, 4);
});
