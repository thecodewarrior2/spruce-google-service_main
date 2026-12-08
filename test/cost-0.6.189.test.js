'use strict';
// 0.6.189: cheaper to run, same outcomes. The hourly job does its work every 3 hours outside school hours. Every address
// here is made up (maple-schools.example).
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example', PAT = `pat.fakewell@${ORG}`;
test('the hourly job: every hour on school days 6 AM to 6 PM, every 3 hours otherwise; forced runs always', async () => {
    let now = Date.UTC(2026, 11, 8, 15);   // a Tuesday, 10 AM in New York
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, TIME_ZONE: 'America/New_York' }), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async () => ({}) }, log: { error() {}, warn() {} }, now: () => now });
    assert.equal(svc.quietHour(now), false);
    assert.equal(svc.quietHour(Date.UTC(2026, 11, 8, 23)), true, '6 PM in New York');
    assert.equal(svc.quietHour(Date.UTC(2026, 11, 9, 10)), true, '5 AM');
    assert.equal(svc.quietHour(Date.UTC(2026, 11, 9, 11)), false, '6 AM');
    assert.equal(svc.quietHour(Date.UTC(2026, 11, 12, 15)), true, 'Saturday');
    const run = async () => { const r = await svc.syncFeeds(); return /^quiet hours/.test(String(r.skipped || '')) ? r.skipped : 'ran'; };
    assert.equal(await run(), 'ran');
    now += 60 * 60 * 1000; assert.equal(await run(), 'ran', 'school hours: every hour');
    now = Date.UTC(2026, 11, 8, 23); assert.equal(await run(), 'ran', 'the first quiet hour: 5 hours since the last');
    now += 60 * 60 * 1000; assert.match(await run(), /^quiet hours/);
    now += 60 * 60 * 1000; assert.match(await run(), /^quiet hours/);
    assert.ok(!/^quiet hours/.test(String((await svc.syncFeeds({ force: true })).skipped || '')), 'forced: runs');
    now += 3 * 60 * 60 * 1000; assert.equal(await run(), 'ran', 'three hours later');
});

// (0.6.189) Pictures shown in the email (inline logos, banners) are read for QR codes only when the email is only pictures or
// turns out suspicious or worse; attached files always.
const QR = require('qrcode');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { readAttachments } = require('../src/engine/attachments');
const withPicture = async (text, { attached = false, dmarc = 'pass' } = {}) => {
    const b = 'b_pic', png = await QR.toBuffer('https://scan-here.example/login', { width: 260, margin: 2 });
    return readMessage(Buffer.from([
        'From: "Office Supplies" <news@supplies-shop.example>', `To: ${PAT}`, 'Subject: Our December catalog', 'Message-ID: <pic1@supplies-shop.example>',
        `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'} header.i=@supplies-shop.example; spf=${dmarc === 'pass' ? 'pass' : 'fail'}; dmarc=${dmarc} header.from=supplies-shop.example`,
        'MIME-Version: 1.0', `Content-Type: multipart/${attached ? 'mixed' : 'related'}; boundary="${b}"`, '',
        `--${b}`, 'Content-Type: text/html; charset=utf-8', '', `<p>${text}</p>${attached ? '' : '<img src="cid:logo1">'}`, '',
        `--${b}`, 'Content-Type: image/png; name="logo.png"', attached ? 'Content-Disposition: attachment; filename="logo.png"' : 'Content-Disposition: inline; filename="logo.png"',
        'Content-ID: <logo1>', 'Content-Transfer-Encoding: base64', '', png.toString('base64').replace(/.{76}/g, '$&\r\n'), '', `--${b}--`, ''].join('\r\n')));
};
const qrFound = (r) => r.signals.some(s => s.kind === 'qr-code') || (r.links || []).some(l => /scan-here\.example/.test(l.url));

test('an inline picture: unread in an ordinary email, read in the second pass of a suspicious one; attachments always', async (t) => {
    t.after(() => require('../src/engine/ocr').stop());   // (a short text is "only pictures": its picture is read for words)
    const png = await QR.toBuffer('https://scan-here.example/login', { width: 260, margin: 2 });
    const f = { name: 'logo.png', type: 'image/png', size: png.length, content: png, inline: true };
    const off = await readAttachments([f], { inlinePictures: false });
    assert.equal(off.deferred, 1); assert.equal(off.links.length, 0);
    assert.ok((await readAttachments([f])).links.length, 'the default: read');
    assert.ok((await readAttachments([Object.assign({}, f, { inline: false })], { inlinePictures: false })).links.length, 'attached: always read');

    const ctx = { mailbox: PAT, orgDomains: [ORG] };
    const plain = await analyze(await withPicture('Our December catalog is here, with new desk organizers and notebooks for the new term.'), ctx);
    assert.equal(plain.status, 'clean');
    assert.equal(plain.picturesDeferred, 1);
    assert.ok(!qrFound(plain), 'an ordinary email: its logo isn\'t read');
    const all = await analyze(await withPicture('Our December catalog is here.'), Object.assign({ allPictures: true }, ctx));
    assert.ok(qrFound(all), 'allPictures: read in the first pass');
    const attachedFile = await analyze(await withPicture('Our December catalog is here.', { attached: true }), ctx);
    assert.ok(qrFound(attachedFile), 'an attached picture: always read');
    const bad = await analyze(await withPicture('Your mailbox password expires today. Scan the code to verify your account immediately or lose access.', { dmarc: 'fail' }), ctx);
    assert.ok(bad.status !== 'clean' || bad.score >= 3 || (bad.ai && bad.ai.probability >= 0.5), 'the lure reads as suspicious');
    assert.ok(qrFound(bad), 'suspicious: its picture is read');
    assert.equal(bad.picturesDeferred, undefined, 'the answer kept is the second pass\'s');
});
