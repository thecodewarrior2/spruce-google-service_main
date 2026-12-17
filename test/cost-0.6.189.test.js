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

// (0.6.189) Pictures shown in the email (inline logos, banners) get a quick look for a QR code in every email: one whose corner
// squares are there is read in full and its link checked. The rest are read in full only when the email turns out suspicious
// or worse (a QR code's link can make it so; a QR code alone doesn't). Attached files are always read in full.
const QR = require('qrcode');
const { PNG } = require('pngjs');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { readAttachments, qrLikely } = require('../src/engine/attachments');
const { createFakeIntel } = require('../src/demo/fake-intel');
const plainLogo = () => { const p = new PNG({ width: 240, height: 80 }); for (let i = 0; i < p.data.length; i += 4) { const x = (i / 4) % 240; p.data[i] = x < 120 ? 30 : 240; p.data[i + 1] = 90; p.data[i + 2] = 160; p.data[i + 3] = 255; } return PNG.sync.write(p); };
const part = (b, name, buf, { attached = false, id } = {}) => [`--${b}`, `Content-Type: image/png; name="${name}"`, `Content-Disposition: ${attached ? 'attachment' : 'inline'}; filename="${name}"`,
    `Content-ID: <${id || name}>`, 'Content-Transfer-Encoding: base64', '', buf.toString('base64').replace(/.{76}/g, '$&\r\n'), ''];
const withPicture = async (text, { attached = false, url = 'https://scan-here.example/login' } = {}) => {
    const b = 'b_pic', qr = await QR.toBuffer(url, { width: 260, margin: 2 });
    return readMessage(Buffer.from([
        'From: "Office Supplies" <news@supplies-shop.example>', `To: ${PAT}`, 'Subject: Our December catalog', 'Message-ID: <pic1@supplies-shop.example>',
        'Authentication-Results: mx.google.com; dkim=pass header.i=@supplies-shop.example; spf=pass; dmarc=pass header.from=supplies-shop.example',
        'MIME-Version: 1.0', `Content-Type: multipart/${attached ? 'mixed' : 'related'}; boundary="${b}"`, '',
        `--${b}`, 'Content-Type: text/html; charset=utf-8', '', `<p>${text}</p><img src="cid:brand">${attached ? '' : '<img src="cid:code">'}`, '',
        ...part(b, 'brand.png', plainLogo(), { id: 'brand' }), ...part(b, 'code.png', qr, { attached, id: 'code' }), `--${b}--`, ''].join('\r\n')));
};
const qrFound = (r, host = 'scan-here.example') => (r.links || []).some(l => l.url.includes(host)) || r.signals.some(s => s.kind === 'qr-code');
const CATALOG = 'Our December catalog is here, with new desk organizers and notebooks for the new term. Scan the code to see it.';

test('the quick look: a QR code\'s corner squares, in every picture; one found is read in full', async () => {
    const qr = await QR.toBuffer('https://scan-here.example/login', { width: 200, margin: 1 });
    const img = PNG.sync.read(qr), logo = PNG.sync.read(plainLogo());
    assert.equal(qrLikely(img.data, img.width, img.height), true);
    assert.equal(qrLikely(logo.data, logo.width, logo.height), false);
    const f = (buf, name) => ({ name, type: 'image/png', size: buf.length, content: buf, inline: true });
    const quick = await readAttachments([f(qr, 'code.png'), f(plainLogo(), 'brand.png')], { inlinePictures: false });
    assert.ok(quick.links.some(l => /scan-here\.example/.test(l.href)), 'the code: found by the quick look, then read');
    assert.equal(quick.deferred, 1, 'the logo: only the quick look');
    assert.equal((await readAttachments([f(plainLogo(), 'brand.png')])).deferred, 0, 'the default: read in full');
});

test('an ordinary email: its QR code\'s link checked, its other pictures not read again; a QR code alone raises nothing', async () => {
    const ctx = { mailbox: PAT, orgDomains: [ORG] };
    // (0.6.254) The AI's own answer is a reason for the second pass too (50% or more): held low here, so that only the QR code
    // is tested (phish-tiny 0.33.0 scores this made-up catalog 88%).
    const E = require('../src/engine/spruce').load(), real = E.model.analyze;
    E.model.analyze = async function (f) { return Object.assign({}, await real.call(this, f), { probability: 0.1 }); };
    let plain;
    try { plain = await analyze(await withPicture(CATALOG), ctx); } finally { E.model.analyze = real; }
    assert.ok(qrFound(plain), 'its QR code\'s link is checked');
    assert.equal(plain.picturesDeferred, 1, 'its logo had only the quick look: no second pass for a QR code alone');
    const attachedFile = await analyze(await withPicture(CATALOG, { attached: true }), ctx);
    assert.ok(qrFound(attachedFile), 'an attached picture: always read');
});

test('a QR code whose link makes the email dangerous: every picture is read again in full', async () => {
    const r = await analyze(await withPicture(CATALOG, { url: 'https://maple-schools-payroll.example/login' }), { mailbox: PAT, orgDomains: [ORG], intel: createFakeIntel() });
    assert.ok(qrFound(r, 'maple-schools-payroll.example'), JSON.stringify(r.signals.map(s => [s.kind, s.weight])));
    assert.equal(r.status, 'flagged');
    assert.equal(r.picturesDeferred, undefined, 'the answer kept is the second pass\'s, with every picture read');
});
