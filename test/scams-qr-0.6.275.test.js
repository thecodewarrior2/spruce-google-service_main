'use strict';
// (0.6.275) QR codes in GIF pictures, the QR-code lure, fake IT notices, job and check scams, and an unconfirmed sender pressing
// for an account or payment action. Every sender, address, domain and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const QR = require('qrcode');
const { PNG } = require('pngjs');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const A = require('../src/engine/attachments');
const { decodeGif } = require('../src/engine/gif');

const ORG = 'maple-schools.example', USER = `lee.testwood@${ORG}`;
// A 2-colour GIF from RGBA, with LZW codes kept 3 bits long (a clear code before every two pixels).
function gifOf(width, height, rgba, { interlace = false } = {}) {
    const px = [];
    const rows = [];
    if (interlace) { for (const [s, st] of [[0, 8], [4, 8], [2, 4], [1, 2]]) for (let y = s; y < height; y += st) rows.push(y); } else for (let y = 0; y < height; y++) rows.push(y);
    for (const y of rows) for (let x = 0; x < width; x++) { const k = (y * width + x) * 4; px.push(rgba[k] < 128 ? 0 : 1); }
    const codes = [];
    for (let i = 0; i < px.length; i += 2) { codes.push(4, px[i]); if (i + 1 < px.length) codes.push(px[i + 1]); }
    codes.push(5);
    const bytes = []; let acc = 0, bits = 0;
    for (const c of codes) { acc |= c << bits; bits += 3; while (bits >= 8) { bytes.push(acc & 255); acc >>= 8; bits -= 8; } }
    if (bits) bytes.push(acc & 255);
    const sub = []; for (let i = 0; i < bytes.length; i += 255) { const part = bytes.slice(i, i + 255); sub.push(part.length, ...part); } sub.push(0);
    const head = Buffer.alloc(13); head.write('GIF89a', 0, 'latin1'); head.writeUInt16LE(width, 6); head.writeUInt16LE(height, 8); head[10] = 0x80; // global table of 2
    const table = Buffer.from([0, 0, 0, 255, 255, 255]);
    const desc = Buffer.alloc(10); desc[0] = 0x2C; desc.writeUInt16LE(width, 5); desc.writeUInt16LE(height, 7); desc[9] = interlace ? 0x40 : 0;
    return Buffer.concat([head, table, desc, Buffer.from([2]), Buffer.from(sub), Buffer.from([0x3B])]);
}

async function qrGif(text, o) { const p = PNG.sync.read(await QR.toBuffer(text, { width: 260, margin: 2 })); return gifOf(p.width, p.height, p.data, o); }

function mail({ from = 'Pat Madeup <pat@notices-madeup.example>', dmarc = 'fail', subject = 'Notice', body = '', att = null } = {}) {
    const dom = /@([^>]+)>?$/.exec(from)[1];
    const head = [`From: ${from}`, `To: ${USER}`, `Subject: ${subject}`, 'Message-ID: <m1@mailhost-madeup.example>',
        `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'} header.i=@${dom}; spf=${dmarc === 'pass' ? 'pass' : 'fail'} smtp.mailfrom=${dom}; dmarc=${dmarc} (p=NONE) header.from=${dom}`, 'MIME-Version: 1.0'];
    if (!att) return readMessage(Buffer.from([...head, 'Content-Type: text/html', '', body, ''].join('\r\n')), { ownDomains: [ORG] });
    const b = 'b-madeup';
    return readMessage(Buffer.from([...head, `Content-Type: multipart/mixed; boundary="${b}"`, '', `--${b}`, 'Content-Type: text/html', '', body,
        `--${b}`, `Content-Type: ${att.type}; name="${att.name}"`, `Content-Disposition: attachment; filename="${att.name}"`, 'Content-Transfer-Encoding: base64', '',
        Buffer.from(att.content).toString('base64'), `--${b}--`, ''].join('\r\n')), { ownDomains: [ORG] });
}
const run = async (o, ctx = {}) => analyze(await mail(o), Object.assign({ mailbox: USER, orgDomains: [ORG], intel: null }, ctx));
const sign = (r, kind) => (r.signals || []).find(x => x.kind === kind);

test('a GIF picture\'s QR code is read (interlaced too); a broken GIF is not a picture', async () => {
    for (const interlace of [false, true]) {
        const r = await A.readAttachments([{ name: 'scan.gif', type: 'image/gif', content: await qrGif('https://qr-gif-madeup.example/login', { interlace }) }], { outside: true });
        assert.deepEqual(r.links.map(l => l.href), ['https://qr-gif-madeup.example/login']);
    }
    assert.equal(decodeGif(Buffer.from('GIF89a')), null);
    assert.equal(decodeGif(Buffer.from('not a gif at all')), null);
    const huge = Buffer.alloc(13); huge.write('GIF89a', 0, 'latin1'); huge.writeUInt16LE(60000, 6); huge.writeUInt16LE(60000, 8);
    assert.equal(decodeGif(huge, 16e6), null, 'too big to allocate');
});

test('a QR code with an MFA or sign-in lure, from an unconfirmed sender, counts 3; a flyer\'s QR code, 1', async () => {
    const lure = await run({ subject: 'Action required: re-enable two-factor authentication', body: '<p>Scan the code with your phone to re-enable MFA.</p>', att: { type: 'image/gif', name: 'mfa.gif', content: await qrGif('https://mfa-madeup.example/auth') } });
    assert.equal(sign(lure, 'qr-code').weight, 3);
    assert.ok(lure.aiFacts5.gapSigns.includes('qr-lure'));
    const flyer = await run({ subject: 'Spring fair', body: '<p>Scan for the fair schedule.</p>', att: { type: 'image/gif', name: 'fair.gif', content: await qrGif('https://fair-madeup.example/schedule') } });
    assert.equal(sign(flyer, 'qr-code').weight, 1);
});

test('it-notice-outside: an IT notice from outside that links elsewhere', async () => {
    const r = await run({ subject: 'Your password expires today', body: '<p>Your password expires today. <a href="https://keep-pass-madeup.example/">Keep current password</a></p>' });
    assert.equal(sign(r, 'it-notice-outside').weight, 2);
    assert.equal(sign(await run({ dmarc: 'pass', subject: 'Your password expires today', body: '<p>Your password expires today. <a href="https://keep-pass-madeup.example/">Keep current password</a></p>' }), 'it-notice-outside'), undefined, 'a confirmed sender that has written before');
});

test('job-scam: weekly pay with a move to text or a check', async () => {
    const r = await run({ from: 'Dr. Lane Madeup <someone@yahoo.com>', dmarc: 'pass', subject: 'Part-time job offer',
        body: '<p>I am hiring a personal assistant, $450 per week. Text me on WhatsApp and I will send you a check for supplies.</p>' });
    assert.equal(sign(r, 'job-scam').weight, 3);
    assert.equal(sign(await run({ dmarc: 'pass', subject: 'Now hiring', body: '<p>We are hiring bus drivers for next year. Apply on our site.</p>' }), 'job-scam'), undefined);
});

test('unverified-urgent-ask: 1, only when the sender isn\'t confirmed', async () => {
    const body = '<p>Your account will be suspended within 24 hours. Verify your account now.</p>';
    assert.equal(sign(await run({ body }), 'unverified-urgent-ask').weight, 1);
    assert.equal(sign(await run({ dmarc: 'pass', body }), 'unverified-urgent-ask'), undefined);
});
