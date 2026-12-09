'use strict';
// (0.6.191) Policy → Picture checks: quick (the default: a quick look for QR codes, everything read only when the email is
// suspicious or worse) or full (every picture read for QR codes and words, every time). The AI's input is the same either way.
const test = require('node:test');
const assert = require('node:assert');
const QR = require('qrcode');
const { PNG } = require('pngjs');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { readAttachments, LIMITS } = require('../src/engine/attachments');
const ocr = require('../src/engine/ocr');

const ORG = 'maple-schools.example', PAT = `pat.fakewell@${ORG}`;
const banner = (shade, width = 300) => { const p = new PNG({ width, height: 90 }); for (let i = 0; i < p.data.length; i += 4) { const x = (i / 4) % width; p.data[i] = x < 150 ? shade : 240; p.data[i + 1] = 90; p.data[i + 2] = 160; p.data[i + 3] = 255; } return PNG.sync.write(p); };
const part = (b, name, buf) => [`--${b}`, `Content-Type: image/png; name="${name}"`, `Content-Disposition: inline; filename="${name}"`,
    `Content-ID: <${name}>`, 'Content-Transfer-Encoding: base64', '', buf.toString('base64').replace(/.{76}/g, '$&\r\n'), ''];
const email = async () => {
    const b = 'b_pc', qr = await QR.toBuffer('https://catalog-here.example/december', { width: 260, margin: 2 });
    return readMessage(Buffer.from([
        'From: "Office Supplies" <news@supplies-shop.example>', `To: ${PAT}`, 'Subject: Our December catalog', 'Message-ID: <pc1@supplies-shop.example>',
        'Authentication-Results: mx.google.com; dkim=pass header.i=@supplies-shop.example; spf=pass; dmarc=pass header.from=supplies-shop.example',
        'MIME-Version: 1.0', `Content-Type: multipart/related; boundary="${b}"`, '',
        `--${b}`, 'Content-Type: text/html; charset=utf-8', '', '<p>Our December catalog is here, with new desk organizers and notebooks for the new term.</p><img src="cid:a.png"><img src="cid:code.png">', '',
        ...part(b, 'a.png', banner(30)), ...part(b, 'code.png', qr), `--${b}--`, ''].join('\r\n')));
};

test('the setting: quick by default, full from PICTURE_CHECKS or the Policy page, nothing else accepted', async () => {
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG }).pictureChecks, 'quick');
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PICTURE_CHECKS: 'FULL' }).pictureChecks, 'full');
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PICTURE_CHECKS: 'all' }).pictureChecks, 'quick');
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT }), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async () => ({}) }, log: { error() {}, warn() {}, info() {} } });
    await assert.rejects(svc.setPolicy('pictureChecks', 'everything', `it@${ORG}`), /quick or full/);
    await svc.setPolicy('pictureChecks', 'full', `it@${ORG}`);
    await svc.refreshPolicy({ force: true });
    assert.equal(svc.cfg.pictureChecks, 'full');
});

test('full: every picture read in full and for words; the words feed the request checks, not the AI', async (t) => {
    const real = ocr.textIn;
    t.after(() => { ocr.textIn = real; });
    let reads = 0;
    ocr.textIn = async () => { reads++; return 'Payroll update: please change my direct deposit to my new bank account before Friday.'; };
    const ctx = { mailbox: PAT, orgDomains: [ORG], keepAiFacts: true };
    const quick = await analyze(await email(), ctx);
    assert.equal(quick.picturesDeferred, 1, 'quick: the banner had only the quick look');
    assert.equal(reads, 0, 'quick: no words read from an ordinary email\'s pictures');
    assert.ok(!quick.signals.some(s => /in a picture/.test(s.text)));
    const full = await analyze(await email(), Object.assign({ pictureChecks: 'full' }, ctx));
    assert.equal(full.picturesDeferred, undefined, 'full: everything read in one pass');
    assert.equal(reads, 2, 'full: both pictures read for words');
    const sign = full.signals.find(s => s.kind === 'high-risk-request');
    assert.ok(sign && /\(in a picture\)$/.test(sign.text), JSON.stringify(full.signals.map(s => s.kind)));
});

test('full reads up to 6 pictures for words; the AI is given the first 2 only, as before', async (t) => {
    const real = ocr.textIn;
    t.after(() => { ocr.textIn = real; });
    let n = 0;
    ocr.textIn = async () => `words of picture ${++n}`;
    // Of different widths: pictures of one width in a row are read as one sliced picture.
    const files = [10, 40, 70, 100, 130, 160, 190, 220].map((s, i) => { const buf = banner(s, 300 + 20 * i); return { name: `p${i}.png`, type: 'image/png', size: buf.length, content: buf, inline: true }; });
    const r = await readAttachments(files, { readPictures: true, ocrMax: LIMITS.ocrPicturesFull });
    assert.equal(LIMITS.ocrPicturesFull, 6);
    assert.equal(r.pictureText.split('\n').length, 6);
    assert.deepEqual(r.pictureTextAi.split('\n'), ['words of picture 1', 'words of picture 2']);
    n = 0;
    const before = await readAttachments(files, { readPictures: true });
    assert.equal(before.pictureText, before.pictureTextAi, 'the default: 2 pictures, as before');
    assert.equal(before.pictureText.split('\n').length, 2);
});
