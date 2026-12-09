'use strict';
// (0.6.192) Policy → Adult pictures (off by default): a small picture model (TinyPhishLLM's model/adult-pictures/) looks at
// up to 6 pictures an email. Only its Porn and Hentai answers count; a picture alone never makes an email suspicious.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { PNG } = require('pngjs');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const AP = require('../src/engine/adult-pictures');

const ORG = 'maple-schools.example', PAT = `pat.fakewell@${ORG}`;
const REF = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'adult-pictures-reference.json'), 'utf8'));
const fromGrid = (g) => { const d = new Float32Array(224 * 224 * 3); for (let p = 0; p < 224 * 224; p++) { const x = (p % 224 / 28) | 0, y = (p / 224 / 28) | 0; for (let c = 0; c < 3; c++) d[p * 3 + c] = g[(y * 8 + x) * 3 + c] / 255; } return d; };

test('the setting: off by default, on from ADULT_PICTURES or the Policy page, nothing else accepted', async () => {
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG }).adultPictures, 'off');
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, ADULT_PICTURES: 'ON' }).adultPictures, 'on');
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, ADULT_PICTURES: 'true' }).adultPictures, 'off');
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT }), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async () => ({}) }, log: { error() {}, warn() {}, info() {} } });
    await assert.rejects(svc.setPolicy('adultPictures', 'yes', `it@${ORG}`), /off or on/);
    await svc.setPolicy('adultPictures', 'on', `it@${ORG}`);
    await svc.refreshPolicy({ force: true });
    assert.equal(svc.cfg.adultPictures, 'on');
});

// Once vendor/spruce/VENDOR.json pins the model (tools/sync-model.js), tools/fetch-model.js downloads it before the tests.
const pinned = Object.keys(require('../vendor/spruce/VENDOR.json').modelSource.files).some(f => f.includes('/adult-pictures/'));
test('the model matches its made-up reference, and counts only Porn and Hentai', { skip: !pinned && !AP.available() && 'not pinned yet' }, async () => {
    assert.ok(AP.available(), 'tools/fetch-model.js downloads it');
    assert.deepEqual(AP.COUNTED, ['Porn', 'Hentai']);
    for (const c of REF.cases) {
        const p = await AP.classify(fromGrid(c.grid));
        const got = ['Drawing', 'Hentai', 'Neutral', 'Porn', 'Sexy'].map(k => p[k]);
        for (let k = 0; k < 5; k++) assert.ok(Math.abs(got[k] - c.probabilities[k]) < 1e-4, `${c.name}: ${got} vs ${c.probabilities}`);
    }
});

test('resizing: bilinear with the corners aligned; a transparent pixel on white', () => {
    const rgba = new Uint8Array([0, 0, 0, 255, 255, 255, 255, 255, 0, 0, 0, 0, 100, 100, 100, 255]);   // 2×2
    const x = AP.toInput(rgba, 2, 2), at = (px, py, c) => x[(py * 224 + px) * 3 + c];
    assert.equal(at(0, 0, 0), 0);
    assert.equal(at(223, 0, 0), 1);
    assert.equal(at(0, 223, 0), 1, 'transparent: white');
    assert.ok(Math.abs(at(223, 223, 0) - 100 / 255) < 1e-6);
    assert.ok(Math.abs(at(111, 0, 0) - 111 / 223) < 1e-6, 'halfway along the top');
});

const picture = (w, h, red = 200) => { const p = new PNG({ width: w, height: h }); for (let i = 0; i < p.data.length; i += 4) { p.data[i] = red; p.data[i + 1] = 150; p.data[i + 2] = 120; p.data[i + 3] = 255; } return PNG.sync.write(p); };
const email = (words, red) => {
    const b = 'b_ap', pic = picture(240, 240, red);
    return readMessage(Buffer.from([
        'From: "Pictures" <hello@photo-share.example>', `To: ${PAT}`, 'Subject: Pictures for you', 'Message-ID: <ap1@photo-share.example>',
        'Authentication-Results: mx.google.com; dkim=pass header.i=@photo-share.example; spf=pass; dmarc=pass header.from=photo-share.example',
        'MIME-Version: 1.0', `Content-Type: multipart/related; boundary="${b}"`, '', `--${b}`, 'Content-Type: text/html; charset=utf-8', '', `<p>${words}</p><img src="cid:a.png">`, '',
        `--${b}`, 'Content-Type: image/png; name="a.png"', 'Content-Disposition: inline; filename="a.png"', 'Content-ID: <a.png>', 'Content-Transfer-Encoding: base64', '',
        pic.toString('base64').replace(/.{76}/g, '$&\r\n'), '', `--${b}--`, ''].join('\r\n')));
};

test('a picture alone never makes an email suspicious; with adult words it weighs; off looks at nothing', async (t) => {
    const real = AP.scoreOf;
    t.after(() => { AP.scoreOf = real; return require('../src/engine/ocr').stop(); });
    let looked = 0;
    AP.scoreOf = async () => { looked++; return 0.97; };   // a stand-in: no real picture is used in tests
    const ctx = { mailbox: PAT, orgDomains: [ORG] };
    const plainWords = 'Here are the pictures from the weekend trip to the lake. See you Monday.';
    const off = await analyze(await email(plainWords), ctx);
    assert.equal(looked, 0, 'off: nothing looked at');
    assert.ok(!off.signals.some(s => s.kind === 'adult-picture'));
    const alone = await analyze(await email(plainWords), Object.assign({ adultPictures: 'on' }, ctx));
    const note = alone.signals.find(s => s.kind === 'adult-picture');
    assert.ok(note && note.weight === 0, 'a note only');
    assert.equal(alone.score, off.score, 'the score doesn\'t change');
    assert.equal(alone.status, off.status);
    const adultWords = 'Hot singles near you want to meet tonight. Nude pics and sex cams, xxx, no sign-up.';
    const both = await analyze(await email(adultWords), Object.assign({ adultPictures: 'on' }, ctx));
    assert.ok(both.adult, 'the words: adult content');
    assert.equal(both.signals.find(s => s.kind === 'adult-picture').weight, 2);
    AP.scoreOf = async () => 0.6;   // under the line
    const under = await analyze(await email(adultWords, 90),   // another picture (each is scored once an instance)
        Object.assign({ adultPictures: 'on' }, ctx));
    assert.ok(!under.signals.some(s => s.kind === 'adult-picture'));
});
