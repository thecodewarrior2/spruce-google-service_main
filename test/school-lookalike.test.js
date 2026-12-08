'use strict';
// 0.6.184: a school district's domain with a digit written for a letter (src/school-lookalike.js), another district's name
// borrowed for vendor-credit fraud. Every district, company, person and domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const SL = require('../src/school-lookalike');
const ST = require('../src/standing');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', PAT = `pat.fakewell@${ORG}`;

test('a digit for a letter in a school district\'s domain, and the numbers districts really use', () => {
    const real = (d) => { const r = SL.digitForLetter(d); return r && r.real; };
    assert.equal(real('0akvaleschools.example'), 'oakvaleschools.example', 'a zero for an "o", starting the name');
    assert.equal(real('cedarva1eschools.example'), 'cedarvaleschools.example', 'a one for an "l"');
    assert.equal(real('d1strict-cedarvale.example'), 'district-cedarvale.example', 'a one for an "i"');
    assert.equal(SL.digitForLetter('d1strict-cedarvale.example').letter, 'i');
    assert.equal(real('cedarvale-schoo1s.example'), 'cedarvale-schools.example', 'inside the school word');
    assert.equal(real('cedarvale5chools.example'), 'cedarvaleschools.example', 'a five for an "s"');
    assert.equal(real('cedar-c0unty-schools.example'), 'cedar-county-schools.example', 'in a hyphenated part');
    assert.equal(real('cedarvale-sch00ls.example'), 'cedarvale-schools.example', 'two in a row');
    for (const d of ['oakvaleschools.example', 'cedarvale.k12.fl.us', 'cedarvale-k12.example', 'district214.example', 'usd259.example',
        'ps118schools.example', 'sd5schools.example', 'ps1schools.example', 'w3schools.com', 'educ8technology.example', 'cedarvale1.example',
        'lake-1schools.example', 'madeupc0.example', 'madeup-k12-0rg.example'])
        assert.equal(SL.digitForLetter(d), null, d);
});

test('the sign: 5 from a new or unconfirmed domain, 3 confirmed, 1 confirmed and old; +2 when it asks for a quote or an account', () => {
    const facts = (over = {}) => Object.assign({ senderAddress: 'ira.madeup@0akvaleschools.example', subject: 'Hello', replyTo: [] }, over);
    const sign = (o = {}, f = {}) => SL.schoolLookalikeSigns(E, facts(f), Object.assign({ orgDomains: [ORG], bodyText: 'Hello, how are you?' }, o));
    assert.equal(sign({ verified: false })[0].weight, 5, 'Gmail couldn\'t confirm it');
    assert.equal(sign({ verified: true, senderAge: 12 })[0].weight, 5, 'registered 12 days ago');
    assert.match(sign({ verified: true, senderAge: 12 })[0].text, /registered 12 days ago/);
    assert.equal(sign({ verified: true })[0].weight, 3, 'confirmed, age unknown');
    assert.equal(sign({ verified: true, senderAge: 3000 })[0].weight, 1, 'confirmed and eight years old');
    const asks = { bodyText: 'Kindly add us to your B2B online store as a purchaser and send a quote for 18 laptops.' };
    assert.equal(sign(Object.assign({ verified: true }, asks))[0].weight, 5, 'it asks to be added as a purchaser');
    assert.equal(sign(Object.assign({ verified: true, senderAge: 3000 }, asks))[0].weight, 3);
    assert.match(sign(Object.assign({ verified: true }, asks))[0].text, /digit "0" in place of the letter "o" \(oakvaleschools\.example\).*asks for a quote/);
    assert.deepEqual(sign({}, { senderAddress: 'ira.madeup@oakvaleschools.example' }), [], 'the real name');
    assert.deepEqual(sign({ keys: new Set([ST.keyOf('0akvaleschools.example')]) }), [], 'a domain that has sent you clean mail');
    assert.deepEqual(sign({ orgDomains: ['0akvaleschools.example'] }), [], 'your own domain');
    assert.deepEqual(sign({ orgDomains: ['oakvaleschools.example'] }), [], 'a look-alike of your own domain: the look-alike watch\'s, with its marks');
    const reply = sign({ verified: true }, { senderAddress: 'ira.madeup@oakvaleschools.example', replyTo: ['ira.madeup@0akvaleschools.example'] });
    assert.deepEqual(reply.map(s => [s.kind, s.weight]), [['school-lookalike-reply-to', 3]]);
});

test('end to end: a quote request from another district\'s look-alike, Gmail confirming the sender', async () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: 'enforce' });
    const svc = new Service({ cfg, store: new MemoryStore(), gmail: { labelId: async () => 'L', modify: async () => ({}), threadSize: async () => 1 }, log: { error() {}, warn() {} } });
    const raw = (from) => [
        'Authentication-Results: mx.google.com; dkim=pass header.i=@' + from.split('@')[1] + '; spf=pass smtp.mailfrom=' + from.split('@')[1] + '; dmarc=pass (p=NONE) header.from=' + from.split('@')[1],
        `From: Ira Madeup <${from}>`, `To: ${PAT}`, 'Subject: Quote request', 'Date: Tue, 8 Dec 2026 09:00:00 -0500', 'Message-ID: <q1@madeup.example>',
        'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', '',
        'Hello Pat,', '', 'Kindly help me with a quote on 18 notebooks. Kindly add us to your online store as a purchaser.', '',
        'Ira Madeup', 'Director of Technology, Oakvale County Schools'].join('\r\n');
    const fake = await svc.checkPasted(raw('ira.madeup@0akvaleschools.example'), { by: PAT });
    const s = fake.signals.find(x => x.kind === 'school-lookalike');
    assert.ok(s && s.weight === 5, JSON.stringify(fake.signals));
    assert.ok(fake.score >= 5 && ['move', 'would-move'].includes(fake.action), `${fake.score} ${fake.action}`);
    const real = await svc.checkPasted(raw('ira.madeup@oakvaleschools.example'), { by: PAT });
    assert.ok(!real.signals.some(x => /^school-lookalike/.test(x.kind)), 'the real district: no sign');
    assert.equal(real.action, 'none');
});
