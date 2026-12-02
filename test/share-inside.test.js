'use strict';
// 0.6.136: a Google Drive share that one of your own people sent ("Name (via Google Drive)" <drive-shares-dm-noreply@google.com>,
// replies going to their own account) is mail from inside. Told "a colleague's name on an outside address", the AI scored such a
// share 98% and its score alone moved it. Every name, address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const N = require('../src/engine/notifications');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { decide, suspiciousWhy } = require('../src/policy');
const { loadConfig } = require('../src/config');

const ORG = 'maple-schools.example';
const READER = `riley.madeup@${ORG}`, SHARER = `dana.samplefield@${ORG}`;
let n = 0;
const share = ({ name = 'Dana Samplefield', account = SHARER, dmarc = 'pass', from = 'drive-shares-dm-noreply@google.com' } = {}) => Buffer.from([
    `From: "${name} (via Google Drive)" <${from}>`, `To: ${READER}`, `Reply-To: "${name}" <${account}>`,
    'Subject: Item shared with you: "Grade 3 test schedule.pdf"', `Message-ID: <share${++n}@google.com>`,
    `Authentication-Results: mx.google.com; dkim=pass header.d=google.com; spf=pass; dmarc=${dmarc} header.from=google.com`,
    'Content-Type: text/html', '',
    `<p>${name} shared an item</p><p>${name} (<a href="mailto:${account}">${account}</a>) has shared the following item:</p>`
    + '<p><a href="https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/view?usp=sharing_eil">Grade 3 test schedule.pdf</a></p>'
    + '<p><a href="https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/view?usp=sharing_eip">Open</a></p>'
    + `<p>Google LLC. You have received this email because ${account} shared a file or folder located in Google Drive with you.</p>`].join('\r\n'));

const relay = (o) => Object.assign({ platform: 'Google', via: 'Google Drive', name: 'Dana Samplefield', address: SHARER, inside: true, classroom: false }, o);
const staff = (accounts) => ({ byEmail: new Map(accounts.map(a => [a, 'h'])) });

test('googleShareInside: only a Google notification Gmail confirmed, for an account of yours (in the directory when it is known)', () => {
    assert.equal(N.googleShareInside(relay(), { verified: true }), true);
    assert.equal(N.googleShareInside(relay(), { verified: true, staff: staff([SHARER]) }), true);
    assert.equal(N.googleShareInside(relay(), { verified: true, staff: staff([READER]) }), false, 'an address of your domain the directory doesn\'t have');
    assert.equal(N.googleShareInside(relay(), { verified: false }), false, 'Gmail didn\'t confirm Google sent it');
    assert.equal(N.googleShareInside(relay({ address: 'someone@gmail.com', inside: false }), { verified: true }), false, 'a personal account');
    assert.equal(N.googleShareInside(relay({ address: null, inside: null }), { verified: true }), false, 'no account shown');
    assert.equal(N.googleShareInside(relay({ platform: 'DocuSign' }), { verified: true }), false, 'Google\'s only');
    assert.equal(N.googleShareInside(relay({ classroom: true }), { verified: true }), false, 'Classroom has its own rule');
    assert.equal(N.googleShareInside(null, { verified: true }), false);
});

test('a colleague\'s Drive share is inside: the AI doesn\'t read it by default, and when it does it isn\'t told "a colleague\'s name on an outside address"', async () => {
    const ctx = { mailbox: READER, orgDomains: [ORG], keepAiFacts: true };
    const r = await analyze(await readMessage(share()), ctx);
    assert.equal(r.shareInside, true, JSON.stringify(r.signals.map(s => s.kind)));
    assert.equal(r.classroomInside, undefined);
    assert.equal(r.ai.skipped, 'share', JSON.stringify(r.ai));
    assert.equal(r.aiFacts.org, 'inside');
    const on = await analyze(await readMessage(share()), Object.assign({ aiInside: true, colleagues: new Set([require('../src/engine/spruce').load().colleagueNameHash('Dana Samplefield')]) }, ctx));
    assert.equal(typeof on.ai.probability, 'number');
    assert.notEqual(on.aiFacts.identity && on.aiFacts.identity.colleague, true, JSON.stringify(on.aiFacts.identity));
    // Not inside: a personal account's share, and one Gmail couldn't confirm Google sent.
    const personal = await analyze(await readMessage(share({ name: 'Prize Desk', account: 'someone@gmail.com' })), ctx);
    assert.equal(personal.shareInside, undefined);
    assert.equal(typeof personal.ai.probability, 'number');
    const forged = await analyze(await readMessage(share({ dmarc: 'fail' })), ctx);
    assert.equal(forged.shareInside, undefined);
});

test('the policy: the AI alone never moves a colleague\'s share; the rules still do', () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce', MOVE_ON_RULES: 'on' });
    const base = { status: 'clean', score: 0, signals: [], shareInside: true, verified: true, platformNote: true };
    assert.notEqual(decide(Object.assign({}, base, { ai: { probability: 0.98 } }), cfg).action, 'move');
    assert.match(suspiciousWhy(Object.assign({}, base, { ai: { probability: 0.98 } }), cfg), /Google share or notification sent by one of your people .*doesn't move it/);
    assert.equal(decide(Object.assign({}, base, { status: 'flagged', score: 6, ai: { probability: 0.1 } }), cfg).action, 'move', 'the rules still do');
    assert.equal(decide({ status: 'clean', score: 0, signals: [], verified: true, ai: { probability: 0.98 } }, cfg).action, 'move', 'an outside sender: as before');
});
