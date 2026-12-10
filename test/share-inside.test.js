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

// A Google Meet call invitation shows only the caller's address as the name, with no Reply-To.
const meet = ({ caller = SHARER, dmarc = 'pass' } = {}) => Buffer.from([
    `From: "${caller} (via Google Meet)" <meetings-noreply@google.com>`, `To: ${READER}`,
    `Subject: Happening now: ${caller} is inviting you to a video call`, `Message-ID: <meet${++n}@google.com>`,
    `Authentication-Results: mx.google.com; dkim=pass header.d=google.com; spf=pass; dmarc=${dmarc} header.from=google.com`,
    'Content-Type: text/html', '',
    `<p>${caller} is inviting you to a video call.</p><p><a href="https://meet.google.com/abc-defg-hij">Join Call</a></p>`
    + '<p><a href="https://meet.google.com/abc-defg-hij">meet.google.com/abc-defg-hij</a></p><p>Google LLC</p>'].join('\r\n'));

test('a Google Meet call from an account of your directory is inside; the address as a name never counts otherwise', async () => {
    const ctx = { mailbox: READER, orgDomains: [ORG], keepAiFacts: true };
    const known = Object.assign({ staff: staff([SHARER, READER]) }, ctx);
    const r = await analyze(await readMessage(meet()), known);
    assert.equal(r.shareInside, true, JSON.stringify(r.signals.map(s => s.kind)));
    // (0.6.218) The address is the account's own name, which it chooses: inside for the policy, but the AI reads it.
    assert.equal(r.insideClaimed, true);
    assert.equal(typeof r.ai.probability, 'number', JSON.stringify(r.ai));
    // Any Google account can call itself by an address: without the directory, or for an address it doesn't have, not inside.
    assert.equal((await analyze(await readMessage(meet()), ctx)).shareInside, undefined, 'the directory isn\'t known');
    assert.equal((await analyze(await readMessage(meet({ caller: `principal.notreal@${ORG}` })), known)).shareInside, undefined, 'not in the directory');
    assert.equal((await analyze(await readMessage(meet({ caller: 'someone@gmail.com' })), known)).shareInside, undefined, 'a personal account');
    assert.equal((await analyze(await readMessage(meet({ dmarc: 'fail' })), known)).shareInside, undefined, 'Gmail didn\'t confirm Google');
    // The name's address is never taken as the person's own (relaySigns, the mass-share count read relay.address).
    const relay = N.platformNotification({ senderName: `${SHARER} (via Google Meet)`, senderAddress: 'meetings-noreply@google.com', auth: { dmarc: 'pass', headerFrom: 'google.com' } }, [ORG]);
    assert.equal(relay.address, null);
    assert.equal(relay.nameAddress, SHARER);
});

// A Docs comment notification shows only the commenter's name.
const comment = ({ name = 'Sky Studentson', dmarc = 'pass', text = '' } = {}) => Buffer.from([
    `From: "${name} (Google Docs)" <comments-noreply@docs.google.com>`, `To: ${READER}`,
    `Subject: ${name} - Volcano report - Sky, you included some interesting facts`, `Message-ID: <doc${++n}@docs.google.com>`,
    `Authentication-Results: mx.google.com; dkim=pass header.d=docs.google.com; spf=pass; dmarc=${dmarc} header.from=docs.google.com`,
    'Content-Type: text/html', '',
    `<p>${name} replied to a comment in the document.</p>${text}<p><a href="https://docs.google.com/document/d/1AbCdEf/edit?disco=AAAA">Volcano report</a></p>`
    + '<p><a href="https://docs.google.com/document/d/1AbCdEf/edit?disco=AAAA">Open</a></p><p>Google LLC</p>'].join('\r\n'));

test('a Docs comment by a name in your directory is inside; a name that isn\'t, or an outside account shown, is not', async () => {
    const E = require('../src/engine/spruce').load();
    const colleagues = new Set([E.colleagueNameHash('Sky Studentson')]);
    const ctx = { mailbox: READER, orgDomains: [ORG], keepAiFacts: true, colleagues };
    const r = await analyze(await readMessage(comment()), ctx);
    assert.equal(r.shareInside, true, JSON.stringify(r.signals.map(s => s.kind)));
    // (0.6.218) A name alone (the account's to choose): inside for the policy, but the AI reads it.
    assert.equal(r.insideClaimed, true);
    assert.equal(typeof r.ai.probability, 'number', JSON.stringify(r.ai));
    assert.equal((await analyze(await readMessage(comment({ name: 'Prize Desk' })), ctx)).shareInside, undefined, 'a name not in the directory');
    assert.equal((await analyze(await readMessage(comment()), { mailbox: READER, orgDomains: [ORG] })).shareInside, undefined, 'no directory');
    assert.equal((await analyze(await readMessage(comment({ dmarc: 'fail' })), ctx)).shareInside, undefined, 'Gmail didn\'t confirm Google');
    // The account shown in the text wins over the name: an outside account isn't inside, whatever the name.
    assert.equal((await analyze(await readMessage(comment({ text: '<p>Sky Studentson (someone@gmail.com) replied.</p>' })), ctx)).shareInside, undefined);
});
