'use strict';
// 0.6.119: monitor mode changes nothing in a mailbox. A check on a retried email made the SPRUCE/Moved label (the label
// lookup made a missing label) in every mailbox where an email was tried again, with nothing moved. Every address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { GmailClient } = require('../src/gmail/client');

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`, ADMIN = `it.madeup@${ORG}`;
const raw = Buffer.from(['From: Newsletter <news@club-mail.example>', `To: ${USER}`, 'Subject: This week', 'Message-ID: <w1@club-mail.example>',
    'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=club-mail.example', 'Content-Type: text/plain', '', 'Hello, here is the news of the week.'].join('\r\n'));

test('the label lookup makes a label only when asked to: a check only looks', async () => {
    const calls = [];
    const fetch = async (url, opts) => {
        calls.push(`${opts.method} ${url.replace(/\?.*/, '').replace(/^.*\/users\/[^/]+/, '')}`);
        return { ok: true, status: 200, json: async () => (opts.method === 'POST' ? { id: 'Label_9' } : { labels: [] }), text: async () => '' };
    };
    const g = new GmailClient({ tokenFor: async () => 't' }, { fetch });
    assert.equal(await g.labelId(USER, 'SPRUCE/Moved', { create: false }), null);
    assert.ok(!calls.some(c => c.startsWith('POST')), JSON.stringify(calls));
    assert.equal(await g.labelId(USER, 'SPRUCE/Moved'), 'Label_9', 'a move still makes it');
    assert.ok(calls.some(c => c === 'POST /labels'));
});

test('monitor mode: an email tried again (and any other) makes no label and changes nothing in the mailbox', async () => {
    const made = [], modified = [];
    const gmail = {
        raw: async () => ({ id: 'm1', threadId: 't1', labelIds: ['INBOX', 'UNREAD'], internalDate: Date.now(), raw }),
        labelId: async (u, name, o = {}) => { if (o.create !== false) made.push(name); return o.create === false ? null : `L_${name}`; },
        modify: async (...a) => { modified.push(a); return {}; }, labels: async () => ['INBOX']
    };
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, MODE: 'monitor' }), store: new MemoryStore(), gmail, log: { error() {}, warn() {} } });
    await svc.checkMessageNow(USER, 'm1', 2);
    await svc.checkMessageNow(USER, 'm1', 1);
    assert.deepEqual(made, [], 'no label made');
    assert.deepEqual(modified, [], 'nothing changed in the mailbox');
});

// (0.6.266) What an email is, for its kind label (Settings → Policy → Gmail labels): one label, the kind it is now.
test('0.6.266: an email\'s kind label: what it came in as, then an admin\'s answer (Safe: none)', () => {
    const L = require('../src/labels');
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER });
    assert.equal(L.kindOfDecision({ action: 'move', trigger: 'spam' }, { adult: { kind: 'adult' } }, cfg), 'adult');
    assert.equal(L.kindOfDecision({ action: 'move', trigger: 'rules' }, { adult: { kind: 'sextortion' } }, cfg), 'sextortion');
    assert.equal(L.kindOfDecision({ action: 'would-move', trigger: 'spam' }, {}, cfg), 'spam');
    assert.equal(L.kindOfDecision({ action: 'move', trigger: 'ai' }, {}, cfg), 'phishing');
    assert.equal(L.kindOfDecision({ action: 'flag' }, {}, cfg), 'suspicious');
    assert.equal(L.kindOfDecision({ action: 'flag' }, {}, Object.assign({}, cfg, { ignoreSuspicious: true })), null, 'Ignore suspicious');
    assert.equal(L.kindOfDecision({ action: 'promo' }, {}, cfg), 'promotional');
    assert.equal(L.kindOfDecision({ action: 'none' }, {}, cfg), null);
    assert.equal(L.kindOfRecord({ action: 'flag', markedBy: 'a', falseAlarm: false, spam: true }), 'spam', 'answered Spam');
    assert.equal(L.kindOfRecord({ action: 'move', trigger: 'spam', markedBy: 'a', falseAlarm: false }), 'phishing', 'answered Phishing');
    assert.equal(L.kindOfRecord({ action: 'move', adult: 'adult', markedBy: 'a', falseAlarm: false, spam: true }), 'adult');
    assert.equal(L.kindOfRecord({ action: 'move', markedBy: 'a', falseAlarm: true }), null, 'Safe: no label');
    assert.equal(L.kindOfRecord({ action: 'flag', markedBy: 'a', unclear: true }), 'suspicious', 'Not sure: as it came in');
    assert.deepEqual(L.labelsOn(cfg), [], 'all off by default');
    assert.deepEqual(L.labelsOn(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, SUSPICIOUS_LABEL: 'true' })), ['adult', 'sextortion', 'suspicious'], 'SUSPICIOUS_LABEL from before 0.6.266');
    assert.deepEqual(L.labelsOn(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, LABELS: 'moved, spam, nonsense' })), ['spam', 'moved']);
    assert.deepEqual(L.namesToRemove(cfg, 'moved'), ['SPRUCE/Moved', 'SPRUCE/Moved/Phishing', 'SPRUCE/Moved/Spam', 'SPRUCE/Moved/Adult', 'SPRUCE/Moved/Suspicious'], 'with the old sub-labels');
});
