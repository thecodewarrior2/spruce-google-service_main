'use strict';
// 0.6.119: monitor mode changes nothing in a mailbox. A check on a retried email made the SPRUCE/Moved label (the label
// lookup made a missing label) in every mailbox where an email was tried again, with nothing moved. And the empty labels
// can be removed on an admin's request. Every address and email here is made up.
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

test('the empty labels removed on an admin\'s request, a mailbox at a time; one holding moved emails kept', async () => {
    const store = new MemoryStore();
    for (const u of ['a', 'b', 'c']) await store.putUser(`${u}.madeup@${ORG}`, { watched: true });
    const deleted = [];
    const counts = { [`a.madeup@${ORG}`]: 0, [`b.madeup@${ORG}`]: 4, [`c.madeup@${ORG}`]: 0 };
    const gmail = {
        labelId: async (u, name, o = {}) => (name === 'SPRUCE/Moved' ? `L_${u}` : null),
        labelCounts: async (u) => ({ messages: counts[u], threads: counts[u] }),
        deleteLabel: async (u, id) => { deleted.push(u); }
    };
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, MODE: 'monitor' }), store, gmail, log: { error() {}, warn() {} } });
    assert.equal(await svc.labelCleanupStep(), null, 'nothing asked: nothing done');
    assert.ok((await svc.requestLabelCleanup(ADMIN)).ok);
    assert.equal((await svc.requestLabelCleanup(ADMIN)).status, 409, 'once at a time');
    const r = await svc.labelCleanupStep({ pageSize: 2 });
    assert.deepEqual([r.checked, r.removed, r.done], [3, 2, true]);
    assert.deepEqual(deleted.sort(), [`a.madeup@${ORG}`, `c.madeup@${ORG}`], 'the one holding moved emails kept');
    const ev = (await store.listEvents(0)).map(e => e.text).join('\n');
    assert.match(ev, /2 removed from 3 mailboxes checked; 1 kept/);
});
