'use strict';
// 0.6.176: scan 4's findings about a lure set apart as "an earlier message" (F3, F16) and copies the service answered by
// itself, which the re-checks never looked at again (F17). Every address, domain and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example', MAILBOX = `rowan.testwood@${ORG}`;
const LURE = 'Please buy six gift cards for the staff today and send me the codes from the back.';
const reply = () => readMessage(Buffer.from([`From: Pat Madeup <pat@outside-madeup.example>`, `To: ${MAILBOX}`, 'Subject: RE: Thursday', 'Message-ID: <r2@outside-madeup.example>',
    'In-Reply-To: <r1@outside-madeup.example>', 'References: <r1@outside-madeup.example>', 'Content-Type: text/html', '',
    `<p>See below.</p><div class="gmail_quote"><blockquote>${LURE}</blockquote></div>`].join('\r\n')));
const asks = (r) => (r.signals || []).some(s => s && s.kind === 'high-risk-request');

test('F3: a lure in quote markup is read by the text checks and the AI unless the reader wrote in the conversation', async () => {
    const f = await reply();
    assert.match(f.quotedText, /gift cards/, 'the lure is in the quoted part');
    const base = { mailbox: MAILBOX, orgDomains: [ORG], readAttachments: false, keepAiFacts: true };
    const fresh = await analyze(f, Object.assign({}, base, { threadSize: 1 }));
    assert.ok(asks(fresh), 'a made-up In-Reply-To no longer hides the lure from the text checks');
    assert.match(fresh.aiFacts.bodyText, /gift cards/, 'the AI reads it too');
    const real = await analyze(f, Object.assign({}, base, { threadSize: 3, readerWrote: true }));
    assert.ok(!asks(real), 'in the reader\'s own conversation the quote is the earlier message, as before');
    assert.doesNotMatch(real.aiFacts.bodyText, /gift cards/);
});

test('F16: a thread of the sender\'s own emails, the reader never writing, is not a real conversation', async () => {
    const f = await reply();
    const base = { mailbox: MAILBOX, orgDomains: [ORG], readAttachments: false };
    assert.ok(asks(await analyze(f, Object.assign({}, base, { threadSize: 2, readerWrote: false }))));
    assert.ok(asks(await analyze(f, Object.assign({}, base, { threadSize: 2, extraFacts: { thread: { reply: true, size: 2, readerWrote: false } } }))));
    // Unknown whether the reader wrote (an older Gmail look): the thread's size alone, as before.
    assert.ok(!asks(await analyze(f, Object.assign({}, base, { threadSize: 2 }))));
});

test('F17: an admin\'s answer replaces the service\'s own, and Undo brings it back', async () => {
    const s = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: MAILBOX }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    const key = `${MAILBOX}:m1`;
    await s.store.saveRecord({ key, user: MAILBOX, messageId: 'm1', processedAt: Date.now(), receivedAt: Date.now(), action: 'flag', state: 'inbox', sender: { address: 'pat@outside-madeup.example' },
        falseAlarm: true, markedBy: 'an admin', autoAnswered: { kind: 'remembered', at: Date.now() } });
    await s.mark(key, false, 'another admin');
    let r = await s.store.getRecord(key);
    assert.strictEqual(r.autoAnswered, null);
    assert.strictEqual(r.markedBy, 'another admin');
    await s.undoAnswer(key, 'another admin', { quiet: true });
    r = await s.store.getRecord(key);
    assert.strictEqual(r.autoAnswered.kind, 'remembered');
    assert.strictEqual(r.markedBy, 'an admin');
});

test('F17: a copy the service answered Safe by itself is checked again, and only strong evidence outweighs the answer', async () => {
    const { recordKey } = require('../src/pipeline');
    const mail = (body) => Buffer.from([`From: Pat <pat@outside-madeup.example>`, `To: ${MAILBOX}`, 'Subject: Invoice', 'Message-ID: <x1@outside-madeup.example>', 'Content-Type: text/html', '', body].join('\r\n'));
    const raws = { m1: mail('<p>Sign in: <a href="https://login-evil.example/paypal">https://www.paypal.com/signin</a></p>'), m2: mail('<p>Your invoice for March is ready. Thank you.</p>') };
    const gmail = new Proxy({ raw: async (u, id) => ({ raw: raws[id], labelIds: ['INBOX', 'UNREAD'], internalDate: String(Date.now()) }) },
        { get(t, k) { return k in t ? t[k] : k === 'then' ? undefined : async () => null; } });
    const s = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: MAILBOX }), store: new MemoryStore(), gmail, log: { error() {}, warn() {} } });
    for (const id of ['m1', 'm2']) await s.store.saveRecord({ key: recordKey(MAILBOX, id), user: MAILBOX, messageId: id, processedAt: Date.now(), receivedAt: Date.now(), action: 'flag', state: 'inbox',
        sender: { address: 'pat@outside-madeup.example' }, falseAlarm: true, markedBy: 'an admin', autoAnswered: { kind: 'remembered', at: Date.now() } });
    const strong = await s.recheckMessage({ user: MAILBOX, id: 'm1', source: 'update' });
    assert.notStrictEqual(strong.outcome, 'skipped');
    const r1 = await s.store.getRecord(recordKey(MAILBOX, 'm1'));
    assert.strictEqual(r1.falseAlarm, null);
    assert.strictEqual(r1.autoAnswerOverridden.was, 'remembered');
    assert.ok(['would-move', 'move'].includes(r1.action));
    const calm = await s.recheckMessage({ user: MAILBOX, id: 'm2', source: 'update' });
    assert.ok(['answered', 'unchanged'].includes(calm.outcome), calm.outcome);
    assert.strictEqual((await s.store.getRecord(recordKey(MAILBOX, 'm2'))).falseAlarm, true);
    // A person's answer still settles it: never judged again.
    await s.store.updateRecord(recordKey(MAILBOX, 'm2'), { autoAnswered: null });
    assert.strictEqual((await s.recheckMessage({ user: MAILBOX, id: 'm2', source: 'update' })).outcome, 'skipped');
});
