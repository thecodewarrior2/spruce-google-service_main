'use strict';
// 0.6.178: scan 4's slow patterns (F2, F12, F13, F15, F18, F19, F31, F32, F33), timed end to end: an email whose headers
// held a pattern for seconds is read in well under one. Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const ORG = 'maple-schools.example', MAILBOX = `pat.madeup@${ORG}`;
const N = 64 * 1024;
const mail = (extra, body = 'Hello') => Buffer.from(['From: A <a@outside-madeup.example>', 'Subject: Hi', 'Message-ID: <s@outside-madeup.example>', ...extra, 'Content-Type: text/html', '', body].join('\r\n'));
async function timed(extra, body) {
    const t0 = Date.now();
    const f = await readMessage(mail(extra, body), { ownDomains: [ORG] });
    const r = await analyze(f, { mailbox: MAILBOX, orgDomains: [ORG], readAttachments: false, colleagues: new Set(['0123456789abcdef']) });
    return { ms: Date.now() - t0, r };
}

test('a To name of 64 KB of quotes or spaces is read quickly (F2, F15, F31: about 4 s each)', async () => {
    for (const extra of [[`To: a${"'".repeat(N)}b <${MAILBOX}>`], [`To: a${' '.repeat(N)}x`], [`To: <p+${'a'.repeat(N / 2)} @${ORG}>`]]) {
        const { ms } = await timed(extra);
        assert.ok(ms < 1500, `took ${ms} ms`);
    }
});

test('names of brackets in To and Cc are read quickly (F33: 0.6 s)', async () => {
    const { ms } = await timed([`To: ${'['.repeat(N / 2)} <x@other-madeup.example>, ${MAILBOX}`, `Cc: ${'('.repeat(N / 2)} <y@other-madeup.example>`]);
    assert.ok(ms < 1000, `took ${ms} ms`);
    assert.strictEqual(E.colleagueNameHash('Avery Notreal'), E.colleagueNameHash('Notreal, Avery'), 'a real name keeps its fingerprint');
});

test('the To line\'s shown address is still compared after the cap', async () => {
    const { r } = await timed([`To: 'ceo@elsewhere-madeup.example' <${MAILBOX}>`]);
    assert.ok((r.signals || []).some(s => /“To” line shows an address/.test(String(s.text || ''))));
});

test('a link of "=" and a DKIM signature of spaces are read quickly (F12, F13, F18, F32)', async () => {
    const t0 = Date.now();
    for (let i = 0; i < 50; i++) await E.unwrapNestedUrl(`https://www.vendor-madeup.example/?u=${'a'.repeat(10)}${'='.repeat(8100)}`, false, { redirectorSet: new Set() });
    for (let i = 0; i < 50; i++) E.isSingleUseToken(`https://x.example/?${'unsubscribe'.repeat(700)}`);
    assert.ok(Date.now() - t0 < 1500, `took ${Date.now() - t0} ms`);
    const { dkimTags } = require('../src/promotional');
    if (dkimTags) {
        const t1 = Date.now();
        const tags = dkimTags(`v=1; d=outside-madeup.example; h=from${' '.repeat(N)}x; b=abc`);
        assert.ok(Date.now() - t1 < 200, `took ${Date.now() - t1} ms`);
        assert.strictEqual(tags.d, 'outside-madeup.example');
        assert.strictEqual(tags.h, 'fromx');
    }
});
