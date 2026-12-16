'use strict';
// (0.6.241) Copies of one email from inside the organization: a copy whose body an instance has just downloaded reads only its
// headers and reuses the body, and is judged exactly as if downloaded whole. Every address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { CopyBodies, bodyHash, MIN_BYTES, TTL_MS } = require('../src/gmail/copy-bodies');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { GoogleApiError } = require('../src/gmail/client');

const ORG = ['maple-schools.example'];
const A = 'reader.madeup@maple-schools.example', B = 'teacher.samplefield@maple-schools.example';
// A long district newsletter (made up), over MIN_BYTES.
const BODY = ['<html><body><h1>Winter schedule and building hours</h1>',
    ...Array.from({ length: 700 }, (_, i) => `<p>Item ${i}: the library opens at 8 am and the front office at 7:30 am during the winter weeks.</p>`),
    '<p>Questions: <a href="https://www.maple-schools.example/winter">the district page</a>.</p></body></html>', ''].join('\r\n');

function email(to, o = {}) {
    const body = o.body || BODY;
    const bh = o.bh || bodyHash(Buffer.from(o.signedBody || body), 'relaxed', 'sha256');
    const sig = `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=${o.d || 'maple-schools.example'}; s=google;${o.l ? ' l=100;' : ''} h=from:to:subject:message-id; bh=${bh}; b=AbCdEfGhMadeupSignature0123456789`;
    const head = [
        `Delivered-To: ${to}`,
        `Received: by 2002:a05:madeup with SMTP id ${to.length}madeup${to.charCodeAt(0)};        Mon, 14 Dec 2026 07:20:17 -0800 (PST)`,
        ...(o.forgedAr ? ['Authentication-Results: relay.madeup.example; dkim=pass header.i=@maple-schools.example'] : []),
        `Authentication-Results: mx.google.com;       dkim=${o.dkim || 'pass'} header.i=@${o.d || 'maple-schools.example'} header.s=google header.b=${o.headerB || 'AbCdEfGh'};       spf=pass smtp.mailfrom=news@maple-schools.example;       dmarc=pass (p=NONE) header.from=maple-schools.example`,
        sig, ...(o.twoSigs ? [sig.replace('s=google', 's=other')] : []),
        `From: District Office <${o.from || 'news@maple-schools.example'}>`,
        'To: all-staff@maple-schools.example',
        'Subject: Winter schedule and building hours',
        `Message-ID: ${o.mid || '<winter-1@maple-schools.example>'}`,
        'MIME-Version: 1.0',
        'Content-Type: text/html; charset="UTF-8"'];
    return Buffer.from(`${head.join('\r\n')}\r\n\r\n${body}`);
}
// Gmail's format metadata from a raw email: every header, in order (values unfolded).
function metadataOf(raw) {
    const head = raw.toString('utf8').split('\r\n\r\n')[0].replace(/\r\n[ \t]+/g, ' ');
    return head.split('\r\n').map(l => { const i = l.indexOf(':'); return { name: l.slice(0, i), value: l.slice(i + 1).trim() }; });
}

test('a copy with the same signed body: the body kept is reused, with the copy\'s own headers', () => {
    const c = new CopyBodies();
    assert.equal(c.active(), false, 'nothing kept: headers are never read first');
    assert.equal(c.remember(email(A), ORG), true);
    assert.equal(c.active(), true);
    const raw = c.find(metadataOf(email(B)), ORG);
    assert.ok(raw);
    assert.equal(raw.toString(), email(B).toString(), 'byte for byte the copy Gmail holds for the other reader');
});

test('relaxed canonicalization: spaces at line ends and runs of spaces are the only differences it ignores', () => {
    const a = bodyHash(Buffer.from('Hello  world \r\nBye\r\n\r\n'), 'relaxed', 'sha256');
    assert.equal(a, bodyHash(Buffer.from('Hello world\r\nBye\r\n'), 'relaxed', 'sha256'));
    assert.notEqual(a, bodyHash(Buffer.from('Hello world\r\nBye now\r\n'), 'relaxed', 'sha256'));
    assert.notEqual(bodyHash(Buffer.from('a  b\r\n'), 'simple', 'sha256'), bodyHash(Buffer.from('a b\r\n'), 'simple', 'sha256'));
});

test('never reused: from outside, unsigned or failed, two signatures, l=, a sender\'s result above Gmail\'s, other ids', () => {
    const c = new CopyBodies();
    assert.equal(c.remember(email(A), ORG), true);
    const refused = {
        'From outside': { from: 'news@other-district.example' },
        'signed by another domain': { d: 'mailer.example' },
        'DKIM failed': { dkim: 'fail' },
        'two signatures': { twoSigs: true },
        'l= (only part of the body signed)': { l: true },
        'a result written above Gmail\'s': { forgedAr: true },
        'header.b of another signature': { headerB: 'ZzZzZzZz' },
        'another Message-ID': { mid: '<winter-2@maple-schools.example>' },
        'another body (its own hash)': { body: BODY.replace('8 am', '9 am') }
    };
    for (const [why, o] of Object.entries(refused)) assert.equal(c.find(metadataOf(email(B, o)), ORG), null, why);
    assert.ok(c.find(metadataOf(email(B)), ORG), 'the same copy still matches');
});

test('kept only when the body really hashes to its bh=, is large enough, and for 20 minutes', () => {
    let t = 1e12;
    const c = new CopyBodies({ now: () => t });
    assert.equal(c.remember(email(A, { signedBody: 'another body' }), ORG), false, 'a body that doesn\'t hash to bh= is never kept');
    const small = 'Short note.\r\n';
    assert.ok(small.length < MIN_BYTES);
    assert.equal(c.remember(email(A, { body: small }), ORG), false, 'a small email downloads quickly anyway');
    assert.equal(c.remember(email(A), ORG), true);
    t += TTL_MS + 1;
    assert.equal(c.active(), false);
    assert.equal(c.find(metadataOf(email(B)), ORG), null);
});

function fakeGmail(messages) {
    const g = { rawCalls: [], metaCalls: [] };
    const at = Date.now();
    Object.assign(g, {
        raw: async (user, id) => { g.rawCalls.push(id); const m = messages[id]; if (!m) throw new GoogleApiError(404, 'gone', 'get'); return { id, threadId: `t${id}`, labelIds: ['INBOX', 'UNREAD'], historyId: null, internalDate: at, raw: m }; },
        metadata: async (user, id) => { g.metaCalls.push(id); const m = messages[id]; if (!m) throw new GoogleApiError(404, 'gone', 'get'); return { id, threadId: `t${id}`, labelIds: ['INBOX', 'UNREAD'], historyId: null, internalDate: at, headers: metadataOf(m) }; },
        labelId: async (u, name) => `L_${name}`,
        modify: async () => ({}), threadSize: async () => 1
    });
    return g;
}
const strip = (r) => JSON.parse(JSON.stringify(r, (k, v) => (['user', 'messageId', 'at', 'ms', 'key', 'threadId'].includes(k) ? undefined : v)));

test('the pipeline: the second reader\'s copy reads its headers only, and is judged exactly as when downloaded whole', async () => {
    const msgs = { a1: email(A), b1: email(B), c1: email('third.testwood@maple-schools.example') };
    const make = (env) => {
        const store = new MemoryStore();
        const gmail = fakeGmail(msgs);
        const svc = new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: `${A},${B},third.testwood@maple-schools.example`, FIRST_SEEN_LEARNING_DAYS: '0' }, env)), store, gmail, log: { error() {}, warn() {} } });
        return { svc, gmail, store };
    };
    const on = make({});
    const judged = {};
    const readAndJudge = on.svc.readAndJudge.bind(on.svc);
    on.svc.readAndJudge = (user, msg, opts) => { judged[msg.id] = msg; return readAndJudge(user, msg, opts); };
    const first = await on.svc.checkMessageNow(A, 'a1', 1);
    const second = await on.svc.checkMessageNow(B, 'b1', 1);
    assert.deepEqual(on.gmail.rawCalls, ['a1'], 'the second copy\'s body was not downloaded');
    assert.deepEqual(on.gmail.metaCalls, ['b1']);
    assert.equal(judged.b1.raw.toString(), msgs.b1.toString(), 'the checks read exactly the copy Gmail holds for that reader');
    assert.deepEqual([judged.b1.threadId, judged.b1.labelIds], ['tb1', ['INBOX', 'UNREAD']]);
    // The same copy judged with the feature off (downloaded whole): the same verdict, signs and score.
    const off = make({ COPY_BODIES: 'off' });
    await off.svc.checkMessageNow(A, 'a1', 1);
    const whole = await off.svc.checkMessageNow(B, 'b1', 1);
    assert.deepEqual(off.gmail.rawCalls, ['a1', 'b1']);
    assert.deepEqual(off.gmail.metaCalls, []);
    assert.deepEqual(strip(second), strip(whole));
    assert.equal(first.action, second.action);
    // Mail from outside (no body kept for it) is downloaded whole after its headers are read.
    const outside = make({});
    await outside.svc.checkMessageNow(A, 'a1', 1);
    msgs.x1 = email(B, { from: 'news@other-district.example', mid: '<other@other-district.example>' });
    await outside.svc.checkMessageNow(B, 'x1', 1);
    assert.deepEqual(outside.gmail.rawCalls, ['a1', 'x1']);
});

test('(0.6.252) headers are read first only while tries are left: 25 after a body is kept, 25 more after each copy found', () => {
    let t = 1e12;
    const c = new CopyBodies({ now: () => t });
    assert.equal(c.remember(email(A), ORG), true);
    assert.equal(c.active(), true);
    const other = metadataOf(email(B, { mid: '<something-else@maple-schools.example>' }));
    for (let i = 0; i < 24; i++) { assert.equal(c.find(other, ORG), null); assert.equal(c.active(), true, `try ${i + 1}`); }
    assert.equal(c.find(other, ORG), null);
    assert.equal(c.active(), false, 'after 25 that found nothing: other mail is downloaded straight away');
    assert.equal(c.stats.missed, 25);
    // A copy of a newly kept body: tries again, and each copy found gives 25 more.
    assert.equal(c.remember(email(A, { mid: '<winter-2@maple-schools.example>' }), ORG), true);
    for (let i = 0; i < 20; i++) c.find(other, ORG);
    assert.ok(c.find(metadataOf(email(B, { mid: '<winter-2@maple-schools.example>' })), ORG), 'the copy found');
    for (let i = 0; i < 24; i++) c.find(other, ORG);
    assert.equal(c.active(), true, 'still: the copy refilled the tries');
    c.find(other, ORG);
    assert.equal(c.active(), false);
    // Past the 20 minutes, nothing is kept whatever the tries.
    c.remember(email(A, { mid: '<winter-3@maple-schools.example>' }), ORG);
    t += TTL_MS + 1;
    assert.equal(c.active(), false);
});
