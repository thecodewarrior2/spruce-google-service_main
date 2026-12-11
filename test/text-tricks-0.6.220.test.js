'use strict';
// 0.6.220: the keyword rules read words disguised with invisible characters or look-alike letters, phone numbers written
// without separators or with long dashes, and a long email's middle; bold "math" letters count 1, once; "zipcode=" is no
// one-time code; a Classroom invitation from "Mrs. Jane Madeup" or "Ms. Madeup" is that teacher's. Every name, address,
// number (the fictional 555 ones) and domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const KT = require('../src/engine/keyword-text');
const N = require('../src/engine/notifications');
const S = require('../src/staff-names');

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const mail = ({ subject = 'Account notice', body, html = false, from = 'Help Desk <desk@account-notices.example>' }) => Buffer.from([`From: ${from}`, `To: ${USER}`, `Subject: ${subject}`,
    'Message-ID: <t220@account-notices.example>', 'Authentication-Results: mx.google.com; dkim=pass header.i=@account-notices.example; spf=pass; dmarc=pass header.from=account-notices.example',
    'MIME-Version: 1.0', `Content-Type: ${html ? 'text/html' : 'text/plain'}; charset=utf-8`, '', body].join('\r\n'));
const judge = async (o) => analyze(await readMessage(mail(o)), { mailbox: USER, orgDomains: [ORG] });
const kinds = (r) => r.signals.map(s => `${s.kind}:${s.weight}`);
const LURE = 'Your mailbox is full. Reply with your password to verify your account today.';

test('a word disguised with an invisible character or a Cyrillic letter is read as written plainly', async () => {
    const plain = await judge({ body: LURE });
    assert.ok(plain.signals.some(s => s.kind === 'high-risk-request'), kinds(plain).join());
    for (const [how, word] of [['zero-width space', 'pass​word'], ['soft hyphen', 'pass­word'], ['Cyrillic а', 'pаssword']]) {
        const r = await judge({ body: LURE.replace('password', word) });
        assert.ok(r.signals.some(s => s.kind === 'high-risk-request'), `${how}: ${kinds(r).join()}`);
        const d = r.signals.find(s => s.kind === 'disguised-words');
        assert.ok(d && d.weight === 0, `${how}: noted, weight 0`);
    }
    assert.ok(!plain.signals.some(s => s.kind === 'disguised-words'));
    // Text wholly in another alphabet is left alone; an emoji sequence isn't a disguised word.
    assert.equal(KT.keywordText(E, 'Ваш пароль истёк'), 'Ваш пароль истёк');
    assert.equal(KT.disguisedWords('Ваш пароль истёк 👨‍👩‍👧 family'), 0);
    assert.equal(KT.keywordText(E, 'Call 800–555–0199'), 'Call 800-555-0199');
});

test('phone numbers without separators, with long or spaced dashes, are read by the callback rules', () => {
    const say = (n) => `We charged $499.99 to your card for an order you didn't make. To cancel, call ${n}.`;
    for (const n of ['8005550199', '+18005550199', '(800)5550199', '800 - 555 - 0199']) {
        assert.ok(E.bodyScamSigns(say(n)).some(s => s.kind === 'callback-body'), n);
    }
    assert.ok(E.bodyScamSigns(KT.keywordText(E, say('800–555–0199'))).some(s => s.kind === 'callback-body'), 'long dashes, made plain');
    assert.ok(!E.bodyScamSigns(say('order 1234567890')).some(s => s.kind === 'callback-body'), 'a ten-digit number that is no toll-free one');
});

test('a lure in the middle of a long email is read; a lot of hidden text is noted (0)', async () => {
    const filler = (n) => Array.from({ length: n }, (_, i) => `Item ${i}: our spring catalog has new garden chairs and planters.`).join('\n');
    const long = await judge({ body: `${filler(450)}\n${LURE}\n${filler(200)}` });
    const s = long.signals.find(x => x.kind === 'high-risk-request');
    assert.ok(s, kinds(long).join());
    assert.match(s.text, /In the middle of a long email/);
    const hidden = await judge({ html: true, body: `<p>${LURE}</p><div style="display:none">${filler(60)}</div>` });
    const h = hidden.signals.find(x => x.kind === 'hidden-text-bulk');
    assert.ok(h && h.weight === 0, kinds(hidden).join());
});

test('bold "math" letters: one sign of 1, in the subject or the text', async () => {
    const both = await judge({ subject: 'Big \u{1D5E6}\u{1D5EE}\u{1D5F9}\u{1D5F2} today', body: 'Our \u{1D5E6}\u{1D5EE}\u{1D5F9}\u{1D5F2} ends Sunday. Shop now.' });
    const m = both.signals.filter(x => x.kind === 'math-letters');
    assert.equal(m.length, 1);
    assert.equal(m[0].weight, 1);
});

test('"zipcode=" or "promocode=" is no one-time code; "code=" and "token=" still are', () => {
    assert.equal(E.isSingleUseToken('https://shop.example/store?zipcode=33873', ''), false);
    assert.equal(E.isSingleUseToken('https://shop.example/cart?promocode=SPRING', ''), false);
    assert.equal(E.isSingleUseToken('https://shop.example/p?a=1&code=9', ''), true);
    assert.equal(E.isSingleUseToken('https://shop.example/p?token=x', ''), true);
});

test('a Classroom invitation from a teacher written with a title is that teacher\'s', () => {
    const teachers = [{ name: 'Jane Madeup', email: `jmadeup@${ORG}` }, { name: 'Lee Testwood', email: `ltestwood@${ORG}` }, { name: 'Kim Testwood', email: `ktestwood@${ORG}` }];
    const st = S.staffDirectory(teachers);
    const counts = new Map();
    for (const t of teachers) { const sh = st.surname.get(t.email); counts.set(sh, (counts.get(sh) || 0) + 1); }
    const cr = { allowedDomains: [], teacherNames: new Set(teachers.map(t => E.colleagueNameHash(t.name))), teacherStaffNames: new Set(teachers.map(t => st.byEmail.get(t.email))), teacherSurnames: counts };
    const inv = (name) => N.classroomInviteSigns(E, { classroom: true, invitation: true, name }, { classroom: cr, mailbox: USER });
    assert.deepEqual(inv('Jane Madeup'), []);
    assert.deepEqual(inv('Mrs. Jane Madeup'), [], 'a title');
    assert.deepEqual(inv('Ms. Madeup'), [], 'a title and the surname of exactly one teacher');
    assert.equal(inv('Mr. Testwood')[0].kind, 'classroom-invite-unknown', 'two teachers share the surname');
    assert.equal(inv('Ms. Samplefield')[0].kind, 'classroom-invite-unknown', 'no teacher of that name');
    assert.equal(inv('Madeup')[0].kind, 'classroom-invite-unknown', 'a surname with no title isn\'t taken');
});
