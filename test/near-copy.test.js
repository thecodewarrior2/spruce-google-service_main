'use strict';
// 0.6.159: near-copy answers. An admin's answer (Mark safe, Phishing or Spam) also answers the near copies of the email (the same
// template with other numbers, amounts, dates or names) from the same sender organization, Gmail confirming the sender on
// both; never a forged sender, another sender, or mail from inside. Every person, company and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service, policyValue } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const N = require('../src/near-copy');
const A = require('../src/dashboard/aggregate');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example';
const [PAT, SAM, LEE, KIM] = ['pat.fakewell', 'sam.testwood', 'lee.madeup', 'kim.samplefield'].map(u => `${u}@${ORG}`);
const ADMIN = `it.madeup@${ORG}`;
const FUEL = 'billing@madeup-fuel.example';
const DAY = 24 * 60 * 60 * 1000;

// A made-up fuel company's invoice: each one with its own numbers, amounts, dates, names, delivery site and line items.
const SITES = ['North Bus Garage', 'Maple Elementary', 'District Office', 'Oak Middle School'];
const PEOPLE = ['Pat Fakewell', 'Sam Testwood', 'Lee Madeup', 'Kim Samplefield'];
function invoice(i, { extra = '', link = 'https://portal.madeup-fuel.example/invoices' } = {}) {
    const items = Array.from({ length: 1 + (i % 3) }, (_, j) => `${['Diesel fuel', 'Unleaded fuel', 'Heating oil'][(i + j) % 3]} ${300 + 37 * i + j} gallons at $${(3 + i / 10).toFixed(2)} per gallon $${(900 + 113 * i + j).toFixed(2)}`);
    return {
        subject: `Invoice ${48210 + i * 7} from Madeup Fuel Co`,
        body: [`Dear ${PEOPLE[i % 4]},`, `Thank you for your business. Your invoice INV-${70311 + i * 13} for account ${5530 + i}-${12 + i} is attached.`, `Delivery to: ${SITES[i % 4]}`,
            `Delivery date: ${['March', 'October', 'December'][i % 3]} ${3 + i}, 2026`, ...items, `Amount due: $${(1200 + 211 * i).toFixed(2)}`,
            'Payment is due within 30 days of the invoice date. Please reference the invoice number with your payment.',
            'Questions about this invoice? Reply to this email or call our billing team.', extra, 'Madeup Fuel Co Billing'].filter(Boolean).join('\n'),
        link
    };
}
const OTHERS = {
    receipt: { subject: 'Payment received - thank you', body: 'Hello Pat Fakewell,\nWe received your payment of $1,204.50 on March 3, 2026 for account 5531. Your balance is now $0.00. This receipt is for your records. No action is needed.\nThank you,\nMadeup Fuel Co Billing' },
    reset: { subject: 'Reset your customer portal password', body: 'Hi Sam Testwood,\nSomeone asked to reset the password for your Madeup Fuel Co customer portal account. If it was you, use the link below within 24 hours to choose a new password. If it wasn\'t you, you can ignore this email and your password stays the same.\nMadeup Fuel Co Support' },
    newsletter: { subject: 'Fuel market update for December', body: 'This month in fuel: prices eased slightly as winter demand settled. Our drivers completed 1,204 deliveries. Tips for keeping your heating oil tank in good shape: check the gauge weekly, keep the fill pipe clear of snow, and schedule your next delivery early. Read more stories on our blog.\nMadeup Fuel Co' },
    statement: { subject: 'Your monthly statement is ready', body: 'Dear customer,\nYour statement for October 2026 is ready to view in the customer portal. It lists every invoice, payment and credit on account 5533 during the month. Opening balance $812.00. Closing balance $0.00.\nMadeup Fuel Co Billing' }
};
const factsOf = (e) => ({ senderAddress: FUEL, subject: e.subject, visibleText: e.body, links: [{ href: e.link || 'https://portal.madeup-fuel.example/x' }], attachmentFiles: [], people: { to: [] } });

test('the fingerprint: 128 bits and a few hashes, no text; invoice copies with other numbers and names are near copies, other emails of the sender aren\'t', () => {
    const p = N.nearPrintOf(factsOf(invoice(1)), PAT, E);
    assert.match(p.h, /^[0-9a-f]{32}$/);
    assert.ok(p.x.length >= 1 && p.x.every(x => /^[0-9a-f]{8}$/.test(x)), 'where it leads: 8-digit hashes only');
    assert.ok(!/fuel|invoice|diesel|madeup/i.test(JSON.stringify(p)), 'no word of the email');
    assert.deepEqual(N.tokens('Invoice INV-20391 of 12/03/2026 for $1,204.50, due December 3'), ['invoice', '#', 'of', '#', 'for', '#', 'due', '@', '#']);
    // Invoices: every pair of 8 variants agrees on NEAR_MIN_BITS or more.
    const inv = Array.from({ length: 8 }, (_, i) => N.nearPrintOf(factsOf(invoice(i)), [PAT, SAM, LEE, KIM][i % 4], E).h);
    for (let i = 0; i < inv.length; i++) for (let j = i + 1; j < inv.length; j++) assert.ok(N.agreeingBits(inv[i], inv[j]) >= N.NEAR_MIN_BITS, `invoice ${i} and ${j}: ${N.agreeingBits(inv[i], inv[j])} bits`);
    // Other emails of the same sender: a receipt, a password reset, a newsletter, a statement: well under it, with each other too.
    const oth = Object.values(OTHERS).map(o => N.nearPrintOf(factsOf(o), PAT, E).h);
    for (const o of oth) for (const v of inv) assert.ok(N.agreeingBits(o, v) < N.NEAR_MIN_BITS - 8, `${N.agreeingBits(o, v)} bits`);
    for (let i = 0; i < oth.length; i++) for (let j = i + 1; j < oth.length; j++) assert.ok(N.agreeingBits(oth[i], oth[j]) < N.NEAR_MIN_BITS - 8);
    assert.equal(N.agreeingBits(inv[0], inv[0]), 128);
    assert.equal(N.agreeingBits('x', inv[0]), 0);
    assert.equal(N.nearPrintOf({ senderAddress: FUEL, subject: 'Hi', visibleText: 'See you', links: [] }, PAT, E), null, 'too short to say anything');
    // The sender organization: the registrable domain, or the address at a free-mail provider.
    assert.equal(N.senderOrgOf('billing@mail.madeup-fuel.example', { registrableDomain: () => 'madeup-fuel.example', isPersonalMailDomain: () => false }), 'madeup-fuel.example');
    assert.equal(N.senderOrgOf('pat.fakewell@freemail.example', { registrableDomain: () => 'freemail.example', isPersonalMailDomain: () => true }), 'pat.fakewell@freemail.example', 'a free-mail address is its own organization');
});

let n = 0;
const raw = (to, e, { from = FUEL, dmarc = 'pass', replyTo = '' } = {}) => Buffer.from([
    `From: "Madeup Fuel Co" <${from}>`, `To: ${to}`, `Subject: ${e.subject}`, `Message-ID: <n${++n}@madeup-fuel.example>`, ...(replyTo ? [`Reply-To: ${replyTo}`] : []),
    `Authentication-Results: mx.google.com; spf=${dmarc === 'pass' ? 'pass' : 'fail'}; dkim=${dmarc === 'pass' ? 'pass' : 'none'}; dmarc=${dmarc} header.from=${from.split('@')[1]}`,
    'Content-Type: text/html', '', `<p>${e.body.replace(/\n/g, '<br>')}</p><p><a href="${e.link || 'https://portal.madeup-fuel.example/invoices'}">View invoice</a></p>`].join('\r\n'));
const make = ({ mode = 'monitor', near } = {}) => {
    const modified = [];
    const env = { STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: [PAT, SAM, LEE, KIM].join(','), MODE: mode };
    if (near) env.NEAR_COPY_ANSWERS = near;
    const svc = new Service({ cfg: loadConfig(env), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, labels: async () => ['INBOX'], modify: async (u, id, add, remove) => { modified.push({ u, id, add, remove }); return {}; } }, log: { error() {}, warn() {} } });
    svc.modified = modified;
    return svc;
};
const judge = async (svc, user, e, opts) => { n++; const r = await svc.judge(user, { id: `m${n}`, threadId: `t${n}`, internalDate: svc.now(), labelIds: ['INBOX'] }, await readMessage(raw(user, e, opts))); return svc.store.getRecord(r.key); };
const aiAt = (t, p = 0.97) => { const was = E.model.analyze; E.model.analyze = async () => ({ probability: p, reasons: [], model: 'phish-tiny', version: 'test' }); t.after(() => { E.model.analyze = was; }); };

test('Mark safe carries to a near copy from the same sender, Gmail confirming it; not to another email of the sender, a forged copy, or another sender', async (t) => {
    aiAt(t);
    const svc = make();
    const first = await judge(svc, PAT, invoice(1));
    assert.equal(first.action, 'would-move', first.why);
    assert.match(first.nearPrint.h, /^[0-9a-f]{32}$/);
    await svc.mark(first.key, true, ADMIN);
    assert.ok(svc.store.events.some(e => /its near copies from madeup-fuel\.example .* are answered the same way for 90 days/.test(e.text)));
    // The next invoice: other numbers, amount, date, name and site.
    const next = await judge(svc, SAM, invoice(2));
    assert.equal(next.action, 'flag', next.why);
    assert.deepEqual([next.falseAlarm, next.markedBy, next.autoAnswered.kind, next.autoAnswered.answer], [true, ADMIN, 'near', 'safe']);
    assert.ok(next.autoAnswered.alike >= 75 && next.autoAnswered.alike <= 100, String(next.autoAnswered.alike));
    assert.equal(next.autoAnswered.answeredKey, first.key);
    assert.match(next.why, /it\.madeup@maple-schools\.example answered a near copy of it \(\d+% alike, from the same sender\) Safe on \d{4}-\d\d-\d\d, so it is answered the same way and left alone/);
    assert.ok(next.undo && next.undo.at, 'it can be undone');
    assert.ok(!svc.modified.some(x => x.id === next.messageId), 'no label, nothing moved');
    // Another email of the same sender (a statement): judged as usual.
    const other = await judge(svc, LEE, OTHERS.statement);
    assert.equal(other.markedBy, null, other.why);
    // The same invoice text from a forged sender (Gmail's DMARC check failing): judged as usual.
    const forged = await judge(svc, LEE, invoice(3), { dmarc: 'fail' });
    assert.equal(forged.markedBy, null);
    // The same text from another company, Gmail confirming it: never across senders.
    const elsewhere = await judge(svc, LEE, invoice(3), { from: 'billing@madeup-oilco.example' });
    assert.equal(elsewhere.markedBy, null);
    // Health → Statistics counts it.
    assert.equal((await svc.store.getStats(svc.dayOf(svc.now()), svc.dayOf(svc.now())))[0].nearCopyAnswered, 1, 'the day\'s counter');
    const st = A.statistics([next, first].map(r => Object.assign({}, r)), [], {}, svc.now() + 1000, 30, { group: 'cohort' });
    assert.equal(st.groups[0].metrics.answeredNear, 1);
});

test('a Mark safe never carries to a near copy with something new: a link site, a reply address, a request for bank details, a much higher AI score', async (t) => {
    aiAt(t, 0.8);
    const svc = make();
    const first = await judge(svc, PAT, invoice(1));
    await svc.mark(first.key, true, ADMIN);
    const newLink = await judge(svc, SAM, invoice(2, { link: 'https://pay.madeup-elsewhere.example/invoices' }));
    assert.equal(newLink.markedBy, null, 'a link to a site the answered email didn\'t link to');
    const reply = await judge(svc, SAM, invoice(2), { replyTo: 'accounts@madeup-elsewhere.example' });
    assert.equal(reply.markedBy, null, 'a new reply address');
    const bank = await judge(svc, SAM, invoice(2, { extra: 'Please note we have changed our bank details. Update your records with the new account number before paying.' }));
    assert.ok((bank.signals || []).some(s => s.kind === 'high-risk-request'), 'the rules saw the request');
    assert.equal(bank.markedBy, null, 'new bank details');
    E.model.analyze = async () => ({ probability: 0.99, reasons: [], model: 'phish-tiny', version: 'test' });
    const higher = await judge(svc, SAM, invoice(2));
    assert.equal(higher.markedBy, null, 'the AI finds it much more like phishing (0.99 against 0.80)');
    E.model.analyze = async () => ({ probability: 0.85, reasons: [], model: 'phish-tiny', version: 'test' });
    const same = await judge(svc, SAM, invoice(2));
    assert.equal(same.markedBy, ADMIN, 'the plain near copy is answered');
    // Strong evidence or a dangerous link is never answered Safe (as remembered answers).
    const np = same.nearPrint;
    const r0 = { nearPrint: np, senderAddress: FUEL, links: [], signals: [], ai: { probability: 0.8 } };
    assert.ok(await svc.nearAnswerOf(r0, true, { trigger: 'ai' }));
    assert.equal(await svc.nearAnswerOf(Object.assign({}, r0, { strong: true }), true, { trigger: 'rules' }), null);
    assert.equal(await svc.nearAnswerOf(Object.assign({}, r0, { links: [{ severity: 'danger' }] }), true, { trigger: 'rules' }), null);
    assert.equal(await svc.nearAnswerOf(Object.assign({}, r0, { signals: [{ kind: 'watched-lookalike-link', weight: 4 }] }), true, { trigger: 'rules' }), null, 'a look-alike');
    assert.equal(await svc.nearAnswerOf(r0, false, { trigger: 'ai' }), null, 'Gmail didn\'t confirm the sender');
    assert.equal(await svc.nearAnswerOf(Object.assign({}, r0, { inside: true }), true, { trigger: 'ai' }), null, 'from inside');
    assert.equal(await svc.nearAnswerOf(Object.assign({}, r0, { platformNote: true }), true, { trigger: 'ai' }), null, 'a share');
});

test('a Phishing or Spam answer carries to near copies: moved in enforce mode (the brake counts it), "would move" in monitor mode; the waiting ones answered at once', async (t) => {
    aiAt(t, 0.75);
    const svc = make({ mode: 'enforce' });
    const a = await judge(svc, PAT, invoice(1)), waiting = await judge(svc, SAM, invoice(4));
    assert.equal(a.action, 'flag', a.why);
    await svc.mark(a.key, false, ADMIN, { move: true });
    const w = await svc.store.getRecord(waiting.key);
    assert.deepEqual([w.falseAlarm, w.spam, w.markedBy, w.state, w.autoAnswered && w.autoAnswered.kind], [false, false, ADMIN, 'moved', 'near'], 'the waiting near copy answered and moved');
    const later = await judge(svc, LEE, invoice(5));
    assert.deepEqual([later.action, later.state, later.falseAlarm, later.markedBy, later.autoAnswered.answer], ['move', 'moved', false, ADMIN, 'phishing'], later.why);
    assert.ok(svc.modified.some(x => x.id === later.messageId && x.add.includes('SPAM')));
    // Undo (within the hour): back in the Inbox and in Review.
    await svc.undoAnswer(later.key, ADMIN);
    const u = await svc.store.getRecord(later.key);
    assert.deepEqual([u.state, u.falseAlarm, u.markedBy], ['inbox', null, null]);
    // Monitor mode, a Spam answer: recorded as spam, "would move".
    const m = make();
    const s1 = await judge(m, PAT, invoice(1));
    await m.mark(s1.key, false, ADMIN, { move: true, spam: true });
    const s2 = await judge(m, SAM, invoice(6));
    assert.deepEqual([s2.action, s2.trigger, s2.spam, s2.falseAlarm, s2.state], ['would-move', 'spam', true, false, 'inbox'], s2.why);
    // A Phishing answer never carries to another sender's copy either.
    const other = await judge(m, SAM, invoice(6), { from: 'billing@madeup-oilco.example' });
    assert.equal(other.markedBy, null);
});

test('the newest answer counts; Undo of the admin\'s answer and Remove take the near-copy answer back; it expires after 90 days', async (t) => {
    aiAt(t);
    const svc = make();
    let clock = Date.UTC(2026, 11, 1, 12);
    svc.now = () => clock;
    const a = await judge(svc, PAT, invoice(1));
    await svc.mark(a.key, false, ADMIN, { move: true });
    const b = await judge(svc, SAM, invoice(2));
    assert.equal(b.autoAnswered.answer, 'phishing');
    // An admin then marks one near copy safe: it replaces the Phishing answer for its near copies.
    await svc.mark(b.key, true, ADMIN);
    let list = (await svc.rememberedList()).filter(r => r.kind === 'near');
    assert.equal(list.length, 1, 'one answer for this template');
    assert.equal(list[0].answer, 'safe');
    assert.equal(list[0].org, 'madeup-fuel.example');
    const c = await judge(svc, LEE, invoice(3));
    assert.deepEqual([c.falseAlarm, c.autoAnswered && c.autoAnswered.answer], [true, 'safe']);
    // Undo of that Mark safe: the near-copy answer goes too.
    await svc.undoAnswer(b.key, ADMIN);
    assert.equal((await svc.rememberedList()).length, 0);
    const d = await judge(svc, LEE, invoice(4));
    assert.equal(d.markedBy, null, d.why);
    // Answered again, then removed in Settings → Sender lists → Remembered answers.
    await svc.mark(d.key, false, ADMIN, { spam: true });
    list = await svc.rememberedList();
    assert.equal(list.length, 1);
    assert.match(list[0].id, /^near:[0-9a-f]{32}:madeup-fuel\.example$/);
    await svc.forgetAnswer(list[0].id, ADMIN);
    assert.equal((await svc.rememberedList()).length, 0);
    assert.ok(svc.store.events.some(e => /removed a remembered near-copy answer/.test(e.text)));
    // Expiry: 90 days after the answer, near copies are judged as usual.
    await svc.mark(d.key, false, ADMIN, { spam: true });
    clock += 89 * DAY;
    assert.equal((await judge(svc, KIM, invoice(5))).markedBy, ADMIN, 'day 89');
    clock += 2 * DAY;
    assert.equal((await judge(svc, KIM, invoice(6))).markedBy, null, 'day 91');
});

test('mail from inside never gives or gets a near-copy answer; the setting: Phishing and Spam only, or off', async (t) => {
    aiAt(t);
    const svc = make();
    const inside = { key: 'x', nearPrint: { h: 'a'.repeat(32), x: [] }, verified: true, inside: true, sender: { address: `office@${ORG}` }, signals: [] };
    assert.equal(await svc.rememberNear(inside, ADMIN, 'phishing'), null);
    assert.equal(await svc.rememberNear(Object.assign({}, inside, { inside: false, verified: false, sender: { address: FUEL } }), ADMIN, 'phishing'), null, 'a sender Gmail didn\'t confirm');
    // Phishing and Spam only: a Mark safe isn't kept for near copies; a Phishing answer is.
    const ns = make({ near: 'not-safe' });
    const a = await judge(ns, PAT, invoice(1));
    await ns.mark(a.key, true, ADMIN);
    assert.equal((await ns.rememberedList()).filter(r => r.kind === 'near').length, 0);
    assert.equal((await judge(ns, SAM, invoice(2))).markedBy, null);
    const b = await judge(ns, SAM, OTHERS.reset);
    await ns.mark(b.key, false, ADMIN, { move: true });
    assert.equal((await ns.rememberedList()).filter(r => r.kind === 'near').length, 1);
    // Off: nothing kept, nothing carried.
    const off = make({ near: 'off' });
    const c = await judge(off, PAT, invoice(1));
    await off.mark(c.key, false, ADMIN, { move: true });
    assert.equal((await off.rememberedList()).length, 0);
    assert.equal((await judge(off, SAM, invoice(2))).markedBy, null);
    assert.equal(policyValue('nearCopyAnswers', 'NOT-SAFE', {}), 'not-safe');
    assert.throws(() => policyValue('nearCopyAnswers', 'sometimes', {}), /all, not-safe/);
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG }).nearCopyAnswers, 'all', 'on by default');
});

test('the kept answers are bounded: at most NEAR_PER_ORG per sender organization', async () => {
    const svc = make();
    let clock = Date.UTC(2026, 11, 1);
    svc.now = () => ++clock;
    for (let i = 0; i < N.NEAR_PER_ORG + 5; i++) {
        // Fingerprints far apart from each other (a different pattern each), so none replaces another.
        const h = require('crypto').createHash('sha256').update(`h${i}`).digest('hex').slice(0, 32);
        await svc.rememberNear({ key: `k${i}`, nearPrint: { h, x: [] }, verified: true, sender: { address: FUEL }, signals: [], subject: 'x' }, ADMIN, 'spam');
    }
    const all = await svc.store.getState('nearCopies');
    assert.ok(Object.keys(all).length <= N.NEAR_PER_ORG, String(Object.keys(all).length));
    assert.ok(Object.values(all).some(e => e.key === `k${N.NEAR_PER_ORG + 4}`), 'the newest kept');
    assert.ok(!JSON.stringify(all).includes('Invoice'), 'no text beyond the subject line shown in the list');
});
