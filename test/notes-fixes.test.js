'use strict';
// 0.6.109: what an admin's notes found. A stopped re-check after an update came back; a Spam answer past 2,000 Spam senders
// added nothing and said nothing; Mark safe left the monitor-mode label; a sign-in request Google left hanging read as the
// email's fault; staff sending themselves files from a personal account were judged like an impersonator. Every name,
// address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { decide } = require('../src/policy');
const { SPAM_SENDERS_MAX } = require('../src/shared-lists');

const E = spruce.load();
const ORG = 'maple-schools.example';
const PAT = `pat.fakewell@${ORG}`, ADMIN = `it.madeup@${ORG}`;
const HOUR = 3600 * 1000, DAY = 24 * HOUR;
let n = 0;
const raw = (to, { dmarc = 'pass', from = 'tips@email.recipe-site.example' } = {}) => Buffer.from([
    `From: "Recipe Site Tips" <${from}>`, `To: ${to}`, `Subject: Weeknight dinners, part ${++n}`, `Message-ID: <n${n}@email.recipe-site.example>`,
    `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'}; spf=${dmarc === 'pass' ? 'pass' : 'softfail'}; dmarc=${dmarc} header.from=${from.split('@')[1]}`,
    'List-Unsubscribe: <https://email.recipe-site.example/u>', 'Content-Type: text/plain', '', 'Five dinners in thirty minutes. Read more on our site. Unsubscribe.'].join('\r\n'));
function make(mode = 'enforce', extra = {}) {
    const calls = [];
    const svc = new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: mode }, extra)), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async (u, id, add, remove) => { calls.push({ id, add, remove }); return {}; } }, log: { error() {}, warn() {} } });
    return { svc, calls };
}
const judge = async (svc, user, opts) => svc.judge(user, { id: `m${n}-${user}`, threadId: `t${n}`, internalDate: Date.now() }, await readMessage(raw(user, opts)));
// A suspicious email waiting in Review, from address (Gmail's DMARC result dmarc).
async function waiting(svc, address, dmarc = 'pass') {
    const key = `${PAT}|w${++n}`;
    await svc.store.saveRecord({ key, user: PAT, messageId: `w${n}`, threadId: `t${n}`, processedAt: Date.now(), receivedAt: Date.now(), state: 'inbox', action: 'flag', status: 'caution', score: 3,
        sender: { name: 'Offers', address, domain: address.split('@')[1] }, subject: 'Offers', auth: { dmarc }, signals: [], links: [], campaign: `c${n}` });
    return key;
}

test('a Spam answer says why the sender wasn\'t put on Spam senders: the list full, or the sender unverified; the list holds 10,000 now', async () => {
    assert.equal(SPAM_SENDERS_MAX, 10000);
    const { svc } = make();
    // 2,500 senders: past the old cap of 2,000, still added.
    const many = Object.fromEntries(Array.from({ length: 2500 }, (_, i) => [`news${i}.store${i}.example`, { by: ADMIN, at: 1, from: 'learning', count: 0 }]));
    await svc.store.setState('spamSenders', many);
    const m1 = await svc.mark(await waiting(svc, 'tips@email.recipe-site.example'), false, ADMIN, { spam: true, addSender: true });
    assert.equal(m1.spamSenderAdded, 'email.recipe-site.example');
    assert.equal(m1.spamSenderNotAdded, undefined);
    // Full: refused, and said so.
    const full = Object.fromEntries(Array.from({ length: SPAM_SENDERS_MAX }, (_, i) => [`news${i}.store${i}.example`, { by: ADMIN, at: 1, from: 'learning', count: 0 }]));
    await svc.store.setState('spamSenders', full);
    svc._spamSenders = null;
    const m2 = await svc.mark(await waiting(svc, 'deals@email.garden-shop.example'), false, ADMIN, { spam: true, addSender: true });
    assert.deepEqual([m2.spamSenderAdded, m2.spamSenderNotAdded], [null, 'full']);
    assert.match((await svc.addSpamSender('another.example', ADMIN)).error, /full \(10,000 senders\)/);
    // Unverified (Gmail's DMARC check didn't pass): never added, and said so.
    const { svc: svc2 } = make('monitor');
    const m3 = await svc2.mark(await waiting(svc2, 'offers@mail.cheap-deals.example', 'fail'), false, ADMIN, { spam: true, addSender: true });
    assert.equal(m3.spamSenderNotAdded, 'unverified');
    // Several at once: counted by reason.
    const bulk = await svc2.bulk([await waiting(svc2, 'offers@mail.cheap-deals.example', 'fail')], 'spam', ADMIN, { addSender: true });
    assert.deepEqual(bulk.spamSendersNotAdded, { unverified: 1 }, JSON.stringify(bulk));
});

test('Mark safe takes off the monitor-mode label an email that would have been moved was given', async () => {
    const { svc, calls } = make('monitor', { MONITOR_LABEL: 'SPRUCE/Would move' });
    await svc.addSpamSender('email.recipe-site.example', ADMIN);
    const r = await judge(svc, PAT);
    assert.equal(r.action, 'would-move');
    assert.ok(calls.some(c => c.add.includes('L_SPRUCE/Would move')), 'labeled on arrival');
    await svc.mark(r.key, true, ADMIN);
    assert.ok(calls.some(c => c.remove.includes('L_SPRUCE/Would move')), JSON.stringify(calls));
    // Without MONITOR_LABEL: nothing to take off.
    const { svc: svc2, calls: calls2 } = make('monitor');
    await svc2.addSpamSender('email.recipe-site.example', ADMIN);
    const r2 = await judge(svc2, PAT);
    await svc2.mark(r2.key, true, ADMIN);
    assert.ok(!calls2.some(c => (c.remove || []).some(l => /Would move/.test(l))));
});

test('a stop during an hourly run stands: the update\'s emails the run had read aren\'t written back', async () => {
    const { svc } = make('monitor');
    let now = Date.UTC(2026, 10, 27, 20);
    svc.now = () => now;
    const q = Array.from({ length: 30 }, (_, i) => ({ user: PAT, id: `u${i}`, receivedAt: now - 2 * HOUR, source: 'update', version: 'a', queuedAt: now - HOUR }));
    q.push({ user: PAT, id: 'l1', receivedAt: now - HOUR, source: 'lists', queuedAt: now - HOUR });
    await svc.store.setState('recheckQueue', q);
    await svc.store.setState('updateRecheck', { level: 2, version: 'a', since: now - DAY, until: now - DAY, boundary: [], queued: 30, max: 100, startedAt: now - 4 * DAY, doneAt: null });
    let first = true;
    svc.recheckMessage = async (item) => {
        if (first) { first = false; now += 1000; await svc.stopUpdateRecheck(ADMIN); }
        await new Promise(r => setTimeout(r, 40));
        return { item, outcome: 'unchanged' };
    };
    await svc.runRechecks({ budgetMs: 20 });
    const left = (await svc.store.getState('recheckQueue')).map(x => x.id);
    assert.deepEqual(left, ['l1'], 'only the list\'s re-check is left');
    assert.ok((await svc.store.getState('updateRecheckStop')).at);
    // An update email put back by an older version's run: dropped at the next run, never checked.
    const checked = [];
    svc.recheckMessage = async (item) => { checked.push(item.id); return { item, outcome: 'unchanged' }; };
    await svc.store.setState('recheckQueue', [{ user: PAT, id: 'u99', source: 'update', version: 'a', queuedAt: now - HOUR }, { user: PAT, id: 'l1', source: 'lists', queuedAt: now - HOUR }]);
    now += 60 * 1000;
    await svc.runRechecks({ budgetMs: 5000 });
    assert.deepEqual(checked, ['l1']);
});

test('a stopped sweep written back open adds nothing more; a new update\'s re-check is a new batch on Today', async () => {
    const { svc } = make('monitor');
    let now = Date.UTC(2026, 10, 27, 21);
    svc.now = () => now;
    const level = svc.checksLevel();
    await svc.store.setState('checksLevel', { level, version: 'x', at: now - DAY });
    await svc.store.setState('updateRecheckStop', { at: now - HOUR, by: ADMIN, version: 'a', level });
    await svc.store.setState('updateRecheck', { level, version: 'a', since: now - DAY, until: now - DAY, boundary: [], queued: 10, max: 5000, startedAt: now - 4 * DAY, doneAt: null });
    assert.equal(await svc.checksUpdate(), null);
    assert.ok((await svc.store.getState('updateRecheck')).doneAt, 'ended');
    assert.equal(((await svc.store.getState('recheckQueue')) || []).length, 0);
    // A batch open since days ago (the lists' re-checks kept it going); a new update changes how email is checked.
    await svc.store.setState('recheckProgress', { startedAt: now - 4 * DAY, checked: 900, moved: 0, wouldMove: 0, suspicious: 0, notInInbox: 0, errors: 0, mailboxes: [], endedAt: null });
    await svc.store.setState('checksLevel', { level: level - 1, version: 'old', at: now - DAY });
    const out = await svc.checksUpdate();
    assert.ok(out && out.version);
    assert.equal((await svc.store.getState('recheckProgress')).endedAt, now, 'the old batch ended: the new re-check is counted from now');
    // A run that started before a stop ended the batch adds to it; it stays ended (Today doesn't bring the card back).
    await svc.store.setState('recheckProgress', { startedAt: now - DAY, checked: 5, mailboxes: [], endedAt: now, stoppedBy: ADMIN });
    now += 1000;
    const p = await svc.recheckProgressAdd([{ item: { user: PAT }, outcome: 'unchanged' }], 0, { runAt: now - 30 * 1000 });
    assert.deepEqual([p.startedAt, p.checked, p.endedAt, p.stoppedBy], [now - 1000 - DAY, 6, now - 1000, ADMIN]);
});

test('a sign-in request Google leaves hanging is tried again at once, and its error says it was Google\'s side', async (t) => {
    const { DelegatedAuth } = require('../src/gmail/auth');
    // (AbortSignal.timeout's timers don't keep Node running on their own; the service's server does.)
    const keep = setInterval(() => {}, 1000);
    t.after(() => clearInterval(keep));
    let hangs = 1, signs = 0;
    const hang = (opts) => new Promise((_, no) => opts.signal.addEventListener('abort', () => no(opts.signal.reason)));
    const fetch = async (url, opts) => {
        if (url.includes(':signJwt')) { signs++; if (hangs-- > 0) return hang(opts); return { ok: true, json: async () => ({ signedJwt: 'jwt' }) }; }
        return { ok: true, json: async () => ({ access_token: 'tok', expires_in: 3600 }) };
    };
    const opts = { fetch, googleAuth: { getClient: async () => ({ getAccessToken: async () => ({ token: 'own' }) }) }, tokenFirstMs: 20, tokenCallMs: 40 };
    const a = new DelegatedAuth({ delegatedServiceAccount: 'spruce-delegate@p.iam.gserviceaccount.com' }, opts);
    assert.equal(await a.tokenFor(PAT), 'tok');
    assert.equal(signs, 2, 'tried again once');
    hangs = 5;
    const b = new DelegatedAuth({ delegatedServiceAccount: 'spruce-delegate@p.iam.gserviceaccount.com' }, opts);
    await assert.rejects(b.tokenFor(`sam.testwood@${ORG}`), /no answer from Google while signing sam\.testwood@maple-schools\.example's sign-in .*not the email's/);
});

// Pat Fakewell writing to her own school address from her personal account.
const selfMail = ({ from = `Pat Fakewell <coach.pat.sample@gmail.com>`, dmarc = 'pass', auth = null, extra = [], body = 'Pictures from the field trip for the slideshow.' } = {}) =>
    readMessage(Buffer.from([`From: ${from}`, `To: ${PAT}`, 'Subject: field trip pictures', 'Message-ID: <s1@mail.gmail.com>', ...extra,
        `Authentication-Results: mx.google.com; ${auth || `dkim=${dmarc}; spf=${dmarc}; dmarc=${dmarc}`} header.from=gmail.com`, 'Content-Type: text/plain; charset=utf-8', '', body].join('\r\n')));
const colleagues = new Set([E.colleagueNameHash('Pat Fakewell'), E.colleagueNameHash('Misty Samplefield')]);
const ctx = (extra = {}) => Object.assign({ mailbox: PAT, orgDomains: [ORG], colleagues, selfNameHash: E.colleagueNameHash('Pat Fakewell') }, extra);

test('the reader\'s own name on a personal account Gmail verified: not counted as a colleague\'s name; never moved on the checks alone', async () => {
    const r = await analyze(await selfMail(), ctx());
    const s = r.signals.find(x => x.kind === 'self-personal');
    assert.ok(s, JSON.stringify(r.signals));
    assert.equal(s.weight, 0);
    assert.match(s.text, /reader's own name and writes from a personal email account \(coach\.pat\.sample@gmail\.com\)/);
    assert.equal(r.selfPersonal, true);
    // Even with words about pay (staff send themselves their own pay stubs): still the reader's own.
    assert.equal((await analyze(await selfMail({ body: 'My direct deposit form, to print at school.' }), ctx())).selfPersonal, true);
    // Not when replies go elsewhere, or it is someone else's name.
    for (const [why, mail] of [['reply elsewhere', selfMail({ extra: ['Reply-To: pat.f@quickmail-box.example'] })],
        ['a colleague\'s name', selfMail({ from: 'Misty Samplefield <misty.samplefield.1975@gmail.com>' })]]) {
        const x = await analyze(await mail, ctx());
        assert.ok(!x.selfPersonal && x.signals.some(y => y.kind === 'sender-colleague-name'), why);
    }
    assert.ok(!(await analyze(await selfMail(), ctx({ selfNameHash: '' }))).selfPersonal, 'the reader\'s name unknown: as before');
    // The policy: what would have moved it leaves it suspicious, for review; a link on a phishing list still moves it.
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce' });
    const base = { status: 'flagged', score: 7, signals: [], selfPersonal: true, confirmedBy: [], ai: { probability: 0.97 } };
    const d = decide(base, cfg);
    assert.equal(d.action, 'flag');
    assert.match(d.why, /would have moved it, but it comes from the reader's own name on a personal email account Gmail verified/);
    assert.equal(decide(Object.assign({}, base, { confirmedBy: ['a link is blocked or on a phishing list'] }), cfg).action, 'move');
    assert.equal(decide(Object.assign({}, base, { selfPersonal: undefined }), cfg).action, 'move', 'anyone else: as before');
});

test('0.6.110: the reader\'s own name on a personal account whose sender checks failed: someone else wrote the From line; flagged and moved', async () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce' });
    for (const [why, opts] of [['DMARC failed', { dmarc: 'fail' }], ['nothing passed', { auth: 'dkim=none; spf=softfail; dmarc=none' }]]) {
        const r = await analyze(await selfMail(opts), ctx());
        const s = r.signals.find(x => x.kind === 'self-personal-forged');
        assert.ok(s && s.weight === 5, `${why}: ${JSON.stringify(r.signals)}`);
        assert.match(s.text, /reader's own name on a personal email account \(coach\.pat\.sample@gmail\.com\), but Gmail's sender check failed for it/);
        assert.ok(!r.selfPersonal, why);
        assert.equal(r.status, 'flagged', why);
        assert.equal(decide(r, cfg).action, 'move', why);
    }
    // DKIM passing alone (a forward that broke SPF and DMARC's alignment kept the provider's signature): not forged.
    const fwd = await analyze(await selfMail({ auth: 'dkim=pass; spf=fail; dmarc=none' }), ctx());
    assert.ok(!fwd.signals.some(x => x.kind === 'self-personal-forged'));
    // Someone else's name with a failed check: as before (a colleague's name, 3; 2 since 0.6.169).
    const other = await analyze(await selfMail({ dmarc: 'fail', from: 'Misty Samplefield <misty.samplefield.1975@gmail.com>' }), ctx());
    assert.ok(other.signals.some(x => x.kind === 'sender-colleague-name' && x.weight === 2));
});

test('0.6.111: a re-checked copy written a little differently for each reader gets the Phishing or Spam answer given in Review', async () => {
    const { svc } = make('monitor');
    const now = Date.now();
    svc.now = () => now;
    const save = (id, extra) => svc.store.saveRecord(Object.assign({ key: `${PAT}|${id}`, user: PAT, messageId: id, processedAt: now - HOUR, receivedAt: now - 2 * HOUR, state: 'inbox', action: 'flag',
        campaign: 'k-offer', sender: { address: 'offers@deals-mail.example' }, fingerprint: `fp-${id}`, markedBy: ADMIN, falseAlarm: false, spam: true }, extra));
    await save('a1');
    await save('a2', { fingerprint: 'fp-a2' });
    const ask = (o = {}) => svc.earlierAnswerOf('fp-other', 'k-offer', Object.assign({ verified: true, sender: 'Offers@deals-mail.example', receivedAt: now - 3 * HOUR }, o));
    assert.deepEqual(await ask(), { safe: false, spam: true, by: ADMIN, sameSender: true });
    assert.equal(await ask({ sender: 'other@deals-mail.example' }), null, 'another address');
    assert.equal(await ask({ receivedAt: now - 9 * DAY }), null, 'days apart: another mailing');
    // Copies answered differently, or one marked safe: left for an admin.
    await save('a3', { spam: false });
    svc.forgetAnsweredCopies('k-offer');
    assert.equal(await ask(), null, 'Spam and Phishing both');
    await svc.store.updateRecord(`${PAT}|a3`, { spam: true, falseAlarm: true });
    svc.forgetAnsweredCopies('k-offer');
    assert.equal(await ask(), null, 'a copy marked safe');
});
