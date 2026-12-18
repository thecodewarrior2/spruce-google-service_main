'use strict';
// 0.6.264: Send to Trash (Settings → Policy) and an admin's Move to Trash. Moved mail of the kinds chosen goes to its reader's
// Trash instead of Spam (outside mail only); the AI's Trash line starts at the move line. Release and Restore take it out
// again. Every sender, address, name and email here is made up, and the wording is kept mild.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const { trashWhy, trashLine, trashKinds } = require('../src/policy');
const { moderatorMay } = require('../src/server');

const ORG = 'maple-schools.example';
const PAT = `pat.fakewell@${ORG}`;
const ADMIN = `it.madeup@${ORG}`;
let n = 0;
const ADULT_TEXT = 'Hot singles in your area want to meet you tonight. See their profiles now, 18+ only.';
const raw = (to, { from = 'hello@meetup-madeup.example', body = ADULT_TEXT } = {}) => {
    const dom = from.split('@')[1];
    return Buffer.from([`From: "Madeup Friends" <${from}>`, `To: ${to}`, 'Subject: You have new matches', `Message-ID: <t${++n}@${dom}>`,
        `DKIM-Signature: v=1; a=rsa-sha256; d=${dom}; s=k1; h=from:to:subject; bh=x; b=y`,
        `Authentication-Results: mx.google.com; dkim=pass header.i=@${dom}; spf=pass; dmarc=pass header.from=${dom}`, 'Content-Type: text/plain', '', body].join('\r\n'));
};
const make = (mode = 'enforce', extra = {}, { trashFails = false } = {}) => {
    const calls = [];
    const svc = new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: mode }, extra)), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, labels: async () => ['INBOX'],
            modify: async (u, id, add, remove) => { calls.push(['modify', id, add, remove]); return {}; },
            trash: async (u, id) => { if (trashFails) throw Object.assign(new Error('refused'), { status: 403 }); calls.push(['trash', id]); return {}; },
            untrash: async (u, id) => { calls.push(['untrash', id]); return {}; } }, log: { error() {}, warn() {} } });
    svc.calls = calls;
    return svc;
};
const judge = async (svc, opts = {}) => svc.judge(PAT, { id: `m${n}`, threadId: `t${n}`, internalDate: Date.now(), labelIds: ['INBOX'] }, await readMessage(raw(PAT, opts)));
const spammed = (svc) => svc.calls.some(c => c[0] === 'modify' && c[2].includes('SPAM'));
const trashedIn = (svc) => svc.calls.some(c => c[0] === 'trash');

test('which moves go to the Trash: the kinds chosen, the AI from its line (never below the move line), the rules from their score', () => {
    const cfg = (o) => Object.assign({ aiThreshold: 0.95, trashAi: 0, trashRules: 0, trashKinds: [] }, o);
    const move = { action: 'move', trigger: 'ai' }, spam = { action: 'move', trigger: 'spam' };
    const ai = (p, o = {}) => Object.assign({ ai: { probability: p }, score: 2, strictSigns: {} }, o);
    assert.equal(trashWhy(move, ai(0.99), cfg()), null, 'all off: Spam');
    assert.match(trashWhy(move, ai(0.99), cfg({ trashAi: 0.98 })), /the AI scored it 99% phishing \(Trash from 98%\)/);
    assert.equal(trashWhy(move, ai(0.97), cfg({ trashAi: 0.98 })), null, 'between the move line and the Trash line: Spam');
    // a Trash line set below a move line raised later starts at the move line
    assert.equal(trashLine(cfg({ trashAi: 0.9, aiThreshold: 0.95 })), 0.95);
    assert.equal(trashWhy(move, ai(0.93), cfg({ trashAi: 0.9 })), null);
    assert.match(trashWhy({ action: 'move', trigger: 'rules' }, ai(0.1, { score: 12 }), cfg({ trashRules: 10 })), /the rule checks scored it 12 \(Trash from 10\)/);
    assert.equal(trashWhy({ action: 'move', trigger: 'rules' }, ai(0.1, { score: 8 }), cfg({ trashRules: 10 })), null);
    assert.match(trashWhy({ action: 'move', trigger: 'rules' }, ai(0.1, { strictSigns: { senderListed: true } }), cfg({ trashKinds: ['lists'] })), /threat list/);
    assert.match(trashWhy({ action: 'move', trigger: 'rules' }, ai(0.1, { strictSigns: { dangerousLinks: true } }), cfg({ trashKinds: ['lists'] })), /a link is flagged dangerous/);
    assert.equal(trashWhy(spam, ai(0.1), cfg({ trashKinds: ['lists'] })), null, 'spam is its own kind');
    assert.equal(trashWhy(spam, ai(0.1), cfg({ trashKinds: ['spam'] })), 'spam');
    assert.equal(trashWhy(spam, ai(0.1, { adult: { kind: 'adult' } }), cfg({ trashKinds: ['spam'] })), null, 'adult spam is the adult kind');
    assert.equal(trashWhy({ action: 'move', trigger: 'rules' }, ai(0.1, { adult: { kind: 'sextortion' } }), cfg({ trashKinds: ['adult'] })), 'sextortion');
    // never: mail that isn't moved, mail from inside, trusted senders
    assert.equal(trashWhy({ action: 'flag' }, ai(0.99), cfg({ trashAi: 0.95 })), null);
    for (const x of [{ inside: true }, { classroomInside: true }, { shareInside: true }, { status: 'trusted' }]) assert.equal(trashWhy(move, ai(0.99, x), cfg({ trashAi: 0.95, trashKinds: ['lists', 'spam', 'adult'] })), null, JSON.stringify(x));
    assert.ok(trashWhy({ action: 'would-move', trigger: 'ai' }, ai(0.99), cfg({ trashAi: 0.95 })), 'monitor mode: noted as would be trashed');
    assert.deepEqual(trashKinds('adult, Spam, nonsense, lists'), ['lists', 'spam', 'adult']);
});

test('the settings: the AI line from the move line up, the rules from 5, the kinds known; off is 0', async () => {
    const svc = make('enforce', { AI_MOVE_THRESHOLD: '0.95' });
    await assert.rejects(svc.setPolicy('trashAi', 0.9, ADMIN), /starts at the AI move level \(95%\)/);
    assert.equal((await svc.setPolicy('trashAi', 0.95, ADMIN)).value, 0.95);
    assert.equal((await svc.setPolicy('trashAi', 0.99, ADMIN)).value, 0.99);
    assert.equal((await svc.setPolicy('trashAi', 'off', ADMIN)).value, 0);
    await assert.rejects(svc.setPolicy('trashAi', 1.5, ADMIN), /starts at the AI move level/);
    await assert.rejects(svc.setPolicy('trashRules', 4, ADMIN), /from 5/);
    assert.equal((await svc.setPolicy('trashRules', 12, ADMIN)).value, 12);
    await assert.rejects(svc.setPolicy('trashKinds', ['spam', 'everything'], ADMIN), /Send to Trash takes lists, spam, adult/);
    const k = await svc.setPolicy('trashKinds', ['adult', 'spam'], ADMIN);
    assert.deepEqual(k.value, ['spam', 'adult']);
    const ev = (await svc.store.listEvents(0, { limit: 20 })).map(e => e.text).join('\n');
    assert.match(ev, /changed Send to Trash \(the kinds sent to the Trash\) from none to spam, adult content and sextortion/);
    assert.match(ev, /goes to its reader's Trash instead of Spam when the rule checks score 12 or more; spam; adult content and sextortion/);
    // settings.env: off by default; out-of-range values are configuration problems
    const c = loadConfig({});
    assert.deepEqual([c.trashAi, c.trashRules, c.trashKinds], [0, 0, []]);
    const { configProblems } = require('../src/config');
    const base = { ROLE: 'worker', ORG_DOMAINS: ORG };
    assert.ok(configProblems(loadConfig(Object.assign({ TRASH_RULES: '3' }, base))).some(p => /TRASH_RULES/.test(p)));
    assert.ok(configProblems(loadConfig(Object.assign({ TRASH_AI_THRESHOLD: '0.2' }, base))).some(p => /TRASH_AI_THRESHOLD/.test(p)));
});

test('a moved email of a kind chosen goes to the Trash, not Spam; noted on its record; Release takes it out and back to the Inbox', async () => {
    const svc = make('enforce', { TRASH_KINDS: 'adult' });
    const r = await judge(svc);
    assert.equal(r.action, 'move');
    assert.ok(trashedIn(svc) && !spammed(svc), 'the Trash, not Spam');
    assert.ok(svc.calls.some(c => c[0] === 'modify' && c[3].includes('INBOX')), 'out of the Inbox, with the moved labels');
    let rec = await svc.store.getRecord(r.key);
    assert.deepEqual([rec.state, rec.trashed, rec.trashWhy], ['moved', true, 'adult content']);
    const out = await svc.release(r.key, ADMIN);
    assert.ok(out.record);
    assert.ok(svc.calls.some(c => c[0] === 'untrash'), 'out of the Trash first');
    rec = await svc.store.getRecord(r.key);
    assert.deepEqual([rec.state, rec.trashed], ['released', false]);
});

test('not chosen, or in monitor mode, or Gmail refusing the Trash: Spam (or nothing) as before', async () => {
    let svc = make('enforce');
    await judge(svc);
    assert.ok(spammed(svc) && !trashedIn(svc), 'nothing chosen: Spam');
    svc = make('monitor', { TRASH_KINDS: 'adult' });
    const m = await judge(svc);
    assert.equal(m.action, 'would-move');
    assert.ok(!trashedIn(svc) && !spammed(svc), 'monitor mode moves nothing');
    const rec = await svc.store.getRecord(m.key);
    assert.deepEqual([rec.trashWhy, rec.trashed], ['adult content', undefined], 'noted as would be trashed');
    svc = make('enforce', { TRASH_KINDS: 'adult' }, { trashFails: true });
    const f = await judge(svc);
    assert.ok(spammed(svc), 'Gmail refused the Trash: Spam instead');
    assert.equal((await svc.store.getRecord(f.key)).trashed, undefined);
    // from inside the organization: never trashed (adult mail from inside isn't moved at all)
    svc = make('enforce', { TRASH_KINDS: 'adult,spam,lists', TRASH_RULES: '5', TRASH_AI_THRESHOLD: '0.9' });
    await judge(svc, { from: `sam.testwood@${ORG}` });
    assert.ok(!trashedIn(svc));
});

test('an admin\'s Move to Trash: any email, monitor mode too, counted once; Restore takes it out; admins only', async () => {
    const svc = make('monitor');
    const r = await judge(svc);
    const out = await svc.trashByAdmin([r.key, r.key, 'nobody|x'], ADMIN);
    assert.deepEqual([out.trashed, out.failed, out.mailboxes], [1, 1, 1]);
    let rec = await svc.store.getRecord(r.key);
    assert.deepEqual([rec.trashed, rec.trashedBy, rec.state], [true, ADMIN, 'inbox'], 'where it was is kept: the checks\' verdict stays');
    assert.equal((await svc.trashByAdmin([r.key], ADMIN)).already, 1);
    const ev = (await svc.store.listEvents(0, { limit: 5 })).map(e => e.text).join('\n');
    assert.match(ev, /it\.madeup@maple-schools\.example moved 1 email from hello@meetup-madeup\.example to the Trash, in 1 mailbox; 1 couldn't be moved/);
    const back = await svc.restoreFromTrash(r.key, ADMIN);
    assert.ok(back.record);
    rec = await svc.store.getRecord(r.key);
    assert.deepEqual([rec.trashed, rec.restoredBy], [false, ADMIN]);
    assert.equal((await svc.restoreFromTrash(r.key, ADMIN)).status, 409);
    for (const route of ['POST /api/trash', 'POST /api/trash/restore']) assert.equal(moderatorMay(route), false, route);
});

test('0.6.264: the AI\'s Trash line applies to the kinds chosen, each by its own AI score (phishing alone by default)', () => {
    const { trashWhy, trashAiKinds } = require('../src/policy');
    const move = { action: 'move' }, spamMove = { action: 'move', trigger: 'spam' };
    const cfg = (kinds) => ({ aiThreshold: 0.9, trashAi: 0.97, trashAiKinds: kinds, trashKinds: [] });
    assert.deepEqual(trashAiKinds(undefined), ['phishing']);
    assert.deepEqual(trashAiKinds('spam, adult'), ['spam', 'adult']);
    const phish = { ai: { probability: 0.99, spam: 0.01 } }, spam = { ai: { probability: 0.02, spam: 0.98 } };
    const adult = { ai: { probability: 0.4, spam: 0.985 }, adult: { kind: 'adult' } };
    assert.match(trashWhy(move, phish, cfg(undefined)), /AI scored it 99% phishing/);
    assert.equal(trashWhy(spamMove, spam, cfg(undefined)), null, 'spam isn\'t in the default');
    assert.match(trashWhy(spamMove, spam, cfg(['spam'])), /AI scored it 98% spam \(Trash from 97%\)/);
    assert.equal(trashWhy(move, phish, cfg(['spam'])), null, 'phishing taken off');
    assert.equal(trashWhy(move, adult, cfg(['phishing', 'spam'])), null, 'adult only when chosen');
    assert.match(trashWhy(move, adult, cfg(['adult'])), /98.5% \(adult content\)/);
    assert.equal(trashWhy(spamMove, { ai: { probability: 0.02, spam: 0.95 } }, cfg(['spam'])), null, 'below the line');
    assert.equal(trashWhy(spamMove, Object.assign({ inside: true }, spam), cfg(['spam'])), null, 'never inside mail');
});

test('0.6.264: what the AI\'s line applies to is set on the dashboard: known kinds, at least one', () => {
    const { policyValue } = require('../src/pipeline');
    assert.deepEqual(policyValue('trashAiKinds', ['spam', 'phishing'], { aiThreshold: 0.9 }), ['phishing', 'spam']);
    assert.throws(() => policyValue('trashAiKinds', [], { aiThreshold: 0.9 }), /at least one/);
    assert.throws(() => policyValue('trashAiKinds', ['lists'], { aiThreshold: 0.9 }), /applies to phishing, spam, adult/);
});
