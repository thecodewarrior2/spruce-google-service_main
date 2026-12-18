'use strict';
// The pipeline with a fake Gmail and the in-memory store: notifications, decisions, moves, release,
// the brake, watches, retention. Every address is made up.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { loadConfig, configProblems } = require('../src/config');
const { decide } = require('../src/policy');
const { Service, campaignOf } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { GoogleApiError } = require('../src/gmail/client');

const USER = 'reader@maple-schools.example';
const PHISH = fs.readFileSync(path.join(__dirname, 'fixtures', 'phish-storage.eml'));
const GENUINE = fs.readFileSync(path.join(__dirname, 'fixtures', 'genuine-newsletter.eml'));
const DAY = 24 * 60 * 60 * 1000;

function fakeGmail(messages) {
    const g = { modified: [], watched: [], stopped: [], history: { ids: [], historyId: '200' }, ouUsers: [], groups: {} };
    Object.assign(g, {
        addedSince: async () => g.history,
        profile: async () => ({ historyId: '999' }),
        raw: async (user, id) => { const m = messages[id]; if (!m) throw new GoogleApiError(404, 'gone', 'get'); return { id, threadId: `t${id}`, labelIds: m.labels || ['INBOX', 'UNREAD'], historyId: m.historyId || null, internalDate: Date.now(), raw: m.raw }; },
        labelId: async (u, name) => `L_${name}`,
        modify: async (user, id, add, remove) => { g.modified.push({ user, id, add, remove }); return {}; },
        watch: async (user) => { g.watched.push(user); return { historyId: '100', expiration: String(Date.now() + 7 * DAY) }; },
        stop: async (user) => { g.stopped.push(user); },
        usersInOu: async () => g.ouUsers,
        groupMembers: async (admin, group) => { if (!g.groups[group]) throw new GoogleApiError(404, 'no such group', 'members'); return g.groups[group]; },
        // (0.5.53) the whole domain: every active mailbox of the organization's domains
        domainUsers: async () => { if (g.domainError) throw new GoogleApiError(403, g.domainError, 'users'); return g.domainList || []; }
    });
    return g;
}
const cfgOf = (env = {}) => loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: USER, FIRST_SEEN_LEARNING_DAYS: '0' }, env));
async function setup(env, messages = { m1: { raw: PHISH }, m2: { raw: GENUINE } }) {
    const store = new MemoryStore();
    const gmail = fakeGmail(messages);
    const svc = new Service({ cfg: cfgOf(env), store, gmail, log: { error() {} } });
    await store.setState('installedAt', Date.now() - 30 * DAY);
    return { store, gmail, svc };
}

test('policy: rules or the AI move in enforce mode; monitor records; the AI alone never moves inside mail; allowlisted never', () => {
    const enforce = cfgOf({ MODE: 'enforce' }), monitor = cfgOf({});
    const r = (status, p, inside = false, score = 6) => ({ status, score, inside, ai: { probability: p } });
    assert.deepEqual([decide(r('flagged', 0.1), enforce).action, decide(r('flagged', 0.1), enforce).trigger], ['move', 'rules']);
    assert.deepEqual([decide(r('clean', 0.9), enforce).action, decide(r('clean', 0.9), enforce).trigger], ['move', 'ai']);
    assert.equal(decide(r('flagged', 0.99), enforce).trigger, 'rules+ai');
    assert.equal(decide(r('clean', 0.84), enforce).action, 'flag', 'below 90%: recorded as suspicious only');
    assert.equal(decide(r('clean', 0.89), enforce).action, 'flag', 'the move threshold is 90% by default');
    assert.equal(decide(r('clean', 0.65), enforce).action, 'flag', 'suspicious from 65%');
    assert.equal(decide(r('clean', 0.64), enforce).action, 'none', 'below 65%: not recorded');
    const higher = cfgOf({ MODE: 'enforce', AI_SUSPICIOUS_THRESHOLD: '0.75' });
    assert.equal(decide(r('clean', 0.7), higher).action, 'none', 'the suspicious line is a setting');
    assert.equal(decide(r('clean', 0.76), higher).action, 'flag');
    assert.equal(decide(r('caution', 0.1, false, 3), higher).action, 'flag', 'the rules\' amber still counts');
    assert.equal(decide(r('clean', 0.2), enforce).action, 'none');
    assert.equal(decide(r('caution', 0.2, false, 3), enforce).action, 'flag');
    assert.equal(decide(r('clean', 0.99), monitor).action, 'would-move');
    assert.equal(decide(r('clean', 0.99, true), enforce).action, 'flag', 'the AI alone does not move inside mail');
    assert.equal(decide(r('flagged', 0.99, true), enforce).action, 'move', 'the rules still move it (a compromised staff account)');
    assert.equal(decide(r('clean', 0.99, true), cfgOf({ MODE: 'enforce', AI_MOVES_INSIDE: '1' })).action, 'move');
    assert.equal(decide(r('trusted', 0.99), enforce).action, 'none');
    assert.equal(decide(r('flagged', 0.99), enforce, { brake: true }).action, 'would-move', 'brake on');
    assert.equal(decide(r('clean', 0.9), cfgOf({ MODE: 'enforce', AI_MOVE_THRESHOLD: '0.95' })).action, 'flag', 'the threshold is a setting');
});

test('DMARC must pass: a forged allowlisted or staff address is judged like mail from outside', async () => {
    const { senderVerified } = require('../src/engine/analyze');
    const mail = (from, auth) => Buffer.from([`From: "Sender" <${from}>`, `To: ${USER}`, 'Subject: Staff meeting moved', 'Message-ID: <m@x.example>',
        ...(auth ? [`Authentication-Results: mx.google.com; ${auth}`] : []), 'Content-Type: text/plain', '', 'The staff meeting is moved to 3 pm in the library.'].join('\r\n'));
    const msgs = {
        allowOk: { raw: mail('billing@vendor.example', 'spf=pass; dmarc=pass (p=REJECT) header.from=vendor.example') },
        allowForged: { raw: mail('billing@vendor.example', 'spf=fail; dmarc=fail (p=NONE) header.from=vendor.example') },
        insideOk: { raw: mail('helpdesk@maple-schools.example', 'dkim=pass; dmarc=pass (p=REJECT) header.from=maple-schools.example') },
        insideForged: { raw: mail('helpdesk@maple-schools.example', 'dmarc=fail (p=NONE) header.from=maple-schools.example') },
        insideNoResult: { raw: mail('helpdesk@maple-schools.example', null) }
    };
    // Any AI score counts as high here, so only the exemptions decide.
    const { store, gmail, svc } = await setup({ MODE: 'enforce', ALLOW_DOMAINS: 'vendor.example', AI_MOVE_THRESHOLD: '0.0000001' }, msgs);
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: Object.keys(msgs), historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    const rec = (id) => store.getRecord(`${USER}|${id}`);
    assert.equal(await rec('allowOk'), null, 'allowlisted with DMARC passing: nothing');
    const forged = await rec('allowForged');
    assert.equal(forged.action, 'move'); assert.match(forged.why, /on Trusted senders, but Gmail couldn't confirm the sender is real/);
    assert.equal(await rec('insideOk'), null, 'staff mail with DMARC passing: the AI doesn\'t read it (AI_SCANS_INSIDE off), the rules find nothing');
    for (const id of ['insideForged', 'insideNoResult']) {
        const r = await rec(id);
        assert.equal(r.action, 'move', id); assert.match(r.trigger, /ai/); assert.match(r.why, /isn't treated as staff mail/);
    }
    assert.deepEqual(gmail.modified.map(m => m.id).sort(), ['allowForged', 'insideForged', 'insideNoResult']);
    // With AI_SCANS_INSIDE on, the AI reads staff mail too, and its score alone still never moves it.
    const on = await setup({ MODE: 'enforce', ALLOW_DOMAINS: 'vendor.example', AI_MOVE_THRESHOLD: '0.0000001', AI_SCANS_INSIDE: 'on' }, { insideOk: msgs.insideOk });
    await on.store.putUser(USER, { historyId: '1' });
    on.gmail.history = { ids: ['insideOk'], historyId: '2' };
    await on.svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal((await on.store.getRecord(`${USER}|insideOk`)).action, 'flag', 'AI_SCANS_INSIDE on: read, but the AI alone never moves it');
    // DMARC for another domain than the one in From doesn't count.
    assert.equal(senderVerified({ senderAddress: 'a@vendor.example', auth: { dmarc: 'pass', headerFrom: 'other.example' } }), false);
    assert.equal(senderVerified({ senderAddress: 'a@vendor.example', auth: { dmarc: 'pass', headerFrom: 'vendor.example' } }), true);
    assert.equal(senderVerified({ senderAddress: 'a@vendor.example', auth: null }), false);
});

test('a notification: first one only starts the history; then new Inbox messages are judged once, phishing moved, genuine left', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    assert.deepEqual(await svc.handleNotification({ emailAddress: USER, historyId: '100' }), { started: true });
    gmail.history = { ids: ['m1', 'm2'], historyId: '150' };
    const out = await svc.handleNotification({ emailAddress: USER, historyId: '150' });
    assert.equal(out.processed, 2);
    assert.deepEqual(gmail.modified, [{ user: USER, id: 'm1', add: ['SPAM'], remove: ['INBOX'] }], '(0.6.266) no label: all off by default');
    const rec = await store.getRecord(`${USER}|m1`);
    assert.equal(rec.action, 'move'); assert.equal(rec.state, 'moved'); assert.equal(rec.trigger, 'rules+ai');
    assert.equal(rec.rfc822MessageId, 'a1b2c3@brt.greenpath-example.my.id', 'the Message-ID header, for Email log search');
    assert.equal(await store.getRecord(`${USER}|m2`), null, 'clean mail is counted, not recorded');
    assert.equal((await store.getUser(USER)).historyId, '150');
    // The same notification again does nothing twice.
    await svc.handleNotification({ emailAddress: USER, historyId: '150' });
    assert.equal(gmail.modified.length, 1);
    const stats = await store.getStats('2000-01-01', '2999-01-01');
    assert.equal(stats.reduce((a, s) => a + (s.scanned || 0), 0), 2);
});

test('monitor mode (the default) moves nothing and records what it would move', async () => {
    const { store, gmail, svc } = await setup({});
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['m1'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(gmail.modified.length, 0);
    const rec = await store.getRecord(`${USER}|m1`);
    assert.equal(rec.action, 'would-move'); assert.equal(rec.state, 'inbox'); assert.match(rec.why, /monitor mode/);
});

test('sent mail, drafts, mail already in Spam and mailboxes outside the pilot are left alone', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' }, { s: { raw: PHISH, labels: ['SENT'] }, d: { raw: PHISH, labels: ['DRAFT'] }, sp: { raw: PHISH, labels: ['SPAM'] } });
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['s', 'd', 'sp'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(gmail.modified.length, 0);
    assert.deepEqual(await svc.handleNotification({ emailAddress: 'someone.else@maple-schools.example', historyId: '5' }), { ignored: 'not watched' });
    assert.deepEqual(await svc.handleNotification({}), { ignored: 'malformed' });
});

test('a history id too old to use: start again from now, and say so', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    await store.putUser(USER, { historyId: '1' });
    gmail.addedSince = async () => { throw new GoogleApiError(404, 'too old', 'history'); };
    assert.deepEqual(await svc.handleNotification({ emailAddress: USER, historyId: '3' }), { resynced: true });
    assert.equal((await store.getUser(USER)).historyId, '999');
    assert.ok((await store.listEvents()).some(e => e.kind === 'gap'));
});

test('release puts a moved email back in the Inbox, records who did it and counts it as a false alarm', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['m1'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    const out = await svc.release(`${USER}|m1`, 'it.admin@maple-schools.example');
    assert.equal(out.record.state, 'released'); assert.equal(out.record.releasedBy, 'it.admin@maple-schools.example'); assert.equal(out.record.falseAlarm, true);
    assert.deepEqual(gmail.modified[1], { user: USER, id: 'm1', add: ['INBOX'], remove: ['SPAM', 'L_SPRUCE/Moved', 'L_SPRUCE/Moved/Phishing', 'L_SPRUCE/Moved/Spam', 'L_SPRUCE/Moved/Adult', 'L_SPRUCE/Moved/Suspicious'] }, '(0.6.266) SPRUCE/Moved back only while it is on; old labels still taken off');
    assert.match((await svc.release(`${USER}|m1`, 'x')).error, /already back in the Inbox/);
    assert.equal((await svc.release('nope', 'x')).error, 'not found');
    assert.equal((await svc.mark(`${USER}|m1`, false, 'it.admin@maple-schools.example')).record.falseAlarm, false);
});

test('a user who moves a moved email back to the Inbox: recorded as released by the user, once, with an alert', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['m1'], inboxed: [], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal((await store.getRecord(`${USER}|m1`)).state, 'moved');
    // The user drags it out of Spam; an unknown message and one the service never recorded are ignored.
    gmail.history = { ids: [], inboxed: ['m1', 'other', 'm2'], historyId: '3' };
    await svc.handleNotification({ emailAddress: USER, historyId: '3' });
    const rec = await store.getRecord(`${USER}|m1`);
    assert.equal(rec.state, 'released'); assert.equal(rec.releasedByUser, true); assert.equal(rec.releasedBy, USER); assert.equal(rec.falseAlarm, true);
    assert.equal(gmail.modified.length, 1, 'never moved again');
    const ev = (await store.listEvents()).find(e => e.kind === 'user-release');
    assert.match(ev.text, /back to the Inbox, though the checks flagged it/);
    // The same change seen again counts once; an admin can still mark it phishing.
    await svc.handleNotification({ emailAddress: USER, historyId: '3' });
    const stats = await store.getStats('2000-01-01', '2999-01-01');
    assert.equal(stats.reduce((a, s) => a + (s.userReleased || 0), 0), 1);
    assert.equal(stats.reduce((a, s) => a + (s.released || 0), 0), 1);
    assert.equal((await svc.release(`${USER}|m1`, 'it.admin@maple-schools.example')).error, 'it is already back in the Inbox');
    assert.equal((await svc.mark(`${USER}|m1`, false, 'it.admin@maple-schools.example')).record.falseAlarm, false);
});

test('the Inbox label from an admin\'s release, or on a message judged in the same batch, is not a user rescue', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    await store.putUser(USER, { historyId: '1' });
    // m1 arrives and is moved in the same batch that shows its first Inbox label.
    gmail.history = { ids: ['m1'], inboxed: ['m1'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal((await store.getRecord(`${USER}|m1`)).state, 'moved');
    // An admin releases it; its notification comes in while the release is still being written.
    const modify = gmail.modify;
    gmail.modify = async (...a) => { await modify(...a); gmail.history = { ids: [], inboxed: ['m1'], historyId: '3' }; await svc.handleNotification({ emailAddress: USER, historyId: '3' }); return {}; };
    const out = await svc.release(`${USER}|m1`, 'it.admin@maple-schools.example');
    assert.equal(out.record.releasedByUser, false); assert.equal(out.record.releasedBy, 'it.admin@maple-schools.example');
    const stats = await store.getStats('2000-01-01', '2999-01-01');
    assert.equal(stats.reduce((a, s) => a + (s.userReleased || 0), 0), 0);
    assert.equal(stats.reduce((a, s) => a + (s.released || 0), 0), 1);
});

test('Gmail history: new Inbox messages and Inbox labels added back, asked for as repeated parameters', async () => {
    const { GmailClient } = require('../src/gmail/client');
    const urls = [];
    const fetch = async (url) => { urls.push(url); return { ok: true, status: 200, json: async () => ({ historyId: '9', history: [
        { id: '6', messagesAdded: [{ message: { id: 'a' } }] },
        { id: '7', labelsAdded: [{ message: { id: 'b' }, labelIds: ['INBOX'] }, { message: { id: 'c' }, labelIds: ['STARRED'] }] }] }) }; };
    const c = new GmailClient({ tokenFor: async () => 'tok' }, { fetch });
    assert.deepEqual(await c.addedSince(USER, '5'), { ids: ['a'], inboxed: ['b'], inboxedAt: { b: '7' }, historyId: '9' });
    const q = new URL(urls[0]).searchParams;
    assert.deepEqual(q.getAll('historyTypes'), ['messageAdded', 'labelAdded']);
    assert.equal(q.get('labelId'), 'INBOX'); assert.equal(q.get('startHistoryId'), '5');
});

test('Gmail history past 4,000 messages: the rest is read next time, never skipped', async () => {
    const { GmailClient } = require('../src/gmail/client');
    // 10 pages of 500 new messages; the mailbox's newest history id is 99999.
    const fetch = async (url) => {
        const page = Number(new URL(url).searchParams.get('pageToken') || 0);
        const history = Array.from({ length: 500 }, (_, i) => ({ id: String(1000 + page * 500 + i), messagesAdded: [{ message: { id: `p${page}m${i}` } }] }));
        return { ok: true, status: 200, json: async () => Object.assign({ historyId: '99999', history }, page < 9 ? { nextPageToken: String(page + 1) } : {}) };
    };
    const c = new GmailClient({ tokenFor: async () => 'tok' }, { fetch });
    const out = await c.addedSince(USER, '999');
    assert.equal(out.ids.length, 4000);
    assert.equal(out.more, true);
    assert.equal(out.historyId, '4999', 'the last change read, not the newest: the next 1,000 are read next time');
});

test('Gmail asking to slow down (403 rate limit) is tried again; another 403 is not', async () => {
    const { GmailClient } = require('../src/gmail/client');
    let n = 0;
    const answers = [{ status: 403, body: { error: { errors: [{ reason: 'userRateLimitExceeded' }] } } }, { status: 200, body: { id: 'm1' } }];
    const fetch = async () => { const a = answers[Math.min(n++, answers.length - 1)]; return { ok: a.status < 400, status: a.status, json: async () => a.body, text: async () => JSON.stringify(a.body) }; };
    const c = new GmailClient({ tokenFor: async () => 'tok' }, { fetch });
    assert.deepEqual(await c.modify(USER, 'm1', ['SPAM'], ['INBOX']), { id: 'm1' });
    assert.equal(n, 2);
    n = 0;
    const denied = new GmailClient({ tokenFor: async () => 'tok' }, { fetch: async () => { n++; return { ok: false, status: 403, json: async () => ({}), text: async () => '{"error":{"errors":[{"reason":"forbidden"}]}}' }; } });
    await assert.rejects(denied.modify(USER, 'm1', [], []), (e) => e.status === 403);
    assert.equal(n, 1);
});

test('a message whose check fails is tried again, and the mailbox\'s place is kept until then', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    await store.putUser(USER, { historyId: '1' });
    const modify = gmail.modify;
    let failures = 1;
    gmail.modify = async (...a) => { if (failures-- > 0) throw new GoogleApiError(403, 'forbidden', 'modify'); return modify(...a); };
    gmail.history = { ids: ['m1', 'm2'], historyId: '2' };
    const first = await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(first.held, true);
    assert.equal(gmail.modified.length, 0);
    assert.equal((await store.getUser(USER)).historyId, '1', 'the place is kept, so m1 is listed again');
    assert.match((await store.listEvents()).find(e => e.kind === 'error').text, /try 1 of 3; it is tried again in a minute/);
    // The next change: m1 is moved and recorded; m2 (done the first time) isn't judged again.
    gmail.history = { ids: ['m1', 'm2'], historyId: '3' };
    const second = await svc.handleNotification({ emailAddress: USER, historyId: '3' });
    assert.equal(second.held, undefined);
    assert.equal(gmail.modified.length, 1);
    assert.equal((await store.getRecord(`${USER}|m1`)).state, 'moved');
    assert.equal((await store.getUser(USER)).historyId, '3');
    const stats = await store.getStats('2000-01-01', '2999-01-01');
    assert.equal(stats.reduce((a, s) => a + (s.scanned || 0), 0), 3, 'm1 twice (each try), m2 once');
    assert.equal(stats.reduce((a, s) => a + (s.moved || 0), 0), 1);
});

test('a message that keeps failing is left after 3 tries, so the mailbox moves on', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    await store.putUser(USER, { historyId: '1' });
    gmail.modify = async () => { throw new GoogleApiError(400, 'bad request', 'modify'); };
    for (const h of ['2', '3', '4']) { gmail.history = { ids: ['m1'], historyId: h }; await svc.handleNotification({ emailAddress: USER, historyId: h }); }
    assert.equal((await store.getUser(USER)).historyId, '4', 'given up on the third try: the place moves on');
    assert.ok((await store.listEvents()).some(e => /after 3 tries and was left where it is/.test(e.text)));
    // 0.5.29: an email left unchecked is an alert (emailed, once a day).
    const unchecked = (await store.listEvents()).filter(e => e.kind === 'unchecked-mail' && e.alert);
    assert.equal(unchecked.length, 1);
    assert.match(unchecked[0].text, /couldn't be checked after 3 tries and was left in the mailbox unchecked/);
    gmail.history = { ids: ['m1'], historyId: '5' };
    await svc.handleNotification({ emailAddress: USER, historyId: '5' });
    assert.equal((await store.listEvents()).filter(e => e.kind === 'error').length, 3, 'not tried a fourth time');
    assert.equal((await store.listEvents()).filter(e => e.kind === 'unchecked-mail').length, 1, 'once a day');
});

test('moved, then the record failed: the next try writes the record without moving it again', async () => {
    const msgs = { m1: { raw: PHISH } };
    const { store, gmail, svc } = await setup({ MODE: 'enforce' }, msgs);
    await store.putUser(USER, { historyId: '1' });
    // Gmail's copy follows the move (the service's own label, out of the Inbox).
    const modify = gmail.modify;
    gmail.modify = async (u, id, add, remove) => { msgs[id].labels = add.concat(['UNREAD']); return modify(u, id, add, remove); };
    const save = store.saveRecord.bind(store);
    let failures = 1;
    store.saveRecord = async (rec) => { if (failures-- > 0) throw new Error('Firestore unavailable'); return save(rec); };
    gmail.history = { ids: ['m1'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(await store.getRecord(`${USER}|m1`), null);
    gmail.history = { ids: ['m1'], historyId: '3' };
    await svc.handleNotification({ emailAddress: USER, historyId: '3' });
    const rec = await store.getRecord(`${USER}|m1`);
    assert.equal(rec.state, 'moved'); assert.equal(rec.action, 'move'); assert.match(rec.why, /moved by an earlier try/);
    assert.equal(gmail.modified.length, 1, 'moved once');
    assert.equal((await svc.release(`${USER}|m1`, 'it.admin@maple-schools.example')).record.state, 'released', 'and it can be released');
});

test('two notifications at once: each message is judged once, and the mailbox\'s place never goes back', async () => {
    const msgs = { m1: { raw: PHISH }, m2: { raw: GENUINE } };
    const { store, gmail, svc } = await setup({ MODE: 'enforce' }, msgs);
    await store.putUser(USER, { historyId: '100' });
    const raw = gmail.raw;
    gmail.raw = async (...a) => { await new Promise(r => setTimeout(r, 20)); return raw(...a); };
    gmail.addedSince = async (u, from) => ({ ids: ['m1', 'm2'], historyId: from === '100' ? '210' : '205' });
    const [a, b] = await Promise.all([svc.handleNotification({ emailAddress: USER, historyId: '210' }), svc.handleNotification({ emailAddress: USER, historyId: '205' })]);
    assert.equal(gmail.modified.length, 1, 'moved once');
    const stats = await store.getStats('2000-01-01', '2999-01-01');
    assert.equal(stats.reduce((x, s) => x + (s.scanned || 0), 0), 2, 'each counted once');
    assert.ok(!a.held && !b.held, 'each waited for the message the other had');
    assert.equal((await store.getUser(USER)).historyId, '210', 'the newer place, whichever finished last');
    assert.equal(await store.raiseHistoryId(USER, '205'), '210', 'an older position never replaces a newer one');
    assert.equal((await store.getUser(USER)).historyId, '210');
});

test('a message claimed by an instance that stopped: the place is kept, and it is taken over once the claim runs out', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' });
    svc.waitForOthersMs = 300;
    await store.putUser(USER, { historyId: '1' });
    const t0 = Date.now();
    assert.equal((await store.claim(USER, 'm1', t0, 5 * 60 * 1000)).tries, 1, 'another instance took it, then stopped');
    gmail.history = { ids: ['m1'], historyId: '2' };
    assert.equal((await svc.handleNotification({ emailAddress: USER, historyId: '2' })).held, true);
    assert.equal(gmail.modified.length, 0);
    assert.equal((await store.getUser(USER)).historyId, '1');
    svc.now = () => t0 + 6 * 60 * 1000;
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(gmail.modified.length, 1, 'taken over after 5 minutes');
    assert.equal((await store.getUser(USER)).historyId, '2');
});

test('a user\'s rescue is told from the label an email arrived with by their order, even when history is read again', async () => {
    const msgs = { m1: { raw: PHISH, historyId: '50' } };
    const { store, gmail, svc } = await setup({ MODE: 'enforce' }, msgs);
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['m1'], inboxed: ['m1'], inboxedAt: { m1: '45' }, historyId: '55' };
    await svc.handleNotification({ emailAddress: USER, historyId: '55' });
    assert.equal((await store.getRecord(`${USER}|m1`)).state, 'moved');
    // The same part of history read again (the arrival's label, before the service read it): not a rescue.
    await store.putUser(USER, { historyId: '1' });
    await svc.handleNotification({ emailAddress: USER, historyId: '55' });
    assert.equal((await store.getRecord(`${USER}|m1`)).state, 'moved');
    // The user takes it back; the history read again from before its arrival lists it as new too.
    gmail.history = { ids: ['m1'], inboxed: ['m1'], inboxedAt: { m1: '60' }, historyId: '61' };
    await svc.handleNotification({ emailAddress: USER, historyId: '61' });
    const rec = await store.getRecord(`${USER}|m1`);
    assert.equal(rec.state, 'released'); assert.equal(rec.releasedByUser, true);
    assert.equal(gmail.modified.length, 1, 'never moved again');
});

test('a message deleted before it was read is skipped without an error', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce' }, {});
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['gone'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal((await store.listEvents()).filter(e => e.kind === 'error').length, 0);
    assert.equal((await store.getUser(USER)).historyId, '2');
});

test('the brake: too many moves in an hour stops moving until an admin resumes', async () => {
    const msgs = {}; for (let i = 0; i < 5; i++) msgs[`p${i}`] = { raw: PHISH };
    const { store, gmail, svc } = await setup({ MODE: 'enforce', BRAKE_PER_HOUR: '3' }, msgs);
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: Object.keys(msgs), historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(gmail.modified.length, 3, 'three moved, then the brake');
    const recs = await store.listRecords({});
    assert.equal(recs.filter(r => r.action === 'would-move' && r.braked).length, 2);
    assert.ok(await store.getState('brake'));
    assert.ok((await store.listEvents()).some(e => e.kind === 'brake'));
    await svc.resume('it.admin@maple-schools.example');
    assert.equal(await store.getState('brake'), null);
    // After the resume the count starts again: the next moves go through.
    const more = {}; for (let i = 0; i < 2; i++) { more[`q${i}`] = { raw: PHISH }; }
    Object.assign(svc.gmail, { raw: async (user, id) => ({ id, threadId: `t${id}`, labelIds: ['INBOX'], internalDate: Date.now(), raw: PHISH }) });
    gmail.history = { ids: Object.keys(more), historyId: '3' };
    await svc.handleNotification({ emailAddress: USER, historyId: '3' });
    assert.equal(gmail.modified.length, 5, 'both moved after the resume');
    assert.equal(await store.getState('brake'), null);
});

test('first email from an address counts only after the learning period, across the whole organization', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce', FIRST_SEEN_LEARNING_DAYS: '14' });
    await store.setState('installedAt', Date.now());                     // just installed: learning
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['m2'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(await store.getRecord(`${USER}|m2`), null);
    const facts = await require('../src/engine/mime').readMessage(GENUINE);
    await store.setState('installedAt', Date.now() - 30 * DAY);
    const rec = await svc.judge(USER, { id: 'x1' }, Object.assign({}, facts, { senderAddress: 'brand.new@first-time.example' }));
    assert.equal(rec.action, 'none', 'a genuine email from a new sender is still clean (1 + 1.5 < 3)');
});

test('watches: pilot unit users are watched, those who leave are stopped; old records are deleted', async () => {
    const { store, gmail, svc } = await setup({ MODE: 'enforce', PILOT_USERS: '', PILOT_OU: '/Staff/Pilot', DIRECTORY_ADMIN: 'admin@maple-schools.example' });
    gmail.ouUsers = ['a@maple-schools.example', 'b@maple-schools.example'];
    assert.deepEqual(await svc.renewWatches(), { watched: 2, renewed: 2, left: 0, failed: 0 });
    assert.equal((await store.getUser('a@maple-schools.example')).watched, true);
    gmail.ouUsers = ['a@maple-schools.example'];
    await svc.renewWatches();
    assert.deepEqual(gmail.stopped, ['b@maple-schools.example']);
    assert.equal((await store.getUser('b@maple-schools.example')).watched, false);
    await store.saveRecord({ key: 'old', processedAt: Date.now() - 90 * DAY, action: 'move' });
    await store.saveRecord({ key: 'new', processedAt: Date.now(), action: 'move' });
    assert.equal(await svc.purge(), 1);
    assert.deepEqual((await store.listRecords({})).map(r => r.key), ['new']);
});

test('watches at scale: 25 at a time (0.6.56; 10 before) within the time limit, the oldest first, the rest at the next run; one renewed recently waits', async () => {
    const { store, gmail, svc } = await setup({ PILOT_USERS: '', PILOT_GROUP: 'spruce-pilot@maple-schools.example', DIRECTORY_ADMIN: 'admin@maple-schools.example' });
    const staff = Array.from({ length: 60 }, (_, i) => `staff${String(i).padStart(2, '0')}@maple-schools.example`);
    gmail.groups['spruce-pilot@maple-schools.example'] = staff;
    // Every mailbox watched before: renewed 1 to 6 days ago, staff59 an hour ago.
    for (const [i, u] of staff.entries()) await store.putUser(u, { watched: true, historyId: '7', watchExpiration: Date.now() + (i % 6 + 1) * DAY });
    await store.putUser('staff59@maple-schools.example', { watchExpiration: Date.now() + 7 * DAY - 3600e3 });
    const watch = gmail.watch;
    let running = 0, most = 0;
    gmail.watch = async (u) => { running++; most = Math.max(most, running); await new Promise(r => setTimeout(r, 40)); running--; return watch(u); };
    const r = await svc.renewWatches({ budgetMs: 60 });
    assert.equal(most, 25, '25 at a time');
    assert.ok(r.renewed >= 10 && r.renewed < 59, JSON.stringify(r));
    assert.equal(r.left, 59 - r.renewed); assert.equal(r.watched, 60, 'the others are still watched (their watches last 7 days)');
    const first = gmail.watched.slice();
    // The oldest first: those renewed 6 days ago (expiring in a day), then 5 days ago…
    const daysLeft = (u) => staff.indexOf(u) % 6 + 1;
    assert.ok(first.every(u => daysLeft(u) <= daysLeft(first[first.length - 1])), first.join());
    assert.ok(first.every(u => daysLeft(u) === 1 || first.length > 10), 'the ones expiring in a day came first');
    assert.match(store.events.filter(e => e.kind === 'watch').pop().text, new RegExp(`^Watching 60 mailboxes\\. Renewed now: ${r.renewed}; ${r.left} more within the next hours \\(each hourly run continues; a watch lasts 7 days; new mailboxes and the oldest watches first\\)\\.`));
    assert.equal(await store.getState('watchedCount'), 60, 'the automatic brake counts every watched mailbox');
    // The next run: the rest, not the ones just renewed, and not staff59 (renewed an hour ago).
    gmail.watched.length = 0;
    const r2 = await svc.renewWatches();
    assert.equal(r2.renewed, r.left); assert.equal(r2.left, 0);
    assert.ok(!gmail.watched.some(u => first.includes(u)) && !gmail.watched.includes('staff59@maple-schools.example'));
});

test('a security group as the pilot: its members are watched, those removed are stopped; a failed read stops nothing', async () => {
    const { store, gmail, svc } = await setup({ PILOT_USERS: '', PILOT_GROUP: 'spruce-pilot@maple-schools.example', DIRECTORY_ADMIN: 'admin@maple-schools.example' });
    gmail.groups['spruce-pilot@maple-schools.example'] = ['a@maple-schools.example', 'b@maple-schools.example'];
    assert.deepEqual(await svc.renewWatches(), { watched: 2, renewed: 2, left: 0, failed: 0 });
    assert.deepEqual(gmail.watched, ['a@maple-schools.example', 'b@maple-schools.example']);
    assert.equal(store.events.filter(e => e.kind === 'watch').pop().text, 'Watching 2 mailboxes. spruce-pilot@maple-schools.example: 2 entries, 2 people to watch.');
    assert.equal((await svc.handleNotification({ emailAddress: 'outsider@maple-schools.example', historyId: '5' })).ignored, 'not watched');
    gmail.groups['spruce-pilot@maple-schools.example'] = ['a@maple-schools.example'];
    await svc.renewWatches();
    assert.deepEqual(gmail.stopped, ['b@maple-schools.example']);
    assert.match(store.events.filter(e => e.kind === 'watch').pop().text, /^Watching 1 mailbox\. .* Stopped watching 1 mailbox no longer in the pilot\.$/);
    // Why people in the group aren't watched: said in Health → Activity, with the domains that don't match.
    const members = gmail.groupMembers;
    gmail.groupMembers = async (admin, group, domains, found) => { Object.assign(found, { entries: 6, inactive: 1, outside: 2, outsideDomains: ['elsewhere.example', 'students.maple-schools.example'], everyone: 1, groups: 1 }); return ['a@maple-schools.example']; };
    let fail = true;
    const watch = gmail.watch;
    gmail.watch = async (u) => { if (fail) { fail = false; throw new GoogleApiError(400, 'Mail service not enabled', 'watch'); } return watch(u); };
    // (renewed two days ago: due again; a failed renewal leaves the watch it has, 5 days more)
    await store.putUser('a@maple-schools.example', { watchExpiration: Date.now() + 5 * DAY });
    assert.deepEqual(await svc.renewWatches(), { watched: 1, renewed: 0, left: 0, failed: 1 });
    assert.equal(store.events.filter(e => e.kind === 'watch').pop().text,
        'Watching 1 mailbox. spruce-pilot@maple-schools.example: 6 entries (1 group inside it, whose members are listed too), 1 person to watch; left out: 1 not active (suspended or archived), '
        + '2 outside your domains (elsewhere.example, students.maple-schools.example; ORG_DOMAINS is maple-schools.example), 1 "all users in the organization" entry, which isn\'t expanded: add people or groups instead. '
        + '1 mailbox couldn\'t be watched (see the errors).');
    gmail.groupMembers = members;
    delete gmail.groups['spruce-pilot@maple-schools.example'];
    await assert.rejects(svc.renewWatches(), /no such group/);
    assert.equal((await store.getUser('a@maple-schools.example')).watched, true, 'still watched after a failed read');
    assert.ok((await store.listEvents()).some(e => e.kind === 'error' && /Couldn't read who is in the pilot \(spruce-pilot@maple-schools.example\)/.test(e.text)));
    assert.deepEqual(gmail.stopped, ['b@maple-schools.example']);
});

test('group members: nested groups included; only active users in the organization\'s own domains', async () => {
    const { GmailClient } = require('../src/gmail/client');
    const calls = [];
    const pages = [
        { members: [{ email: 'A@maple-schools.example', type: 'USER', status: 'ACTIVE' }, { email: 'sub@maple-schools.example', type: 'GROUP', status: 'ACTIVE' },
                    { email: 'gone@maple-schools.example', type: 'USER', status: 'SUSPENDED' }], nextPageToken: 'p2' },
        { members: [{ email: 'friend@elsewhere.example', type: 'USER', status: 'ACTIVE' }, { email: 'b@maple-schools.example', type: 'USER', status: 'ACTIVE' }, { email: 'a@maple-schools.example', type: 'USER', status: 'ACTIVE' }, { id: 'C01abc', type: 'CUSTOMER' }] }];
    const fetch = async (url, init) => { calls.push({ url, auth: init.headers.authorization }); return { ok: true, status: 200, json: async () => pages[calls.length - 1] }; };
    const scopes = [];
    const c = new GmailClient({ tokenFor: async (u, scope) => { scopes.push([u, scope]); return 'tok'; } }, { fetch });
    const found = {};
    assert.deepEqual(await c.groupMembers('admin@maple-schools.example', 'spruce-pilot@maple-schools.example', ['maple-schools.example'], found), ['a@maple-schools.example', 'b@maple-schools.example']);
    assert.deepEqual(found, { entries: 7, inactive: 1, outside: 1, outsideDomains: ['elsewhere.example'], everyone: 1, groups: 1 }, 'what was left out, and why');
    const u = new URL(calls[0].url);
    assert.equal(u.pathname, '/admin/directory/v1/groups/spruce-pilot%40maple-schools.example/members');
    assert.equal(u.searchParams.get('includeDerivedMembership'), 'true');
    assert.equal(new URL(calls[1].url).searchParams.get('pageToken'), 'p2');
    assert.deepEqual(scopes[0], ['admin@maple-schools.example', 'https://www.googleapis.com/auth/admin.directory.group.member.readonly']);
});

test('campaigns: copies of one email to different people group together', () => {
    const a = campaignOf('evil.example', 'ROWAN! Invoice 4471 overdue', 'rowan.mockley@maple-schools.example');
    const b = campaignOf('evil.example', 'SAM! Invoice 9920 overdue', 'sam.placeford@maple-schools.example');
    assert.equal(a.key, b.key);
    assert.doesNotMatch(a.label, /rowan/i);
    assert.notEqual(campaignOf('other.example', 'Invoice 1 overdue', 'x@y').key, a.key);
});

test('configuration: real use needs every safety setting; demo mode refuses Cloud Run', () => {
    const p = configProblems(loadConfig({}));
    for (const k of ['ORG_DOMAINS', 'PILOT_OU', 'DELEGATED_SA', 'PUBSUB_TOPIC', 'PUSH_AUDIENCE', 'IAP_AUDIENCE', 'ADMIN_EMAILS']) assert.ok(p.some(x => x.includes(k)), k);
    assert.deepEqual(configProblems(loadConfig({ DEMO: '1' })), []);
    assert.match(configProblems(loadConfig({ DEMO: '1', K_SERVICE: 'spruce' }))[0], /refuses to run on Cloud Run/);
    const c = loadConfig({});
    assert.equal(c.mode, 'monitor', 'monitor by default'); assert.equal(c.aiThreshold, 0.9); assert.equal(c.aiSuspicious, 0.65); assert.equal(c.aiMovesInside, false);
    assert.match(configProblems(loadConfig({ AI_MOVE_THRESHOLD: '0.3' })).join(' '), /AI_MOVE_THRESHOLD/);
});

test('the day\'s counters: added up per instance and written together every few seconds (none lost), or at once by default', async () => {
    const { store, gmail } = await setup({ MODE: 'monitor' });
    const { Service } = require('../src/pipeline');
    const cfg = require('../src/config').loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: 'reader@maple-schools.example', MODE: 'monitor' });
    const writes = [];
    const inc = store.incStats.bind(store);
    store.incStats = async (day, counts) => { writes.push(counts); return inc(day, counts); };
    const svc = new Service({ cfg, store, gmail, log: { error() {}, warn() {}, info() {} }, statFlushMs: 60000 });
    const day = new Date().toISOString().slice(0, 10);
    for (let i = 0; i < 25; i++) await svc.count(day, 'scanned');
    await svc.count(day, 'moved');
    assert.equal(writes.length, 0, 'nothing written within the minute');
    await svc.flushStats();
    assert.deepEqual(writes, [{ scanned: 25, moved: 1 }], 'one write for all of them');
    const st = (await store.getStats(day, day))[0];
    assert.deepEqual([st.scanned, st.moved], [25, 1]);
    // A failed write keeps them for the next try.
    store.incStats = async () => { throw new Error('unavailable'); };
    await svc.count(day, 'scanned'); await svc.flushStats();
    store.incStats = async (d, c) => { writes.push(c); return inc(d, c); };
    await svc.flushStats();
    assert.deepEqual(writes.at(-1), { scanned: 1 });
    // statFlushMs 0 (the default): each at once.
    const now = new Service({ cfg, store, gmail, log: { error() {} } });
    await now.count(day, 'flagged');
    assert.equal((await store.getStats(day, day))[0].flagged, 1);
});

test('delegation tokens (0.4.0): calls for one mailbox at the same moment share one request; a failure isn\'t kept', async () => {
    const { DelegatedAuth } = require('../src/gmail/auth');
    let signs = 0, tokens = 0, fail = false;
    const fetch = async (url) => {
        if (url.includes(':signJwt')) { signs++; await new Promise(r => setTimeout(r, 20)); return { ok: true, json: async () => ({ signedJwt: 'jwt' }) }; }
        tokens++;
        if (fail) return { ok: false, status: 400, text: async () => 'unauthorized_client' };
        return { ok: true, json: async () => ({ access_token: `t${tokens}`, expires_in: 3600 }) };
    };
    const a = new DelegatedAuth({ delegatedServiceAccount: 'spruce-delegate@p.iam.gserviceaccount.com' }, { fetch, googleAuth: { getClient: async () => ({ getAccessToken: async () => ({ token: 'own' }) }) } });
    const got = await Promise.all(Array.from({ length: 8 }, () => a.tokenFor('a.mockwell@maple-schools.example')));
    assert.deepEqual([signs, tokens, new Set(got).size], [1, 1, 1], 'eight calls, one request');
    assert.equal(await a.tokenFor('a.mockwell@maple-schools.example'), got[0], 'then kept for the hour');
    fail = true;
    await assert.rejects(Promise.all([a.tokenFor('b.fakeray@maple-schools.example'), a.tokenFor('b.fakeray@maple-schools.example')]), /token for b\.fakeray/);
    fail = false;
    assert.match(await a.tokenFor('b.fakeray@maple-schools.example'), /^t\d+$/, 'asked again after a failure');
});

test('notifications that bring nothing new (0.4.1): no write for up to 30 minutes; new mail always writes the position', async () => {
    let now = Date.now();
    const { store, gmail, svc } = await setup({ MODE: 'monitor' });
    svc.now = () => now;
    const USER = 'reader@maple-schools.example';
    await store.putUser(USER, { watched: true, historyId: '100', lastNotification: now });
    const writes = [];
    const raise = store.raiseHistoryId.bind(store), put = store.putUser.bind(store);
    let inside = false;   // (the memory store writes the position through putUser: one write, counted once)
    store.raiseHistoryId = async (...a) => { writes.push(['position', a[1]]); inside = true; try { return await raise(...a); } finally { inside = false; } };
    store.putUser = async (...a) => { if (!inside) writes.push(['user', Object.keys(a[1]).join()]); return put(...a); };
    gmail.history = { ids: [], historyId: '101' };   // a read or an archive: nothing for the Inbox
    now += 5 * 60 * 1000; await svc.handleNotification({ emailAddress: USER, historyId: '101' });
    now += 5 * 60 * 1000; gmail.history = { ids: [], historyId: '102' }; await svc.handleNotification({ emailAddress: USER, historyId: '102' });
    assert.deepEqual(writes, [], 'nothing written');
    assert.equal((await store.getUser(USER)).historyId, '100', 'the position waits (read again from there next time)');
    now += 25 * 60 * 1000; gmail.history = { ids: [], historyId: '103' }; await svc.handleNotification({ emailAddress: USER, historyId: '103' });
    assert.deepEqual(writes, [['position', '103']], 'after 30 minutes, written with the time');
    assert.equal((await store.getUser(USER)).lastNotification, now);
    now += 60 * 1000; gmail.history = { ids: [], historyId: '104' }; await svc.handleNotification({ emailAddress: USER, historyId: '104' });
    assert.equal(writes.length, 1);
    // A new email: always written (and judged).
    gmail.history = { ids: ['m9'], historyId: '105' };
    now += 60 * 1000; await svc.handleNotification({ emailAddress: USER, historyId: '105' });
    assert.deepEqual(writes.at(-1), ['position', '105']);
});

test('the mailboxes in numbers (0.4.1): watched, the latest notification, watches ending; stopped ones are not "ending"', async () => {
    const { store, gmail, svc } = await setup({ PILOT_USERS: '', PILOT_GROUP: 'spruce-pilot@maple-schools.example', DIRECTORY_ADMIN: 'admin@maple-schools.example' });
    gmail.groups['spruce-pilot@maple-schools.example'] = ['a@maple-schools.example', 'b@maple-schools.example'];
    await svc.renewWatches();
    await store.putUser('a@maple-schools.example', { lastNotification: 5000 });
    await store.putUser('old@maple-schools.example', { watched: false, watchExpiration: Date.now() - DAY });   // (stopped before 0.4.1)
    let sum = await store.mailboxSummary(Date.now() + 8 * DAY);
    assert.deepEqual([sum.watched, sum.lastNotification, sum.ending], [2, 5000, 3]);
    gmail.groups['spruce-pilot@maple-schools.example'] = ['a@maple-schools.example'];
    await svc.renewWatches();
    sum = await store.mailboxSummary(Date.now() + 8 * DAY);
    assert.deepEqual([sum.watched, sum.ending], [1, 1], 'b stopped, and the old one cleared: only a\'s watch counts');
    assert.equal((await store.getUser('b@maple-schools.example')).watchExpiration, null);
    assert.deepEqual((await store.listWatched(10)).map(u => u.email), ['a@maple-schools.example']);
    const h = await svc.health();
    assert.equal(h.watched, 1);
});

test('the hourly job also cleans up (0.4.1): what TTL doesn\'t delete, within what is left of its time', async () => {
    const { store, svc } = await setup({ MODE: 'monitor' });
    await store.saveRecord({ key: 'old', processedAt: Date.now() - 400 * DAY, action: 'move' });
    let asked = null;
    const purge = store.purge.bind(store);
    store.purge = async (before, opts) => { asked = opts; return purge(before, opts); };
    const out = await svc.syncFeeds();
    assert.equal(out.purged, 1);
    assert.ok(asked && asked.budgetMs > 0 && asked.budgetMs <= 30000, JSON.stringify(asked));
    assert.equal(await store.getRecord('old'), null);
});

test('emails at once (0.5.0): at most 12 downloaded and checked per instance, at most 2 of them large; the rest wait their turn', async () => {
    const { Slots, EMAIL_SLOTS, LARGE_SLOTS } = require('../src/pipeline');
    assert.deepEqual([EMAIL_SLOTS, LARGE_SLOTS], [12, 2]);
    const s = new Slots(3);
    let now = 0, most = 0;
    const order = [];
    await Promise.all(Array.from({ length: 10 }, (_, i) => s.run(async () => { now++; most = Math.max(most, now); order.push(i); await new Promise(r => setTimeout(r, 5)); now--; })));
    assert.equal(most, 3); assert.deepEqual(order, [...Array(10).keys()], 'first come, first served');
    // Through the service: 40 emails at once, some large.
    const { store, gmail, svc } = await setup({ MODE: 'monitor' });
    let dl = 0, dlMost = 0;
    const raw = gmail.raw;
    gmail.raw = async (u, id) => { dl++; dlMost = Math.max(dlMost, dl); await new Promise(r => setTimeout(r, 15)); dl--; const m = await raw(u, id).catch(() => null);
        return m || { id, threadId: 't', labelIds: ['INBOX'], historyId: null, internalDate: Date.now(), raw: Buffer.concat([Buffer.from('From: a@b.example\r\nSubject: x\r\n\r\n'), Buffer.alloc(Number(id.slice(1)) % 4 === 0 ? 5 * 1024 * 1024 : 100, 97)]) }; };
    let reading = 0, readingMost = 0;
    const judge = svc.judge.bind(svc);
    svc.judge = async (u, msg, facts, o) => { if (msg.raw.length > 4 * 1024 * 1024) { reading++; readingMost = Math.max(readingMost, reading); await new Promise(r => setTimeout(r, 10)); reading--; } return judge(u, msg, facts, o); };
    await Promise.all(Array.from({ length: 40 }, (_, i) => svc.processMessage('reader@maple-schools.example', `x${i}`)));
    assert.ok(dlMost <= 12, `downloads at once: ${dlMost}`);
    assert.ok(readingMost <= 2 && readingMost >= 1, `large ones read at once: ${readingMost}`);
    assert.ok(await store.seen('reader@maple-schools.example', 'x39'));
});

test('0.5.53: who is checked: the pilot by default; the whole domain watches every active mailbox from the directory; back to the pilot stops the others; the hourly job continues what is left', async () => {
    const ENV = { PILOT_USERS: '', PILOT_GROUP: 'spruce-pilot@maple-schools.example', DIRECTORY_ADMIN: 'admin@maple-schools.example' };
    assert.equal(cfgOf(ENV).watchScope, 'pilot', 'the pilot by default');
    assert.equal(cfgOf(Object.assign({}, ENV, { WATCH_SCOPE: 'everyone' })).watchScope, 'pilot', 'anything but "domain" is the pilot');
    const { store, gmail, svc } = await setup(ENV);
    gmail.groups['spruce-pilot@maple-schools.example'] = ['p1@maple-schools.example', 'p2@maple-schools.example'];
    gmail.domainList = Array.from({ length: 30 }, (_, i) => `staff${String(i).padStart(2, '0')}@maple-schools.example`).concat(['p1@maple-schools.example', 'p2@maple-schools.example']);
    assert.deepEqual(await svc.renewWatches(), { watched: 2, renewed: 2, left: 0, failed: 0 });
    // The whole domain (as the dashboard sets it): the directory's active mailboxes, all of them.
    await svc.setPolicy('watchScope', 'domain', 'it.head@maple-schools.example');
    assert.match((await store.listEvents()).find(e => e.kind === 'settings').text, /switched the service to the whole domain on the dashboard \(confirmed with the project ID and their own address, and agreed\): every active mailbox of maple-schools\.example/);
    // A short run: some now, the rest left for the hourly job.
    const watch = gmail.watch;
    gmail.watch = async (u) => { await new Promise(r => setTimeout(r, 40)); return watch(u); };
    const r = await svc.renewWatches({ budgetMs: 30 });
    assert.ok(r.renewed > 0 && r.left > 0, JSON.stringify(r));
    assert.equal((await store.getState('watchLeft')).left, r.left);
    assert.match(store.events.filter(e => e.kind === 'watch').pop().text, /The whole domain \(Settings → Mailboxes\): 32 active mailboxes of maple-schools\.example in the directory\./);
    gmail.watch = watch;
    assert.equal((await store.getState('watchQueue')).users.length, r.left, '(0.6.56) the rest saved for the hourly job');
    let directoryReads = 0;
    const domainUsers = gmail.domainUsers;
    gmail.domainUsers = async (...a) => { directoryReads++; return domainUsers.apply(gmail, a); };
    await store.setState('feedsAttemptedAt', Date.now());
    const out = await svc.syncFeeds();
    assert.equal(out.watches && out.watches.left, 0, 'the hourly job continued them');
    assert.equal(directoryReads, 0, '(0.6.56) from the saved queue, without reading the directory');
    gmail.domainUsers = domainUsers;
    assert.equal(await store.getState('watchQueue'), null, 'nothing left to save');
    assert.match(store.events.filter(e => e.kind === 'watch').pop().text, /^Continued watching mailboxes: \d+ watched now \(\d+ new\); none left\. Watching 32 mailboxes\.$/);
    assert.equal(await store.getState('watchedCount'), 32);
    assert.equal((await store.getState('watchLeft')).left, 0);
    // Nothing left: the hourly job doesn't read the directory again.
    assert.ok(!(await svc.syncFeeds()).watches);
    // A failed directory read stops nothing, and says what the whole domain needs.
    gmail.domainError = 'Not Authorized to access this resource/api';
    await assert.rejects(svc.renewWatches(), /Not Authorized/);
    assert.equal(await store.getState('watchedCount'), 32);
    assert.ok((await store.listEvents()).some(e => e.kind === 'error' && /whole domain needs the Users → Read privilege .* admin\.directory\.user\.readonly scope .* Nothing was stopped/.test(e.text)));
    delete gmail.domainError;
    // Back to the pilot: everyone else's watch is stopped.
    await svc.setPolicy('watchScope', 'pilot', 'it.head@maple-schools.example');
    await svc.renewWatches();
    assert.equal(gmail.stopped.length, 30);
    assert.equal(await store.getState('watchedCount'), 2);
    assert.match(store.events.filter(e => e.kind === 'watch').pop().text, /Stopped watching 30 mailboxes no longer in the pilot\./);
    // The counts Settings → Mailboxes shows before switching.
    const p = await svc.scopePreview({ force: true });
    assert.deepEqual([p.domain, p.pilot, p.watched, p.scope], [32, 2, 2, 'pilot']);
    gmail.domainError = 'Not Authorized to access this resource/api';
    const q = await svc.scopePreview({ force: true });
    assert.equal(q.domain, null); assert.match(q.domainError, /Users → Read privilege/);
});

test('0.5.53: the watched mailboxes, a page at a time by address, and by the start of an address', async () => {
    const store = new MemoryStore();
    for (let i = 0; i < 250; i++) await store.putUser(`u${String(i).padStart(3, '0')}@maple-schools.example`, { watched: i !== 5 });
    let page = await store.listWatchedPage({ limit: 100 });
    assert.equal(page.items.length, 100); assert.equal(page.items[0].email, 'u000@maple-schools.example'); assert.ok(!page.items.some(u => u.email === 'u005@maple-schools.example'), 'only watched');
    page = await store.listWatchedPage({ after: page.next, limit: 100 });
    assert.equal(page.items[0].email, 'u101@maple-schools.example');
    page = await store.listWatchedPage({ after: page.next, limit: 100 });
    assert.equal(page.items.length, 49); assert.equal(page.next, null);
    const found = await store.listWatchedPage({ prefix: 'u12', limit: 100 });
    assert.deepEqual(found.items.map(u => u.email.slice(0, 4)), Array.from({ length: 10 }, (_, i) => `u12${i}`));
});

// (0.6.7) The off switch at scale: every mailbox switched off at once (notifications ignored, PILOT_USERS too), Gmail
// told 10 at a time within the time limit, the rest by the hourly job, which never renews while switched off; a
// renewal switches it on again.
test('stop.sh at scale: all switched off at once, Gmail told within the time limit, the hourly job finishes and never renews', async () => {
    const { store, gmail, svc } = await setup({ PILOT_USERS: USER });
    const staff = Array.from({ length: 60 }, (_, i) => `staff${String(i).padStart(2, '0')}@maple-schools.example`);
    for (const u of [USER, ...staff]) await store.putUser(u, { watched: true, historyId: '7', watchExpiration: Date.now() + 5 * DAY });
    await store.setState('watchLeft', { left: 40, at: Date.now() });
    let running = 0, most = 0;
    const told = [];
    gmail.stop = async (u) => { running++; most = Math.max(most, running); await new Promise(r => setTimeout(r, 25)); running--; told.push(u); };
    const r = await svc.stopAll({ budgetMs: 60 });
    assert.equal(r.stopped, 61); assert.ok(r.left > 0 && r.gmailStopped < 61, JSON.stringify(r)); assert.equal(most, 10);
    assert.equal(await store.getState('watchLeft'), null, 'the unfinished renewal is dropped');
    assert.ok((await store.listUsers()).every(u => u.watched === false), 'every mailbox switched off at once');
    assert.deepEqual(await svc.handleNotification({ emailAddress: USER, historyId: '9' }), { ignored: 'not watched' }, 'a PILOT_USERS mailbox too');
    // The hourly job: tells Gmail for the rest, watches nothing.
    gmail.watch = async () => { throw new Error('must not renew while switched off'); };
    const st = await svc.finishStopping({ budgetMs: 10000 });
    assert.equal(st.left, 0); assert.equal(new Set(told).size, 61);
    assert.equal((await store.getState('stopped')).left, 0);
});

// 0.6.44: a Gmail call that hangs is given up and tried again, then reported; it never holds an answer forever.
test('a Gmail call left hanging is given up after its time limit, tried again, then refused with 504', async () => {
    const { GmailClient } = require('../src/gmail/client');
    let calls = 0;
    // (AbortSignal.timeout's timer doesn't keep the process alive: a short timer here does, as a real socket would.)
    const hang = (url, init) => new Promise((resolve, reject) => { calls++; const keep = setTimeout(() => {}, 1000); init.signal.addEventListener('abort', () => { clearTimeout(keep); reject(init.signal.reason); }); });
    const slow = new GmailClient({ tokenFor: async () => 'tok' }, { fetch: hang, timeoutMs: 50 });
    const t0 = Date.now();
    await assert.rejects(slow.modify('pat.madeup@maple-schools.example', 'm1', ['INBOX'], []), (e) => e.status === 504);
    assert.equal(calls, 3, 'tried 3 times');
    assert.ok(Date.now() - t0 < 2000);
    let n = 0;
    const once = new GmailClient({ tokenFor: async () => 'tok' }, { timeoutMs: 50, fetch: (url, init) => (++n === 1 ? hang(url, init) : Promise.resolve({ ok: true, status: 200, json: async () => ({ id: 'm1' }) })) });
    assert.deepEqual(await once.modify('pat.madeup@maple-schools.example', 'm1', ['INBOX'], []), { id: 'm1' }, 'the second try answers');
});

// 0.6.78: a read's first try is given up sooner (Gmail fetches took 21 s on average: a first try hanging, the next answering),
// and each try given up is counted for Today's re-check card.
test('a Gmail read that hangs is tried again after the shorter first-try limit; writes keep the full limit; counted', async () => {
    const { GmailClient } = require('../src/gmail/client');
    const timing = require('../src/timing');
    const hang = (url, init) => new Promise((resolve, reject) => { const keep = setTimeout(() => {}, 2000); init.signal.addEventListener('abort', () => { clearTimeout(keep); reject(init.signal.reason); }); });
    const seen = [];
    let n = 0;
    const c = new GmailClient({ tokenFor: async () => 'tok' }, { timeoutMs: 1500, firstTryMs: 60, fetch: (url, init) => { seen.push(init.method); return ++n === 1 ? hang(url, init) : Promise.resolve({ ok: true, status: 200, json: async () => ({ id: 'm1', raw: '' }) }); } });
    const snap = timing.snapshot();
    const t0 = Date.now();
    await c.raw('pat.madeup@maple-schools.example', 'm1');
    assert.ok(Date.now() - t0 < 1000, 'retried after the first-try limit, not the full one');
    assert.ok(timing.since(snap).some(x => /no answer within/.test(x.step)), 'counted');
    n = 0;
    const w = new GmailClient({ tokenFor: async () => 'tok' }, { timeoutMs: 300, firstTryMs: 30, fetch: (url, init) => (++n === 1 ? hang(url, init) : Promise.resolve({ ok: true, status: 200, json: async () => ({ id: 'm1' }) })) });
    const t1 = Date.now();
    await w.modify('pat.madeup@maple-schools.example', 'm1', ['INBOX'], []);
    assert.ok(Date.now() - t1 >= 250, 'a write waits the full limit before trying again');
});

test('a mailbox another watch of this Google Cloud project holds: stopped and watched again, once, and said in Activity (0.6.57)', async () => {
    const { svc, store, gmail } = await setup();
    const watch = gmail.watch;
    let held = true;
    gmail.watch = async (u) => {
        if (held) throw new GoogleApiError(400, 'Only one user push notification client allowed per developer (call /stop then try again)', 'watch');
        return watch(u);
    };
    const stop = gmail.stop;
    gmail.stop = async (u) => { held = false; return stop(u); };
    const r = await svc.renewWatches();
    assert.deepEqual([r.renewed, r.failed], [1, 0]);
    assert.deepEqual(gmail.stopped, [USER], 'its own project\'s watch on that mailbox stopped first');
    assert.equal((await store.getUser(USER)).watched, true);
    assert.ok(store.events.some(e => e.kind === 'watch-takeover' && e.user === USER && /another watch from this Google Cloud project held it/.test(e.text)));
    assert.match(store.events.filter(e => e.kind === 'watch').pop().text, /Took over 1 mailbox another watch from this Google Cloud project held \(see Activity\)\.$/);
    // Any other refusal is an error as before, and nothing is stopped.
    gmail.stopped.length = 0;
    gmail.watch = async () => { throw new GoogleApiError(400, 'Mail service not enabled', 'watch'); };
    await store.putUser(USER, { watchExpiration: Date.now() });
    const r2 = await svc.renewWatches();
    assert.equal(r2.failed, 1);
    assert.deepEqual(gmail.stopped, []);
    // Held still after the stop (another installation took it straight back): one try only, then an error.
    gmail.watch = async () => { throw new GoogleApiError(400, 'Only one user push notification client allowed per developer (call /stop then try again)', 'watch'); };
    gmail.stop = async () => {};
    const r3 = await svc.renewWatches();
    assert.equal(r3.failed, 1);
    assert.match(store.events.filter(e => e.kind === 'error').pop().text, /Only one user push notification client allowed/);
});

test('0.6.195: the combined score in preview is kept beside the verdict and changes nothing; clean mail goes to the sample', async (t) => {
    t.after(() => require('../src/engine/ocr').stop());
    const C = require('../src/combined');
    C.take();
    const { store, gmail, svc } = await setup({});
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['m1', 'm2'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    const rec = await store.getRecord(`${USER}|m1`);
    assert.equal(rec.action, 'would-move', 'today\'s verdict as before');
    assert.ok(rec.shadow && ['move', 'suspicious', 'none'].includes(rec.shadow.verdict), JSON.stringify(rec.shadow));
    assert.equal(typeof rec.shadow.L, 'number');
    // COMBINED_SCORE=off: none kept.
    const off = await setup({ COMBINED_SCORE: 'off' });
    await off.store.putUser(USER, { historyId: '1' });
    off.gmail.history = { ids: ['m1'], historyId: '2' };
    await off.svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal((await off.store.getRecord(`${USER}|m1`)).shadow, undefined);
    C.take();
});

test('0.6.198: Phishing "from a real account that was taken over": kept on the record and in the answers log, cleared by another answer, back with Undo', async (t) => {
    t.after(() => require('../src/engine/ocr').stop());
    const AL = require('../src/answers-log');
    const { store, gmail, svc } = await setup({});
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: ['m1'], historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    const key = `${USER}|m1`;
    await svc.mark(key, false, 'admin@maple-schools.example', { takeover: true });
    let rec = await store.getRecord(key);
    assert.equal(rec.takeover, true);
    assert.equal(rec.falseAlarm, false); assert.equal(!!rec.spam, false, 'a Phishing answer in every other way');
    assert.equal(AL.entryOf(rec).tk, 1);
    await svc.mark(key, false, 'admin@maple-schools.example', { spam: true, takeover: true });
    assert.equal((await store.getRecord(key)).takeover, false, 'only with Phishing');
    await svc.undoAnswer(key, 'admin@maple-schools.example');
    assert.equal((await store.getRecord(key)).takeover, true, 'Undo brings it back');
    await svc.mark(key, true, 'admin@maple-schools.example');
    rec = await store.getRecord(key);
    assert.equal(rec.takeover, false, 'Mark safe clears it');
    assert.equal(AL.entryOf(rec).tk, undefined);
});
