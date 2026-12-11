'use strict';
// 0.6.222: the brake can be turned off (60 days in enforce mode recommended first, a recommendation an admin can overrule);
// a user taking back an email the AI alone moved as phishing is an alert; the weekly summary says both. Made-up addresses.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { loadConfig } = require('../src/config');
const { Service, BRAKE_OFF_DAYS, policyValue } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { buildDigest } = require('../src/digest');
const A = require('../src/dashboard/aggregate');

const USER = 'reader.madeup@maple-schools.example';
const ADMIN = 'it.samplefield@maple-schools.example';
const PHISH = fs.readFileSync(path.join(__dirname, 'fixtures', 'phish-storage.eml'));
const DAY = 24 * 60 * 60 * 1000;

function fakeGmail(messages) {
    const g = { modified: [], history: { ids: [], historyId: '200' } };
    Object.assign(g, {
        addedSince: async () => g.history,
        profile: async () => ({ historyId: '999' }),
        raw: async (user, id) => ({ id, threadId: `t${id}`, labelIds: ['INBOX', 'UNREAD'], historyId: '150', internalDate: Date.now(), raw: messages[id].raw }),
        labelId: async (u, name) => `L_${name}`,
        modify: async (user, id, add, remove) => { g.modified.push({ user, id, add, remove }); return {}; },
        watch: async () => ({ historyId: '100', expiration: String(Date.now() + 7 * DAY) }),
        stop: async () => {}, usersInOu: async () => [], groupMembers: async () => [], domainUsers: async () => []
    });
    return g;
}
async function setup(env, messages = {}) {
    const store = new MemoryStore();
    const gmail = fakeGmail(messages);
    const cfg = loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: USER, FIRST_SEEN_LEARNING_DAYS: '0' }, env));
    const svc = new Service({ cfg, store, gmail, log: { error() {}, warn() {} } });
    await store.setState('installedAt', Date.now() - 30 * DAY);
    return { store, gmail, svc };
}

test('the brake off: every move goes through, and passing the limit is one alert that hour, never a stop', async () => {
    const msgs = {}; for (let i = 0; i < 5; i++) msgs[`p${i}`] = { raw: PHISH };
    const { store, gmail, svc } = await setup({ MODE: 'enforce', BRAKE_PER_HOUR: 'off' }, msgs);
    assert.equal(svc.cfg.brakePerHour, -1, 'BRAKE_PER_HOUR=off');
    svc.brakeLimit = async () => 3;   // the automatic limit, small for the test
    await store.putUser(USER, { historyId: '1' });
    gmail.history = { ids: Object.keys(msgs), historyId: '2' };
    await svc.handleNotification({ emailAddress: USER, historyId: '2' });
    assert.equal(gmail.modified.length, 5, 'all five moved');
    assert.equal(await store.getState('brake'), null, 'the brake never came on');
    const ev = await store.listEvents();
    assert.equal(ev.filter(e => e.kind === 'brake-off-limit').length, 1, 'one alert this hour');
    assert.equal(ev.filter(e => e.kind === 'brake').length, 0);
    assert.match(ev.find(e => e.kind === 'brake-off-limit').text, /More than 3 emails were moved.*The brake is off, so moving goes on/);
    // A brake that tripped before it was turned off holds nothing new.
    await store.setState('brake', { at: Date.now() - 1000, moves: 3, limit: 3 });
    assert.equal(await svc.brakeOn(), false);
});

test('turning the brake off: before 60 days in enforce mode only with "I understand", recorded either way; on again clears it', async () => {
    const { store, svc } = await setup({ MODE: 'enforce' });
    assert.equal(BRAKE_OFF_DAYS, 60);
    assert.equal(policyValue('brakePerHour', 'off', {}), -1);
    // Already in enforce mode when 0.6.222 came, with no switch in Activity: counted from now (guessed).
    const enf = await svc.enforceInfo();
    assert.equal(enf.days, 0); assert.equal(enf.guessed, true);
    await assert.rejects(() => svc.setPolicy('brakePerHour', 'off', ADMIN), (e) => e.status === 400 && /run 0 days in enforce mode; 60 are recommended/.test(e.message));
    assert.notEqual(svc.cfg.brakePerHour, -1, 'nothing changed');
    const out = await svc.setPolicy('brakePerHour', 'off', ADMIN, { early: true });
    assert.equal(out.early, true); assert.equal(svc.cfg.brakePerHour, -1);
    const off = await svc.brakeOffInfo();
    assert.equal(off.by, ADMIN); assert.equal(off.early, true);
    const alert = (await store.listEvents()).find(e => e.kind === 'brake-off');
    assert.ok(alert && alert.alert, 'an alert, not only an admin notice');
    assert.match(alert.text, /turned the brake off.*before the recommended 60 days in enforce mode: 0 days/);
    // Back on: the record is cleared, and Activity says so.
    await svc.setPolicy('brakePerHour', 0, ADMIN);
    assert.equal(await svc.brakeOffInfo(), null);
    assert.equal(await store.getState('brakeOff'), null);
    assert.ok((await store.listEvents()).some(e => /turned the brake back on/.test(e.text)));
    // After 60 days in enforce mode: no tick needed, and not early.
    await store.setState('enforceSince', { at: Date.now() - 61 * DAY });
    const later = await svc.setPolicy('brakePerHour', 'off', ADMIN);
    assert.equal(later.early, false);
    assert.doesNotMatch((await store.listEvents()).find(e => e.kind === 'brake-off').text, /before the recommended/);
});

test('the 60 days count from the switch to enforce mode; monitor mode resets them', async () => {
    const { store, svc } = await setup({});
    assert.equal((await svc.enforceInfo()).days, null, 'monitor mode');
    await svc.setPolicy('mode', 'enforce', ADMIN);
    const st = await store.getState('enforceSince');
    assert.ok(st && st.at && !st.guessed);
    await store.setState('enforceSince', { at: Date.now() - 10 * DAY });
    assert.equal((await svc.enforceInfo()).days, 10);
    await svc.setPolicy('mode', 'monitor', ADMIN);
    assert.equal(await store.getState('enforceSince'), null);
    // In monitor mode, off still needs the tick (the brake has not run at all).
    await assert.rejects(() => svc.setPolicy('brakePerHour', 'off', ADMIN), /not run in enforce mode/);
});

test('a user taking back an email the AI alone moved as phishing is an alert; spam taken back is not', async () => {
    const { store, svc } = await setup({ MODE: 'enforce' });
    const base = { user: USER, sender: { address: 'notice@payroll-check.example' }, state: 'moved', processedAt: Date.now() - 1000, readHistoryId: '100', falseAlarm: null };
    await store.saveRecord(Object.assign({ key: `${USER}|a1`, messageId: 'a1', trigger: 'ai', score: 1, ai: { probability: 0.97 } }, base));
    await store.saveRecord(Object.assign({ key: `${USER}|s1`, messageId: 's1', trigger: 'spam', score: 2 }, base));
    await svc.userReleased(USER, 'a1', { at: '300' });
    await svc.userReleased(USER, 's1', { at: '300' });
    const ev = (await store.listEvents()).filter(e => e.kind === 'user-release');
    const ai = ev.find(e => e.key === `${USER}|a1`), spam = ev.find(e => e.key === `${USER}|s1`);
    assert.ok(ai.alert); assert.match(ai.text, /though the AI flagged it as phishing \(97%\)\. Make sure it's safe/);
    assert.ok(!spam.alert, 'spam taken back: only Activity');
    assert.equal(A.rescueToCheck(await store.getRecord(`${USER}|a1`)), true);
    assert.equal(A.rescueToCheck(await store.getRecord(`${USER}|s1`)), false);
});

test('the weekly summary: flagged emails users took back, and the brake off', () => {
    const now = Date.UTC(2026, 11, 11, 12), rec = (o) => Object.assign({ processedAt: now - DAY, trigger: 'rules', score: 6, action: 'move', state: 'moved', sender: { address: 'x@sender.example' } }, o);
    const records = [
        rec({ key: 'a', state: 'released', releasedByUser: true, releasedAt: now - DAY, trigger: 'ai', score: 1 }),
        rec({ key: 'b', state: 'released', releasedByUser: true, releasedAt: now - DAY, markedBy: ADMIN }),
        rec({ key: 'c', state: 'released', releasedByUser: true, releasedAt: now - DAY, trigger: 'spam', score: 1 })
    ];
    const d = buildDigest(records, [], [], { now, mode: 'enforce', timeZone: 'UTC', watched: 10, held: 0, brake: false,
        brakeOff: { by: ADMIN, at: now - 2 * DAY, early: true }, brakeOffDays: 60 });
    assert.match(d.text, /Taken back from Spam by users, though the checks or the AI flagged them: 2 \(1 not reviewed yet\)\./);
    assert.match(d.text, /Waiting for you: 1 email users took back from Spam to check \(Review\)/);
    assert.match(d.text, new RegExp(`The brake: off since Dec 9 \\(turned off by ${ADMIN.replace('.', '\\.')}, before the recommended 60 days in enforce mode\\)`));
    const quiet = buildDigest([], [], [], { now, mode: 'enforce', timeZone: 'UTC', watched: 10, held: 0, brake: false });
    assert.doesNotMatch(quiet.text, /The brake: off/);
    assert.match(quiet.text, /Taken back from Spam by users, though the checks or the AI flagged them: 0\./);
});

test('a settings file never turns the brake off', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'settings-backup.js'), 'utf8');
    assert.match(src, /brakePerHour: \(v, cur\) => \(Number\(v\) === -1 && Number\(cur\) !== -1 \? 'turning the brake off is done on the Policy page'/);
});
