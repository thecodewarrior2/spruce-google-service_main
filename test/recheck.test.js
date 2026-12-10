'use strict';
// 0.5.35: delivered mail is checked again. Each email left in the Inbox keeps short hashes of its link sites
// and sender with its "checked" marker; when a phishing list's daily download adds one, the emails that have
// it are checked again in full and moved (enforce mode) or recorded (monitor mode), with who got them,
// whether they were opened and (Settings → Link clicks) what Gmail's logs say. Every address, site and email
// here is made up.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const R = require('../src/recheck');
const { createHttp } = require('../src/intel/http');
const { createFeeds } = require('../src/intel/feeds');
const { MemoryStore } = require('../src/store/memory');
const { Service } = require('../src/pipeline');
const { loadConfig } = require('../src/config');

const E = spruce.load();
const ORG = 'maple-schools.example';
const HOUR = 3600 * 1000, DAY = 24 * HOUR;
const silent = { error() {}, warn() {} };
const text = (body, status = 200) => ({ ok: status < 400, status, text: async () => body, json: async () => JSON.parse(body), headers: { get: () => null } });
const filler = (f) => Array.from({ length: 30 }, (_, i) => f(i));

test('the hashes: link sites and the domains above them, a shared-hosting page by its exact address, the sender; never the organization\'s or a protected brand\'s sites', () => {
    const ix = R.indexOf(E, { urls: ['https://login.fresh-phish.example/verify?u=1', 'https://www.maple-schools.example/calendar', 'https://accounts.google.com/x', 'https://pub-123.r2.dev/page.html'],
        sender: 'Billing <billing@vendor-mail.example>'.replace(/.*</, '').replace('>', ''), orgDomains: [ORG] });
    const has = (k, v) => ix.includes(`${k}${R.hashOf(v)}`);
    assert.ok(has('d', 'login.fresh-phish.example') && has('d', 'fresh-phish.example'));
    assert.ok(!has('d', 'example'), 'never a bare ending');
    assert.ok(!has('d', 'www.maple-schools.example') && !has('d', 'maple-schools.example'), 'not our own sites');
    assert.ok(!has('d', 'accounts.google.com') && !has('d', 'google.com'), 'not a protected brand\'s');
    assert.ok(!has('d', 'pub-123.r2.dev') && !has('d', 'r2.dev'), 'shared hosting: not the whole site');
    assert.ok(has('u', E.normalizeFeedUrl('https://pub-123.r2.dev/page.html')), 'the exact page');
    assert.ok(has('s', 'billing@vendor-mail.example'));
    assert.ok(ix.every(x => /^[dus][0-9a-f]{16}$/.test(x)), 'only hashes');
    // A list's entries are looked for by the same hashes.
    assert.deepEqual(R.entryHashes(E, 'domain', 'fresh-phish.example'), [`d${R.hashOf('fresh-phish.example')}`]);
    assert.deepEqual(R.entryHashes(E, 'url', 'https://login.fresh-phish.example/a/b'), [`d${R.hashOf('login.fresh-phish.example')}`]);
    // (0.6.215) The canonical form first, then both old forms (with the scheme), so mail indexed before 0.6.215 is found.
    const n215 = E.normalizeFeedUrl('https://pub-123.r2.dev/page.html');
    assert.deepEqual(R.entryHashes(E, 'url', 'https://pub-123.r2.dev/page.html'), [`u${R.hashOf(n215)}`, `u${R.hashOf(`https://${n215}`)}`, `u${R.hashOf(`http://${n215}`)}`]);
    const many = R.indexOf(E, { urls: filler(i => `https://a${i}.site${i}.example/`), sender: 'x@y.example' });
    assert.equal(many.length, R.INDEX_MAX);
});

test('Gmail\'s log events: found by the email\'s Message-ID wherever it sits; the event type read', () => {
    const ev = { id: { time: '2026-11-12T15:04:00.000Z' }, events: [{ name: 'delivery', parameters: [
        { name: 'event_info', messageValue: { parameter: [{ name: 'mail_event_type', intValue: '15' }] } },
        { name: 'message', messageValue: { parameter: [{ name: 'rfc2822_message_id', value: '<q1@vendor-mail.example>' }, { name: 'subject', value: 'Invoice' }] } }] }] };
    assert.equal(R.eventNames(ev, 'q1@vendor-mail.example'), true);
    assert.equal(R.eventNames(ev, '<q1@vendor-mail.example>'), true);
    assert.equal(R.eventNames(ev, 'q2@vendor-mail.example'), false);
    assert.equal(R.eventType(ev.events[0]), 15);
    assert.equal(R.eventHasMessageId(ev), true);
    assert.equal(R.eventHasMessageId({ events: [{ parameters: [{ name: 'event_info', messageValue: { parameter: [{ name: 'mail_event_type', intValue: '7' }] } }] }] }), false);
});

// A district with one list (Phishing Army) that adds fresh-phish.example on its second download.
function setup({ mode = 'enforce', recheck = true, env = {} } = {}) {
    let now = Date.UTC(2026, 10, 10, 9);
    const listed = new Set(filler(i => `bad${i}.example`));
    const fetch = async (url) => {
        const u = new URL(url);
        if (u.host === 'phishing.army') return text([...listed].join('\n'));
        if (u.pathname.startsWith('/openphish/')) return text(filler(i => `https://p${i}.example/x`).join('\n'));
        if (u.pathname.startsWith('/0xDanielLopez/')) return text(filler(i => `2026-11-01 00:00:00,r,domain,rep${i}.example,#phishing,https://x.com/r/${i}`).join('\n'));
        if (u.pathname.startsWith('/hagezi/')) return text(filler(i => `hz${i}.example`).join('\n'));
        return text(filler(i => `s${i}@scam.example`).join('\n'));
    };
    const store = new MemoryStore();
    const feeds = createFeeds({ http: createHttp({ fetch }), store, engine: E, now: () => now, log: silent });
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}`, DIRECTORY_ADMIN: `it@${ORG}`, FIRST_SEEN_LEARNING_DAYS: '0', MODE: mode, RECHECK: recheck ? 'true' : 'false', ALERT_EMAIL: `it@${ORG}`, ...env });
    const boxes = new Map();   // `${user}|${id}` → { raw, labels }
    const gmail = {
        modified: [], events: [],
        raw: async (user, id) => { const m = boxes.get(`${user}|${id}`); if (!m) throw Object.assign(new (require('../src/gmail/client').GoogleApiError)(404, 'gone', 'GET'), {}); return { id, threadId: `t-${id}`, labelIds: [...m.labels], historyId: '100', internalDate: m.at, raw: m.raw }; },
        labels: async (user, id) => [...boxes.get(`${user}|${id}`).labels],
        threadSize: async () => 1,
        labelId: async (u, name) => `L_${name}`,
        modify: async (user, id, add, remove) => { gmail.modified.push({ user, id, add, remove }); const m = boxes.get(`${user}|${id}`); for (const l of add) m.labels.add(l); for (const l of remove) m.labels.delete(l); return {}; },
        gmailEvents: async (admin, mailbox, q) => { gmail.events.push({ admin, mailbox, filters: q.filters }); return (gmail.logs[mailbox] || []).filter(e => !q.filters || q.filters === `event_info.mail_event_type==${e.type}`).map(e => e.ev); },
        logs: {}
    };
    const svc = new Service({ cfg, store, gmail, intel: { feeds }, now: () => now, log: silent });
    const deliver = async (user, id, raw, { opened = false } = {}) => {
        boxes.set(`${user}|${id}`, { raw, labels: new Set(['INBOX', ...(opened ? [] : ['UNREAD'])]), at: now });
        return svc.processMessage(user, id);
    };
    return { svc, store, feeds, gmail, boxes, listed, deliver, cfg, clock: { get: () => now, add: (ms) => { now += ms; } } };
}
// An email nobody knows is bad on arrival (0.5.50: an ordinary newsletter; the earlier payroll "statement" with a
// sign-in link reads as phishing to phish-tiny 0.18.0 on arrival, so there was nothing left for the re-check to find),
// its link on the site a list adds a day later.
const lure = (to, n = 1) => Buffer.from([`From: Payroll Center <notices@payroll-center.example>`, `To: ${to}`, 'Subject: November newsletter', `Message-ID: <st${n}@payroll-center.example>`,
    'Authentication-Results: mx.google.com; dkim=pass header.i=@payroll-center.example; spf=pass; dmarc=pass header.from=payroll-center.example',
    'Content-Type: text/html; charset=utf-8', '', '<p>Hello, here is our November newsletter: this month\'s office hours and the holiday schedule.</p><p><a href="https://www.fresh-phish.example/news">Read the newsletter</a></p><p>Payroll Center</p>'].join('\r\n'));

test('a list adds a site after the email was delivered: every copy still in an Inbox is found, checked again and moved; the admins are alerted; opened is said', async () => {
    const t = setup();
    await t.feeds.sync();                                     // the lists' first download (nothing is "new")
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.store.setState('installedAt', t.clock.get() - 30 * DAY);
    const users = [`ana@${ORG}`, `ben@${ORG}`, `cy@${ORG}`];
    for (const [i, u] of users.entries()) await t.deliver(u, `m${i}`, lure(u, i), { opened: i === 0 });
    assert.equal(t.gmail.modified.length, 0, 'not known on arrival: left in the Inbox');
    assert.ok(users.every(u => (t.store.seenIds.get(`${u}|m${users.indexOf(u)}`).ix || []).includes(`d${R.hashOf('fresh-phish.example')}`)), 'the hashes kept with the checked marker');
    // A day later the list has the site; the hourly job downloads it, finds the copies and checks them.
    t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
    const out = await t.svc.syncFeeds();
    assert.equal(out.feeds.find(f => f.id === 'phishingarmy').added, 1, 'the count only, not the entries');
    assert.deepEqual([out.recheck.found, out.rechecked.moved], [3, 3]);
    for (const [i, u] of users.entries()) {
        const r = await t.store.getRecord(`${u}|m${i}`);
        assert.equal(r.state, 'moved');
        assert.equal(r.recheck.outcome, 'moved');
        assert.equal(r.recheck.before, 'none');
        assert.equal(r.recheck.list, E.PHISH_FEEDS.find(f => f.id === 'phishingarmy').name);
        assert.equal(r.recheck.site, 'fresh-phish.example');
        assert.equal(r.recheck.opened, i === 0);
        assert.equal(r.arrival.action, 'none');
        assert.ok(r.receivedAt < r.recheck.at);
        assert.match(r.why, /^found on a re-check \(Phishing Army.* listed fresh-phish\.example after it was delivered\)/);
        assert.ok(t.boxes.get(`${u}|m${i}`).labels.has('SPAM') && !t.boxes.get(`${u}|m${i}`).labels.has('INBOX'));
    }
    const alert = (await t.store.listEvents(0)).find(e => e.kind === 'recheck' && e.alert);
    assert.ok(alert, 'an alert, emailed');
    assert.match(alert.text, /3 emails delivered earlier are now found to be phishing \(Phishing Army.* listed fresh-phish\.example\).*3 moved to Spam.*1 had been opened.*Mail → Found later/);
    assert.deepEqual(await t.store.getState('recheckQueue'), []);
    // Done once: the next run finds nothing more to do.
    t.clock.add(HOUR);
    const again = await t.svc.syncFeeds();
    assert.ok(!again.rechecked);
});

test('monitor mode: recorded as "would move", left in the Inbox; an email no longer in the Inbox isn\'t moved; mail older than RECHECK_DAYS isn\'t looked for', async () => {
    const t = setup({ mode: 'monitor' });
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.store.setState('installedAt', t.clock.get() - 30 * DAY);
    await t.deliver(`old@${ORG}`, 'o1', lure(`old@${ORG}`, 9));
    t.clock.add(8 * DAY);
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.deliver(`ana@${ORG}`, 'm1', lure(`ana@${ORG}`, 1));
    await t.deliver(`ben@${ORG}`, 'm2', lure(`ben@${ORG}`, 2));
    t.boxes.get(`ben@${ORG}|m2`).labels.delete('INBOX');          // ben archived it
    t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
    const out = await t.svc.syncFeeds();
    assert.equal(out.recheck.found, 2, 'the 9-day-old email isn\'t looked for');
    const a = await t.store.getRecord(`ana@${ORG}|m1`), b = await t.store.getRecord(`ben@${ORG}|m2`);
    assert.deepEqual([a.action, a.state, a.recheck.outcome], ['would-move', 'inbox', 'would-move']);
    assert.deepEqual([b.action, b.state, b.recheck.outcome, b.recheck.where], ['flag', 'inbox', 'not-in-inbox', 'archived']);
    assert.match(b.why, /already left the Inbox \(archived by its reader\)/);
    assert.equal(t.gmail.modified.filter(m => m.add.includes('SPAM')).length, 0);
    assert.equal(await t.store.getRecord(`old@${ORG}|o1`), null);
});

test('off (RECHECK=false): no hashes kept, nothing re-checked', async () => {
    const t = setup({ recheck: false });
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.deliver(`ana@${ORG}`, 'm1', lure(`ana@${ORG}`, 1));
    assert.equal(t.store.seenIds.get(`ana@${ORG}|m1`).ix, undefined);
    t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
    const out = await t.svc.syncFeeds();
    assert.ok(!out.recheck && !out.rechecked);
});

test('an admin\'s decision stands: a released email or one marked a false alarm isn\'t moved by a re-check', async () => {
    const t = setup();
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.deliver(`ana@${ORG}`, 'm1', lure(`ana@${ORG}`, 1));
    // (made so: a record of the email, marked a false alarm by an admin)
    const rec = { key: `ana@${ORG}|m1`, user: `ana@${ORG}`, messageId: 'm1', processedAt: t.clock.get(), receivedAt: t.clock.get(), action: 'flag', state: 'inbox', falseAlarm: true, sender: { address: 'notices@payroll-center.example', domain: 'payroll-center.example' }, signals: [] };
    await t.store.saveRecord(rec);
    t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
    await t.svc.syncFeeds();
    assert.equal((await t.store.getRecord(rec.key)).state, 'inbox');
    assert.equal(t.gmail.modified.length, 0);
});

test('0.6.59: reviewed mail is never judged again: marked safe, phishing or spam, Not sure, or promotional mail an admin kept', async () => {
    const t = setup();
    const base = { processedAt: t.clock.get(), receivedAt: t.clock.get(), state: 'inbox', sender: { address: 'notices@payroll-center.example', domain: 'payroll-center.example' }, signals: [] };
    const cases = [
        { action: 'flag', falseAlarm: true, markedBy: `it@${ORG}` },
        { action: 'flag', falseAlarm: false, markedBy: `it@${ORG}` },
        { action: 'flag', falseAlarm: false, spam: true, markedBy: `it@${ORG}` },
        { action: 'flag', falseAlarm: null, unclear: true },
        { action: 'promo', falseAlarm: null, promoKept: { by: `it@${ORG}`, at: t.clock.get() } },
        { action: 'flag', falseAlarm: null, userReported: { at: t.clock.get() } }   // (0.6.67) its reader reported it
    ];
    for (const [i, c] of cases.entries()) {
        const id = `r${i}`;
        await t.deliver(`ana@${ORG}`, id, lure(`ana@${ORG}`, 1));
        await t.store.saveRecord(Object.assign({ key: `ana@${ORG}|${id}`, user: `ana@${ORG}`, messageId: id }, base, c));
        const out = await t.svc.recheckMessage({ user: `ana@${ORG}`, id, source: 'update', version: 'test' });
        assert.equal(out.outcome, 'skipped', JSON.stringify(c));
    }
    assert.equal(t.gmail.modified.length, 0);
});

test('Link clicks (off by default): Gmail\'s logs say who opened it and who clicked a link; a click is an alert', async () => {
    const t = setup();
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.store.setState('installedAt', t.clock.get() - 30 * DAY);
    await t.deliver(`ana@${ORG}`, 'm1', lure(`ana@${ORG}`, 1), { opened: true });
    await t.deliver(`ben@${ORG}`, 'm2', lure(`ben@${ORG}`, 2));
    const at = new Date(t.clock.get() + 20 * 60 * 1000).toISOString();
    const ev = (type, id) => ({ type, ev: { id: { time: at }, events: [{ name: 'delivery', parameters: [{ name: 'event_info', messageValue: { parameter: [{ name: 'mail_event_type', intValue: String(type) }] } }, { name: 'message', messageValue: { parameter: [{ name: 'rfc2822_message_id', value: id }] } }] }] } });
    t.gmail.logs[`ana@${ORG}`] = [ev(7, '<st1@payroll-center.example>'), ev(15, '<st1@payroll-center.example>'), ev(15, '<other@elsewhere.example>')];
    t.gmail.logs[`ben@${ORG}`] = [ev(15, '<other@elsewhere.example>')];
    assert.deepEqual(await t.svc.clickLogs(), { on: false, admin: `it@${ORG}` }, '(0.6.67) the admin shown is DIRECTORY_ADMIN, never stored');
    t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
    let out = await t.svc.syncFeeds();
    assert.ok(!out.clicks, 'off: Gmail\'s logs not read');
    assert.equal(t.gmail.events.length, 0);
    await t.svc.setClickLogs(true, `it@${ORG}`);
    assert.ok((await t.store.listEvents(0)).some(e => e.admin && /turned on Link clicks \(Gmail's logs read as it@maple-schools\.example, DIRECTORY_ADMIN\)/.test(e.text)), '(0.6.62) read as DIRECTORY_ADMIN');
    t.clock.add(HOUR);
    out = await t.svc.syncFeeds();
    assert.deepEqual([out.clicks.checked, out.clicks.clicked], [2, 1]);
    assert.ok(t.gmail.events.every(e => e.admin === `it@${ORG}` && /^event_info\.mail_event_type==(15|16|7)$/.test(e.filters)));
    const a = (await t.store.getRecord(`ana@${ORG}|m1`)).recheck.clicks, b = (await t.store.getRecord(`ben@${ORG}|m2`)).recheck.clicks;
    assert.deepEqual([a.clicked, a.opened, a.clickedAt, a.named], [true, true, Date.parse(at), true]);
    assert.deepEqual([b.clicked, b.opened, b.named], [false, false, false], 'another email\'s click isn\'t this one\'s');
    const alert = (await t.store.listEvents(0)).find(e => e.kind === 'recheck-click');
    assert.ok(alert && alert.alert);
    assert.match(alert.text, /ana@maple-schools\.example \(an email from notices@payroll-center\.example, at .* UTC\).*resetting it/);
    // Looked at again later (Google's logs can be late), not every hour; never again once a click is found.
    const n = t.gmail.events.length;
    t.clock.add(HOUR); await t.svc.syncFeeds();
    assert.equal(t.gmail.events.length, n, 'within 3 hours: not again');
    t.clock.add(3 * HOUR); await t.svc.syncFeeds();
    assert.deepEqual(t.gmail.events.slice(n).map(e => e.mailbox), [`ben@${ORG}`, `ben@${ORG}`, `ben@${ORG}`]);
    // The test: the admin's own log for the last day.
    t.gmail.logs[`it@${ORG}`] = [ev(7, '<x1@elsewhere.example>')];
    const tested = await t.svc.testClickLogs(`it@${ORG}`);
    assert.deepEqual([tested.ok, tested.events, tested.named], [true, 1, 1]);
    // (0.6.62) Without DIRECTORY_ADMIN: refused, said plainly.
    const none = setup({ env: { DIRECTORY_ADMIN: '' } });
    assert.match((await none.svc.setClickLogs(true, `it@${ORG}`)).error, /DIRECTORY_ADMIN isn't set/);
});

test('suspicious mail is checked again an hour and a day after it arrived', async () => {
    const t = setup();
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    const rec = { key: `ana@${ORG}|m1`, user: `ana@${ORG}`, messageId: 'm1', processedAt: t.clock.get(), receivedAt: t.clock.get(), action: 'flag', state: 'inbox', falseAlarm: null, sender: { address: 'notices@payroll-center.example', domain: 'payroll-center.example' }, signals: [], score: 3 };
    t.boxes.set(rec.key, { raw: lure(rec.user, 1), labels: new Set(['INBOX']), at: t.clock.get() });
    await t.store.saveRecord(rec);
    t.clock.add(30 * 60 * 1000); await t.svc.syncFeeds();
    assert.equal((await t.store.getRecord(rec.key)).laterChecks, undefined, 'not yet an hour old');
    t.clock.add(HOUR); await t.svc.syncFeeds();
    assert.equal((await t.store.getRecord(rec.key)).laterChecks, 1, 'checked again: nothing new');
    t.clock.add(HOUR); await t.svc.syncFeeds();
    assert.equal((await t.store.getRecord(rec.key)).laterChecks, 1, 'not every hour');
    // By the next day the site is on a list (in this instance's copy): the second look moves it.
    t.listed.add('fresh-phish.example');
    await t.feeds.sync({ force: true });
    await t.store.setState('recheckQueue', []);
    t.clock.add(22 * HOUR); await t.svc.syncFeeds();
    const r = await t.store.getRecord(rec.key);
    assert.deepEqual([r.state, r.recheck.outcome, r.recheck.source, r.recheck.round, r.laterChecks], ['moved', 'moved', 'later', 2, 2]);
    assert.match(r.why, /checked again a day after it arrived/);
});

test('0.5.39: Link clicks\' Test explains Google\'s refusal: the Reports privilege missing, or the scope', async () => {
    const t = setup({ env: { DIRECTORY_ADMIN: `spruce-directory@${ORG}` } });
    const { GoogleApiError } = require('../src/gmail/client');
    t.gmail.gmailEvents = async () => { throw new GoogleApiError(401, '{ "error": { "code": 401, "message": "Access denied. You are not authorized to read activity records." } }', `GET /spruce-directory%40${ORG}/applications/gmail`); };
    let r = await t.svc.testClickLogs(`it@${ORG}`);
    assert.equal(r.ok, false);
    assert.match(r.why, /spruce-directory@maple-schools\.example isn't allowed to read Google's activity reports: its admin role doesn't have the Reports privilege/);
    assert.match(r.fix, /Admin roles → the role .* \(the directory admin's is "SPRUCE group reader"\) → Privileges → Admin console privileges → tick Reports/);
    assert.equal((await t.store.getState('clickLogsTest')).why, r.why);
    t.gmail.gmailEvents = async () => { throw new Error(`token for spruce-directory@${ORG}: HTTP 401 {"error":"unauthorized_client"} (is domain-wide delegation set up for https://www.googleapis.com/auth/admin.reports.audit.readonly?)`); };
    r = await t.svc.testClickLogs(`it@${ORG}`);
    assert.match(r.why, /scope admin\.reports\.audit\.readonly isn't on its domain-wide delegation entry/);
    assert.match(r.fix, /Manage Domain Wide Delegation .* add https:\/\/www\.googleapis\.com\/auth\/admin\.reports\.audit\.readonly/);
    // The hourly look says the same in its alert.
    await t.svc.setClickLogs(true, `it@${ORG}`);
    await t.store.saveRecord({ key: `ana@${ORG}|m1`, user: `ana@${ORG}`, messageId: 'm1', rfc822MessageId: 'x@y.example', processedAt: t.clock.get(), receivedAt: t.clock.get(), action: 'move', state: 'moved', sender: { address: 'a@b.example' }, recheck: { at: t.clock.get(), outcome: 'moved' } });
    t.gmail.gmailEvents = async () => { throw new GoogleApiError(401, 'Access denied. You are not authorized to read activity records.', 'GET /x'); };
    await t.svc.followClicks();
    const alert = (await t.store.listEvents(0)).find(e => e.kind === 'click-logs');
    assert.match(alert.text, /isn't allowed to read Google's activity reports.*tick Reports/);
});

// --- 0.5.51: the sender's and Reply-To domains; look-alikes; updates that change the checks ---------------

test('0.5.51: the hashes also hold the sender\'s domain and its Reply-To domains (with the domains above), never a personal mailbox provider\'s or our own', () => {
    const ix = R.indexOf(E, { urls: [], sender: 'payroll@mail.maple-schoo1s.example', replyTo: ['desk@reply-desk.example'], orgDomains: [ORG] });
    const has = (v) => ix.includes(`d${R.hashOf(v)}`);
    assert.ok(has('mail.maple-schoo1s.example') && has('maple-schoo1s.example') && has('reply-desk.example'));
    const personal = R.indexOf(E, { sender: 'someone@gmail.com', replyTo: [`x@${ORG}`], orgDomains: [ORG] });
    assert.deepEqual(personal, [`s${R.hashOf(E.normalizeSenderEntry('someone@gmail.com'))}`], 'only the address');
    // A list's or a look-alike's domain finds them by the same hash.
    assert.deepEqual(R.entryHashes(E, 'domain', 'maple-schoo1s.example'), [`d${R.hashOf('maple-schoo1s.example')}`]);
    // The words for each reason.
    assert.equal(R.foundWords({ source: 'lookalike', list: 'marked', site: 'maple-schoo1s.example' }), 'an admin marked maple-schoo1s.example a threat after it was delivered');
    assert.equal(R.foundWords({ source: 'lookalike', list: 'found', site: 'maple-schoo1s.example' }), 'the look-alike watch found maple-schoo1s.example imitating your domain after it was delivered');
    assert.equal(R.foundWords({ source: 'update', version: '0.5.51' }, { delivered: false }), 'version 0.5.51 changed how email is checked');
    const A = require('../src/dashboard/aggregate');
    assert.equal(A.recheckReason({ source: 'update', version: '0.5.51' }), 'Version 0.5.51 changed how email is checked');
    assert.equal(A.recheckReason({ source: 'lookalike', list: 'marked', site: 'x.example' }), 'An admin marked x.example a threat');
});

// The level this version runs (package.json): the tests raise it by one to stand for an update that changes the checks.
const LEVEL = require('../src/checks-level').checksLevel();

test('0.5.51: an update that changes the checks (checksLevel raised) re-checks the mail of the last 24 hours still in the Inbox, newest first, once; one that doesn\'t, nothing', async () => {
    const t = setup();
    const VERSION = require('../package.json').version;
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.store.setState('installedAt', t.clock.get() - 30 * DAY);
    // The first run of a version with checks levels: the level is recorded, nothing is checked again.
    let out = await t.svc.syncFeeds();
    assert.equal((await t.store.getState('checksLevel')).level, LEVEL);
    assert.ok(!out.checksUpdate && !(await t.store.getState('updateRecheck')));
    await t.deliver(`old@${ORG}`, 'o1', lure(`old@${ORG}`, 9));
    t.clock.add(30 * HOUR);
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.deliver(`ana@${ORG}`, 'm1', lure(`ana@${ORG}`, 1), { opened: true });
    t.clock.add(5 * 60 * 1000);
    await t.deliver(`ben@${ORG}`, 'm2', lure(`ben@${ORG}`, 2));
    t.boxes.get(`ben@${ORG}|m2`).labels.delete('INBOX');          // ben archived it
    // (This instance's checks now catch the newsletter: its list copy has the site, without a list's re-check.)
    t.listed.add('fresh-phish.example');
    await t.feeds.sync({ force: true });
    await t.store.setState('recheckQueue', []);
    // A version that changes nothing in the checks (the same level): nothing is checked again.
    t.clock.add(HOUR);
    out = await t.svc.syncFeeds();
    assert.ok(!out.checksUpdate && !out.rechecked);
    assert.equal(await t.store.getRecord(`ana@${ORG}|m1`), null);
    // A version that changes them: the two emails of the last 24 hours, not the one from 31 hours ago.
    t.svc.checksLevel = () => LEVEL + 1;
    t.clock.add(HOUR);
    out = await t.svc.syncFeeds();
    assert.equal(out.checksUpdate.queued, 2);
    assert.equal(out.rechecked.checked, 2);
    const a = await t.store.getRecord(`ana@${ORG}|m1`), b = await t.store.getRecord(`ben@${ORG}|m2`);
    assert.deepEqual([a.state, a.recheck.source, a.recheck.version, a.recheck.outcome, a.recheck.opened], ['moved', 'update', VERSION, 'moved', true]);
    assert.match(a.why, new RegExp(`^found on a re-check \\(version ${VERSION.replace(/\./g, '\\.')} changed how email is checked after it was delivered\\)`));
    assert.deepEqual([b.recheck.outcome, b.recheck.where], ['not-in-inbox', 'archived']);
    assert.equal(await t.store.getRecord(`old@${ORG}|o1`), null, 'older than RECHECK_AFTER_UPDATE_HOURS');
    const events = await t.store.listEvents(0);
    assert.ok(events.some(e => e.kind === 'recheck' && new RegExp(`Version ${VERSION.replace(/\./g, '\\.')} changes how email is checked: the mail delivered in the last 24 hours`).test(e.text)));
    assert.ok(events.some(e => e.alert && /changed how email is checked/.test(e.text)), 'the alert says why');
    assert.ok((await t.store.getState('updateRecheck')).doneAt);
    // Once: the next run checks nothing again; nor does a version that goes back (rolled back).
    t.clock.add(HOUR);
    out = await t.svc.syncFeeds();
    assert.ok(!out.rechecked && (!out.checksUpdate || out.checksUpdate.queued === 0));
    t.svc.checksLevel = () => LEVEL;
    t.clock.add(HOUR);
    out = await t.svc.syncFeeds();
    assert.ok(!out.rechecked);
});

test('0.5.51: RECHECK_AFTER_UPDATE_HOURS=0, or re-checking off: the update is noted, nothing is checked again', async () => {
    for (const env of [{ RECHECK_AFTER_UPDATE_HOURS: '0' }, { RECHECK: 'false' }]) {
        const t = setup({ recheck: env.RECHECK !== 'false', env: env.RECHECK_AFTER_UPDATE_HOURS ? env : {} });
        await t.feeds.sync();
        await t.store.setState('feedsAttemptedAt', t.clock.get());
        await t.svc.syncFeeds();
        await t.deliver(`ana@${ORG}`, 'm1', lure(`ana@${ORG}`, 1));
        t.svc.checksLevel = () => LEVEL + 1;
        t.clock.add(HOUR);
        const out = await t.svc.syncFeeds();
        assert.ok(!out.rechecked && !(await t.store.getState('updateRecheck')));
        assert.ok((await t.store.listEvents(0)).some(e => /changes how email is checked; delivered mail isn't checked again/.test(e.text)));
    }
});

test('0.5.51: the sweep after an update takes copies that arrived in the same millisecond, across runs, and stops at RECHECK_AFTER_UPDATE_MAX', async () => {
    const t = setup({ env: { RECHECK_AFTER_UPDATE_MAX: '8' } });
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.svc.syncFeeds();
    const now = t.clock.get();
    for (let i = 0; i < 7; i++) t.store.seenIds.set(`u${i}@${ORG}|x${i}`, { at: now, state: 'done', ix: ['d0'], rx: now - HOUR });
    for (let i = 7; i < 10; i++) t.store.seenIds.set(`u${i}@${ORG}|x${i}`, { at: now, state: 'done', ix: ['d0'], rx: now - 2 * HOUR });
    t.svc.checksLevel = () => LEVEL + 1;
    t.svc.runRechecks = async () => null;                 // (only the queueing here)
    // Room for 3 at a time (the queue nearly full).
    await t.store.setState('recheckQueue', Array.from({ length: 2997 }, (_, i) => ({ user: `q${i}@${ORG}`, id: `q${i}` })));
    const taken = new Set();
    for (let run = 0; run < 5; run++) {
        t.clock.add(HOUR);
        await t.svc.syncFeeds();
        const q = await t.store.getState('recheckQueue');
        for (const it of q.filter(x => x.source === 'update')) taken.add(`${it.user}|${it.id}`);
        await t.store.setState('recheckQueue', q.filter(x => x.source !== 'update'));
    }
    const sw = await t.store.getState('updateRecheck');
    assert.equal(taken.size, 8, 'each copy once, up to the maximum');
    assert.equal(sw.queued, 8);
    assert.ok(sw.doneAt);
    for (let i = 0; i < 7; i++) assert.ok(taken.has(`u${i}@${ORG}|x${i}`), 'the newest first, all 7 of the same millisecond');
});

test('0.5.51: an admin marks a look-alike a threat: the delivered mail from it is checked again', async () => {
    const t = setup();
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    await t.store.setState('installedAt', t.clock.get() - 30 * DAY);
    const LOOK = 'maple-schoo1s.example';
    await t.store.setState('lookalikeWatch', { found: { [LOOK]: { domain: LOOK, first: t.clock.get() - 40 * DAY, last: t.clock.get(), mx: true, web: false, status: 'harmless', gone: null } } });
    // (marked harmless at first: no sign on arrival)
    const raw = (to) => Buffer.from([`From: Payroll Office <payroll@${LOOK}>`, `To: ${to}`, 'Subject: Direct deposit form', `Message-ID: <dd1@${LOOK}>`,
        `Authentication-Results: mx.google.com; dkim=pass header.i=@${LOOK}; spf=pass; dmarc=pass header.from=${LOOK}`,
        'Content-Type: text/plain; charset=utf-8', '', 'Hello, please see the attached schedule for the holiday pay dates. Payroll Office'].join('\r\n'));
    await t.deliver(`ana@${ORG}`, 'm1', raw(`ana@${ORG}`));
    const before = await t.store.getRecord(`ana@${ORG}|m1`);
    assert.ok((t.store.seenIds.get(`ana@${ORG}|m1`).ix || []).includes(`d${R.hashOf(LOOK)}`), 'its sender\'s domain is in its hashes');
    t.clock.add(2 * HOUR);
    const marked = await t.svc.markLookalike(LOOK, 'threat', `it@${ORG}`);
    assert.equal(marked.recheck.found, 1);
    const r = await t.svc.runRechecks({ budgetMs: 20000 });
    assert.equal(r.checked, 1);
    const rec = await t.store.getRecord(`ana@${ORG}|m1`);
    assert.ok(rec && rec.recheck, 'checked again');
    assert.deepEqual([rec.recheck.source, rec.recheck.list, rec.recheck.site], ['lookalike', 'marked', LOOK]);
    assert.ok(RECHECK_WORSE(before, rec), `a stronger verdict than on arrival (${before ? before.action : 'none'} → ${rec.action})`);
    assert.match(rec.why, /an admin marked maple-schoo1s\.example a threat after it was delivered/);
    // Marking it a threat again changes nothing: nothing more is looked for.
    assert.equal((await t.svc.markLookalike(LOOK, 'threat', `it@${ORG}`)).recheck, null);
});
const RECHECK_WORSE = (a, b) => ({ none: 0, flag: 1, 'would-move': 2, move: 3 })[b.action] > ({ none: 0, flag: 1, 'would-move': 2, move: 3 })[a ? a.action : 'none'];

test('0.6.70: the queue stays well under one Firestore document; Today sees how far the re-checks got, in emails and mailboxes', async () => {
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}`, MODE: 'monitor', RECHECK: 'true' }), store: new MemoryStore(),
        gmail: { labelId: async () => 'L', modify: async () => ({}), labels: async () => ['INBOX'] }, log: silent });
    // A long site is cut short; the queue stops taking entries before 700 KB.
    const long = `https://${'x'.repeat(300)}.example/`;
    assert.equal(await svc.queueRechecks([{ user: `a@${ORG}`, id: 'm1', source: 'lists', site: long, list: 'Phishing Army' }]), 1);
    assert.equal((await svc.store.getState('recheckQueue'))[0].site.length, 100);
    // (3,000 entries with short sites fit; entries with other long fields are stopped by the size)
    const many = Array.from({ length: 2999 }, (_, i) => ({ user: `reader${i % 400}@${ORG}`, id: `n${i}`, source: 'lists', site: long, list: `Phishing Army ${'y'.repeat(200)}` }));
    await svc.queueRechecks(many);
    const q = await svc.store.getState('recheckQueue');
    assert.ok(JSON.stringify(q).length < 720 * 1024, `the queue is ${JSON.stringify(q).length} bytes`);
    assert.ok(q.length < 3000, 'stopped by its size, not its count');
    // Progress: two runs, then the queue is empty and the batch ends; a new batch counts again from 0.
    await svc.store.setState('recheckQueue', Array.from({ length: 60 }, (_, i) => ({ user: `reader${i % 4}@${ORG}`, id: `p${i}`, source: i < 40 ? 'update' : 'later' })));
    await svc.store.setState('updateRecheck', { version: '0.6.70', queued: 20, max: 5000, startedAt: 1, doneAt: null });
    let calls = 0;
    svc.recheckMessage = async (item) => { calls++; const n = calls; await new Promise(r => setTimeout(r, 30)); return { item, outcome: n === 3 ? 'would-move' : 'unchanged' }; };
    let st = await svc.recheckStatus();
    assert.equal(st.queued, 60); assert.equal(st.queuedMailboxes, 4); assert.deepEqual(st.bySource, { update: 40, later: 20 });
    assert.equal(st.sweep.version, '0.6.70'); assert.equal(st.progress, null);
    // (0.6.73) RECHECK_PARALLEL at a time (24 since 0.6.82), each slot taking the next email as soon as its own is done, none
    // started after the budget: 30 ms each and 40 ms to spend leaves some of the 60 for the next run.
    await svc.runRechecks({ budgetMs: 40 });
    st = await svc.recheckStatus();
    assert.ok(st.progress.checked >= 24 && st.queued === 60 - st.progress.checked && !st.progress.endedAt, 'under way');
    assert.equal(st.progress.lastRun.checked, st.progress.checked);
    assert.ok(st.progress.lastRun.ms >= 30 && st.progress.lastRun.slowestMs >= 25, 'the run is timed');
    assert.equal(st.progress.perHour, st.progress.checked, 'the last hour\'s runs together');
    assert.equal(st.progress.wouldMove, 1);
    await svc.runRechecks({ budgetMs: 60 * 1000 });
    st = await svc.recheckStatus();
    assert.equal(st.progress.perHour, 60, 'both runs of the hour');
    assert.equal(st.queued, 0); assert.equal(st.progress.checked, 60); assert.equal(st.progress.mailboxes, 4); assert.ok(st.progress.endedAt, 'finished');
    assert.ok(!JSON.stringify(await svc.store.getState('recheckProgress')).includes(ORG), 'no mailbox kept readable');
    await svc.store.setState('recheckQueue', [{ user: `a@${ORG}`, id: 'z1', source: 'lists' }]);
    await svc.runRechecks({ budgetMs: 60 * 1000 });
    st = await svc.recheckStatus();
    assert.equal(st.progress.checked, 1, 'a new batch starts a new count');
});

test('0.6.92: a re-check never puts an answered email back in Review: a copy found later gets the answer another copy was given', async () => {
    const t = setup({ mode: 'monitor' });
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    const users = [`ana@${ORG}`, `ben@${ORG}`, `cy@${ORG}`];
    for (const [i, u] of users.entries()) await t.deliver(u, `m${i}`, lure(u, i));
    t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
    await t.feeds.sync();   // (the lists' new download; the hourly job would also queue the re-checks)
    // Ana's copy is found first and answered Phishing by an admin in Review.
    const first = await t.svc.recheckMessage({ user: users[0], id: 'm0', source: 'lists', site: 'fresh-phish.example', list: 'Phishing Army' });
    assert.equal(first.outcome, 'would-move');
    const a = await t.store.getRecord(`${users[0]}|m0`);
    assert.ok(a.fingerprint, 'a re-checked record keeps the email\'s fingerprint');
    await t.svc.mark(a.key, false, `it@${ORG}`);
    // Ben's copy, found after the answer: answered the same way, never waiting in Review.
    const second = await t.svc.recheckMessage({ user: users[1], id: 'm1', source: 'lists', site: 'fresh-phish.example', list: 'Phishing Army' });
    assert.equal(second.outcome, 'would-move');
    const b = await t.store.getRecord(`${users[1]}|m1`);
    assert.deepEqual([b.markedBy, b.falseAlarm, !!b.spam, b.answeredFrom], [`it@${ORG}`, false, false, 'another copy']);
    assert.match(b.why, /answered this email Phishing on another copy/);
    const RQ = require('../src/review-queues');
    assert.equal(RQ.baseQueueOf(b, { cfg: t.cfg }), null, 'not in Review');
    assert.equal(RQ.baseQueueOf(await t.store.getRecord(`${users[0]}|m0`), { cfg: t.cfg }), null);
});

test('0.6.92: a Spam answer on another copy is given too; the earlier answers the lookup finds', async () => {
    const t = setup({ mode: 'monitor' });
    await t.feeds.sync();
    await t.store.setState('feedsAttemptedAt', t.clock.get());
    for (const u of [`ana@${ORG}`, `ben@${ORG}`]) await t.deliver(u, 'm', lure(u, 1));
    t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
    await t.feeds.sync();
    await t.svc.recheckMessage({ user: `ana@${ORG}`, id: 'm', source: 'lists', site: 'fresh-phish.example', list: 'Phishing Army' });
    const a = await t.store.getRecord(`ana@${ORG}|m`);
    await t.svc.mark(a.key, false, `it@${ORG}`, { spam: true });
    await t.svc.recheckMessage({ user: `ben@${ORG}`, id: 'm', source: 'lists', site: 'fresh-phish.example', list: 'Phishing Army' });
    const b = await t.store.getRecord(`ben@${ORG}|m`);
    assert.deepEqual([b.markedBy, b.falseAlarm, b.spam, b.trigger], [`it@${ORG}`, false, true, 'spam']);
    // The lookup itself: another copy marked safe; the campaign confirmed or released; nothing.
    t.svc._answeredCopies = null;
    await t.store.updateRecord(a.key, { falseAlarm: true, spam: false });
    assert.deepEqual(await t.svc.earlierAnswerOf(a.fingerprint, a.campaign, { verified: true }), { safe: true, spam: false, by: `it@${ORG}` });
    // (0.6.108) A Not phishing answer counts for a copy only when Gmail confirmed its sender, and nothing strong says otherwise.
    assert.equal(await t.svc.earlierAnswerOf(a.fingerprint, a.campaign), null, 'a copy whose sender Gmail didn\'t confirm');
    assert.equal(await t.svc.earlierAnswerOf(a.fingerprint, a.campaign, { verified: true, result: { strong: true, links: [] } }), null, 'strong evidence');
    assert.equal(await t.svc.earlierAnswerOf('another-email', a.campaign), null, 'another email of the campaign: no answer');
    await t.store.setCampaign(a.campaign, { decision: 'confirmed', decidedBy: `lee@${ORG}` });
    assert.deepEqual(await t.svc.earlierAnswerOf('another-email', a.campaign), { safe: false, spam: false, by: `lee@${ORG}` });
    await t.store.setCampaign(a.campaign, { decision: 'released', decidedBy: `lee@${ORG}` });
    assert.equal((await t.svc.earlierAnswerOf('another-email', a.campaign)).safe, true);
});

test('0.6.92: once after the update, re-checked copies already waiting whose email was answered Phishing elsewhere get that answer', async () => {
    const t = setup({ mode: 'monitor' });
    const base = { processedAt: t.clock.get(), receivedAt: t.clock.get(), state: 'inbox', campaign: 'c-pay', sender: { address: 'notices@payroll-center.example', domain: 'payroll-center.example' }, signals: [] };
    await t.store.saveRecord(Object.assign({ key: `ana@${ORG}|a`, user: `ana@${ORG}`, messageId: 'a', action: 'would-move', fingerprint: 'fp1', falseAlarm: false, markedBy: `it@${ORG}` }, base));
    // Recorded by a re-check before 0.6.92: unanswered, waiting in Review (one without a fingerprint, as those were).
    await t.store.saveRecord(Object.assign({ key: `ben@${ORG}|b`, user: `ben@${ORG}`, messageId: 'b', action: 'would-move', recheck: { at: t.clock.get(), outcome: 'would-move' } }, base));
    await t.store.saveRecord(Object.assign({ key: `cy@${ORG}|c`, user: `cy@${ORG}`, messageId: 'c', action: 'flag', fingerprint: 'fp2', recheck: { at: t.clock.get(), outcome: 'flag' } }, base));
    const out = await t.svc.answerRecheckedCopies();
    assert.deepEqual(out, { answered: 1 });
    const b = await t.store.getRecord(`ben@${ORG}|b`);
    assert.deepEqual([b.markedBy, b.falseAlarm, b.answeredFrom], [`it@${ORG}`, false, 'another copy']);
    assert.equal((await t.store.getRecord(`cy@${ORG}|c`)).markedBy, null, 'another email (fingerprint) of the campaign: left for the admins');
    assert.equal(await t.svc.answerRecheckedCopies(), null, 'once');
});

test('0.6.95: how far back an update\'s re-check goes is a Policy setting; a new update drops an older one\'s emails outside its window; an admin stops it', async () => {
    const t = setup();
    await assert.rejects(t.svc.setPolicy('recheckAfterUpdateHours', 30, `it@${ORG}`), /0 \(off\), 6, 12, 24, 48 or 72 hours/);
    await t.svc.setPolicy('recheckAfterUpdateHours', 6, `it@${ORG}`);
    await t.svc.refreshPolicy({ force: true });
    assert.equal(t.svc.cfg.recheckAfterUpdateHours, 6);
    // An earlier update's emails still waiting, one older than 6 hours; a list's re-check too.
    const now = t.clock.get();
    await t.store.setState('recheckQueue', [
        { user: `ana@${ORG}`, id: 'old', receivedAt: now - 20 * HOUR, source: 'update', version: 'a' },
        { user: `ana@${ORG}`, id: 'new', receivedAt: now - 2 * HOUR, source: 'update', version: 'a' },
        { user: `ben@${ORG}`, id: 'l1', receivedAt: now - 20 * HOUR, source: 'lists' }]);
    await t.store.setState('checksLevel', { level: 1, version: 'a', at: now - DAY });
    t.svc.checksLevel = () => 2;
    await t.svc.checksUpdate();
    const ids = ((await t.store.getState('recheckQueue')) || []).map(x => x.id);
    assert.ok(!ids.includes('old') && ids.includes('l1'), JSON.stringify(ids));
    // Stopped by an admin: the update's emails dropped, the list's kept, nothing more added.
    const out = await t.svc.stopUpdateRecheck(`it@${ORG}`);
    assert.ok(out.ok);
    assert.deepEqual(((await t.store.getState('recheckQueue')) || []).map(x => x.id), ['l1']);
    assert.ok((await t.store.getState('updateRecheck')).doneAt);
    assert.equal(await t.svc.checksUpdate(), null, 'no more added');
});

test('0.6.100: stopped with nothing else waiting, the batch under way ends (Today stops saying "Re-checking"); one left open before is ended too', async () => {
    const t = setup();
    const now = t.clock.get();
    await t.store.setState('recheckQueue', [{ user: `ana@${ORG}`, id: 'u1', receivedAt: now - HOUR, source: 'update', version: 'a' }]);
    await t.store.setState('updateRecheck', { version: 'a', queued: 1, max: 10, startedAt: now - HOUR });
    await t.store.setState('recheckProgress', { startedAt: now - HOUR, checked: 5, moved: 0, wouldMove: 0, suspicious: 0, notInInbox: 0, errors: 0, mailboxes: [], endedAt: null });
    assert.equal((await t.svc.recheckStatus()).progress.endedAt, null, 'under way');
    await t.svc.stopUpdateRecheck(`it@${ORG}`);
    const st = await t.svc.recheckStatus();
    assert.deepEqual([st.queued, !!st.progress.endedAt, st.progress.stoppedBy], [0, true, `it@${ORG}`]);
    // Stopped under 0.6.95 to 0.6.99: the queue empty, the batch still open. Shown as ended, and the next run ends it.
    await t.store.setState('recheckProgress', { startedAt: now - HOUR, checked: 5, mailboxes: [], endedAt: null, lastRun: { at: now - 30 * 60 * 1000, checked: 5 } });
    const old = await t.svc.recheckStatus();
    assert.deepEqual([!!old.progress.endedAt, old.progress.stoppedBy], [true, `it@${ORG}`]);
    assert.equal(await t.svc.runRechecks({ budgetMs: 1000 }), null);
    assert.ok((await t.store.getState('recheckProgress')).endedAt);
    // A list's re-check still waiting: the batch goes on.
    await t.store.setState('recheckQueue', [{ user: `ben@${ORG}`, id: 'l1', receivedAt: now, source: 'lists' }, { user: `ana@${ORG}`, id: 'u2', receivedAt: now, source: 'update', version: 'b' }]);
    await t.store.setState('recheckProgress', { startedAt: now, checked: 0, mailboxes: [], endedAt: null });
    await t.svc.stopUpdateRecheck(`it@${ORG}`);
    assert.equal((await t.svc.recheckStatus()).progress.endedAt, null);
});

test('0.6.128: would-move mail whose one-letter look-alike links a lookup couldn\'t answer for is checked again later; other would-move mail isn\'t', async () => {
    const t = setup({ mode: 'monitor' });
    const base = { processedAt: t.clock.get(), receivedAt: t.clock.get(), action: 'would-move', state: 'inbox', falseAlarm: null, sender: { address: 'notices@payroll-center.example', domain: 'payroll-center.example' }, signals: [], score: 6 };
    const pending = Object.assign({ key: `ana@${ORG}|p1`, user: `ana@${ORG}`, messageId: 'p1', checks: { typoUnvouched: 3 } }, base);
    const plain = Object.assign({ key: `ana@${ORG}|p2`, user: `ana@${ORG}`, messageId: 'p2', checks: {} }, base);
    for (const r of [pending, plain]) await t.store.saveRecord(r);
    t.clock.add(2 * HOUR);
    await t.svc.queueLaterChecks();
    const ids = ((await t.store.getState('recheckQueue')) || []).map(i => i.id);
    assert.deepEqual(ids, ['p1']);
});

test('0.6.133: a re-check that raises a suspicious email to "would move" (or moved) takes its Suspicious label off: one verdict in the mailbox', async () => {
    for (const mode of ['monitor', 'enforce']) {
        const t = setup({ mode, env: { SUSPICIOUS_LABEL: 'true', MONITOR_LABEL: 'SPRUCE/Would move' } });
        await t.feeds.sync();
        await t.store.setState('feedsAttemptedAt', t.clock.get());
        await t.store.setState('installedAt', t.clock.get() - 30 * DAY);
        await t.deliver(`ana@${ORG}`, 'm1', lure(`ana@${ORG}`, 1));
        // Suspicious on arrival, with the label (as the policy records it).
        await t.store.saveRecord({ key: `ana@${ORG}|m1`, user: `ana@${ORG}`, messageId: 'm1', processedAt: t.clock.get(), receivedAt: t.clock.get(), action: 'flag', state: 'inbox', suspiciousLabel: true,
            sender: { address: 'notices@payroll-center.example' }, score: 3, status: 'caution' });
        t.boxes.get(`ana@${ORG}|m1`).labels.add('L_SPRUCE/Suspicious');
        t.clock.add(21 * HOUR); t.listed.add('fresh-phish.example');
        await t.svc.syncFeeds();
        const r = await t.store.getRecord(`ana@${ORG}|m1`), labels = t.boxes.get(`ana@${ORG}|m1`).labels;
        assert.equal(r.action, mode === 'monitor' ? 'would-move' : 'move');
        assert.ok(!labels.has('L_SPRUCE/Suspicious'), `${mode}: the Suspicious label is taken off`);
        assert.ok(!r.suspiciousLabel, `${mode}: the record no longer says it has the label`);
        if (mode === 'monitor') assert.ok(labels.has('L_SPRUCE/Would move'), 'the "would move" label is its one verdict');
    }
});
