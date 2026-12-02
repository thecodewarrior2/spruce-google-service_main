'use strict';
// 0.6.111: Google Apps Script links; the "call this number" scam under other companies' names, through a payment service's
// note, or in a file; Classroom invitations from teachers the district doesn't know; link-protection wrappers left out of
// broad lists; and Follow short links (off by default). Every name, address, number (the fictional 555 ones) and email
// here is made up.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { callbackSigns, plainNumbers } = require('../src/engine/callback');
const N = require('../src/engine/notifications');
const { createFollower, privateAddress, checkedLookup } = require('../src/intel/follow');
const { createFeeds } = require('../src/intel/feeds');
const { createHttp } = require('../src/intel/http');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const E = spruce.load();
const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const mail = ({ from = 'Billing <billing@renewal-desk.example>', subject = 'Your receipt', body = '', html = false, dmarc = 'pass' } = {}) =>
    readMessage(Buffer.from([`From: ${from}`, `To: ${USER}`, `Subject: ${subject}`, 'Message-ID: <m1@renewal-desk.example>',
        `Authentication-Results: mx.google.com; dkim=${dmarc}; spf=${dmarc}; dmarc=${dmarc} header.from=${from.replace(/.*@|>.*/g, '')}`,
        `Content-Type: ${html ? 'text/html' : 'text/plain'}; charset=utf-8`, '', body].join('\r\n')));
const kinds = (r) => r.signals.map(s => [s.kind, s.weight]);

test('a link to a Google Apps Script web app: suspicious (3); the district\'s own Workspace scripts are not', async () => {
    const r = await analyze(await mail({ html: true, body: '<p>Please fill in the staff survey.</p><p><a href="https://script.google.com/macros/s/AKfycbxMadeUp123/exec">Open the survey</a></p>' }), { mailbox: USER, orgDomains: [ORG] });
    const s = r.signals.find(x => x.kind === 'apps-script-link');
    assert.ok(s && s.weight === 3, JSON.stringify(kinds(r)));
    assert.match(s.text, /Google Apps Script web app \(script\.google\.com\/macros\/…\): anyone with a Google account can publish one/);
    const own = await analyze(await mail({ html: true, body: `<p><a href="https://script.google.com/a/macros/${ORG}/s/AKfyOwn/exec">Bus sign-up</a></p>` }), { mailbox: USER, orgDomains: [ORG] });
    assert.ok(!own.signals.some(x => x.kind === 'apps-script-link'));
});

test('the callback scam: a bill under a company\'s name with a number to call, from a personal account, through a payment service\'s note, from another domain', () => {
    const at = (o) => callbackSigns(E, Object.assign({ subject: 'Your receipt', bodyText: '', senderAddress: 'billing@renewal-desk.example', verified: true }, o));
    // A personal account billing for PayPal (not one of the security companies the engine already knew).
    let s = at({ senderAddress: 'someone@gmail.com', bodyText: 'Your PayPal invoice INV-2207 total $499.99 was paid. Questions? Call +1 (808) 555-0142.' });
    assert.deepEqual(s.map(x => [x.kind, x.weight]), [['callback-bill-free-mail', 5]]);
    assert.match(s[0].text, /A bill for PayPal .* from a personal email account \(gmail\.com\)/);
    // A real payment service's invoice whose note says to call about a charge you didn't make.
    s = at({ senderAddress: 'service@paypal.com', bodyText: 'Fakewell Supplies sent you an invoice for $399.00. Note from seller: If you did not authorize this payment, call 1-808-555-0142 to cancel.' });
    assert.deepEqual(s.map(x => [x.kind, x.weight]), [['callback-pay-note', 5]]);
    // Another company's domain billing for Norton: 3 when Gmail confirmed the sender, 5 when it didn't.
    const norton = 'Your Norton 360 renewal of $299.99 was processed today. If you did not authorize this charge, call 808-555-0142.';
    assert.deepEqual(at({ bodyText: norton }).map(x => [x.kind, x.weight]), [['callback-bill-other', 3]]);
    assert.deepEqual(at({ bodyText: norton, verified: false }).map(x => [x.kind, x.weight]), [['callback-bill-other', 5]]);
    // The billing company's own domain: a PayPal receipt from PayPal with its support number is no scam.
    assert.deepEqual(at({ bodyText: 'Your PayPal receipt: payment of $25.00 sent. Questions? Call 1-808-555-0142.', senderAddress: 'service@paypal.com' }), [], 'PayPal\'s own domain');
    // A bank's fraud alert names the shop you paid, not a bill from it: nothing, from a bank the checks don't know too.
    assert.deepEqual(at({ bodyText: 'A purchase at Amazon of $59.99 was made with your card. Not you? Call 1-808-555-0142.', senderAddress: 'alerts@harbor-credit-union.example' }), []);
    // A company the checks know (a protected domain here) is never taken for the scam's sender.
    assert.deepEqual(at({ bodyText: norton, senderAddress: 'noreply@github.com' }), [], 'a known company');
    // Inside mail, a platform's notification for a person, or no number: nothing.
    assert.deepEqual(at({ bodyText: norton, inside: true }), []);
    assert.deepEqual(at({ bodyText: norton, relay: true }), []);
    assert.deepEqual(at({ bodyText: norton.replace(/call .*$/, 'contact us.') }), []);
    // A number written to slip past filters (the letter O for a zero, an invisible character).
    assert.equal(plainNumbers('call 1-8O8-555-O1​42'), 'call 1-808-555-0142');
    assert.deepEqual(at({ bodyText: norton.replace('808-555-0142', '8O8-555-O142') }).map(x => x.kind), ['callback-bill-other']);
    // The scam's text only in an attached document, the email itself all but empty.
    s = at({ bodyText: 'Please see the attached.', attachmentText: 'INVOICE. Geek Squad protection plan renewal. Amount charged: $389.99. To cancel this order, call our billing department at +1 808 555 0142.' });
    assert.ok(s.some(x => x.kind === 'callback-in-file' && x.weight === 3), JSON.stringify(s));
    assert.ok(s.some(x => x.kind === 'callback-bill-other'), 'the bill in the file counts too');
});

test('the callback check runs in the analysis, and a forged bill from a personal account is flagged', async () => {
    const r = await analyze(await mail({ from: 'Billing Desk <someone@gmail.com>', subject: 'Order confirmation', body: 'Thank you for your Coinbase order. Total charged: $1,249.00. If you did not make this purchase, call +1 808 555 0142 immediately.' }), { mailbox: USER, orgDomains: [ORG] });
    assert.ok(r.signals.some(s => s.kind === 'callback-bill-free-mail'), JSON.stringify(kinds(r)));
    assert.equal(r.status, 'flagged');
});

test('0.6.113: Google Classroom invitations judged by the teacher and student groups and the allowed Classroom domains', () => {
    const colleagues = new Set([E.colleagueNameHash('Jordan Placeholder'), E.colleagueNameHash('Riley Testcase')]);
    const classroom = { allowedDomains: ['partner-school.example'], teachers: new Set([`jordan.placeholder@${ORG}`]), students: new Set([`sam.student@${ORG}`]),
        teacherNames: new Set([E.colleagueNameHash('Jordan Placeholder')]) };
    const inv = (o, mailbox = USER, cr = classroom) => N.classroomInviteSigns(E, Object.assign({ classroom: true, invitation: true, name: 'Coach Pat', address: null, inside: null }, o), { colleagues, classroom: cr, mailbox });
    const k = (x) => x.map(s => [s.kind, s.weight]);
    // An account of your own that isn't a teacher's: a rogue class (a student's, say).
    assert.deepEqual(k(inv({ address: `riley.testcase@${ORG}`, inside: true })), [['classroom-invite-not-teacher', 3]]);
    assert.deepEqual(inv({ address: `jordan.placeholder@${ORG}`, inside: true }), [], 'a teacher');
    assert.deepEqual(inv({ address: `riley.testcase@${ORG}`, inside: true }, USER, { allowedDomains: [] }), [], 'no teacher group set: your own domains\' classes as before');
    // Another organization: 3, 5 to a student; an allowed Classroom domain (or a subdomain of one): nothing.
    assert.deepEqual(k(inv({ address: 'coach.pat@other-district.example', inside: false })), [['classroom-invite-outside', 3]]);
    assert.deepEqual(k(inv({ address: 'coach.pat@other-district.example', inside: false }, `sam.student@${ORG}`)), [['classroom-invite-outside', 5]]);
    assert.match(inv({ address: 'coach.pat@other-district.example', inside: false }, `sam.student@${ORG}`)[0].text, /isn't on the allowed Classroom domains .*, sent to a student/);
    assert.deepEqual(inv({ address: 'coach.pat@partner-school.example', inside: false }), []);
    assert.deepEqual(inv({ address: 'coach.pat@east.partner-school.example', inside: false }), []);
    assert.deepEqual(inv({ address: 'coach.pat.sample@gmail.com', inside: false }), [], 'a personal account: relaySigns says it (5)');
    // Only a name shown: a teacher group's names when set, else the directory's.
    assert.deepEqual(k(inv({ name: 'Riley Testcase' })), [['classroom-invite-unknown', 3]], 'in the directory, but not a teacher');
    assert.match(inv({ name: 'Riley Testcase' })[0].text, /isn't in your teacher groups/);
    assert.deepEqual(inv({ name: 'Jordan Placeholder' }), []);
    assert.deepEqual(inv({ name: 'Riley Testcase' }, USER, { allowedDomains: [] }), [], 'no teacher group: the directory\'s names');
    assert.deepEqual(k(inv({ name: 'Coach Pat' }, USER, { allowedDomains: [] })), [['classroom-invite-unknown', 3]]);
    // Not an invitation (a post), not Classroom: nothing.
    assert.deepEqual(inv({ invitation: false, address: 'coach.pat@other-district.example', inside: false }), []);
    assert.deepEqual(inv({ classroom: false, address: 'coach.pat@other-district.example', inside: false }), []);
});

test('0.6.113: Settings → Google Classroom: groups of your own domains, allowed domains checked; the groups read and kept in memory', async () => {
    const asked = [];
    const gmail = { groupMembers: async (admin, g) => { asked.push(g); return g.startsWith('teachers@') ? [`jordan.placeholder@${ORG}`] : [`sam.student@${ORG}`, `sky.student@${ORG}`]; },
        userNames: async () => [{ name: 'Jordan Placeholder', email: `jordan.placeholder@${ORG}` }] };
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, DIRECTORY_ADMIN: `it.madeup@${ORG}` }), store: new MemoryStore(), gmail, log: { error() {}, warn() {} } });
    const by = `it.madeup@${ORG}`;
    assert.match((await svc.setClassroom({ teacherGroups: 'teachers@other.example' }, by)).error, /isn't a group address of your own domains/);
    assert.match((await svc.setClassroom({ teacherGroups: `staff@${ORG}`, studentGroups: `staff@${ORG}` }, by)).error, /both a teacher group and a student group/);
    assert.match((await svc.setClassroom({ allowedDomains: 'gmail.com' }, by)).error, /personal mail provider/);
    const ok = await svc.setClassroom({ teacherGroups: `teachers@${ORG}`, studentGroups: `students@${ORG}`, allowedDomains: '@Partner-School.example\nregional.example' }, by);
    assert.deepEqual(ok.settings.allowedDomains, ['partner-school.example', 'regional.example']);
    const ev = (await svc.store.listEvents(0)).find(e => /Settings → Google Classroom/.test(e.text));
    assert.match(ev.text, /Only Google Classroom's invitation emails are judged by these/);
    await svc.colleagueNames();
    const cr = await svc.classroomContext();
    assert.deepEqual([[...cr.teachers], cr.students.size, cr.teacherNames.size], [[`jordan.placeholder@${ORG}`], 2, 1]);
    assert.deepEqual(asked, [`teachers@${ORG}`, `students@${ORG}`]);
    await svc.classroomContext();
    assert.equal(asked.length, 2, 'read once, kept 12 hours');
    const st = await svc.store.getState('classroomGroups');
    assert.deepEqual([st.teachers, st.students, st.error], [1, 2, null], 'only counts are stored');
    // Without DIRECTORY_ADMIN: said so, nothing read.
    const svc2 = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER }), store: new MemoryStore(), gmail, log: { error() {}, warn() {} } });
    await svc2.setClassroom({ teacherGroups: `teachers@${ORG}` }, by);
    assert.match((await svc2.classroomGroups()).error, /DIRECTORY_ADMIN isn't set/);
});

test('link-protection wrappers aren\'t taken whole from a broad domain list; an exact link entry still counts', () => {
    const feeds = createFeeds({ http: createHttp({ fetch: async () => { throw new Error('offline'); } }), store: new MemoryStore(), engine: E, log: { error() {}, warn() {} } });
    const got = feeds.sanitize({ kind: 'domain' }, 'url.emailprotection.link\nurldefense.com\nfresh-phish.example\n');
    assert.deepEqual([...got], ['fresh-phish.example']);
    const urls = feeds.sanitize({ kind: 'url' }, 'https://url.emailprotection.link/?abc123\n');
    assert.equal(urls.size, 1);
});

test('Follow short links: only known short-link services, never one-time links, a private address or the page at the end', async () => {
    assert.ok(['10.1.2.3', '127.0.0.1', '169.254.169.254', '172.20.0.1', '192.168.1.1', '100.64.0.1', '::1', '::ffff:127.0.0.1', 'fd00::1', 'fe80::1'].every(privateAddress));
    assert.ok(!['8.8.8.8', '2001:4860:4860::8888'].some(privateAddress));
    // The lookup refuses a host that resolves inside, whatever its name.
    const lookup = checkedLookup((h, o, cb) => cb(null, h === 'inside.example' ? [{ address: '10.0.0.5', family: 4 }] : [{ address: '93.184.216.34', family: 4 }]));
    await assert.rejects(new Promise((ok, no) => lookup('inside.example', {}, (e, a) => (e ? no(e) : ok(a)))), /private address/);
    assert.equal(await new Promise((ok, no) => lookup('bit.ly', {}, (e, a) => (e ? no(e) : ok(a)))), '93.184.216.34');

    const asked = [];
    let now = Date.UTC(2026, 10, 30, 12);
    const answers = { 'https://bit.ly/abc': { status: 301, location: 'https://tinyurl.com/def' }, 'https://tinyurl.com/def': { status: 302, location: 'https://login.fresh-phish.example/x?u=1' },
        'https://bit.ly/head': { status: 405 }, 'GET https://bit.ly/head': { status: 301, location: 'https://news.example/story' } };
    const request = async (url, method) => { asked.push(`${method} ${url}`); return answers[method === 'GET' ? `GET ${url}` : url] || answers[url] || { status: 404 }; };
    const f = createFollower({ engine: E, store: new MemoryStore(), request, log: { warn() {} }, now: () => now });
    assert.equal(f.eligible('https://bit.ly/abc'), true);
    for (const u of ['https://evil.example/x', 'https://bit.ly/reset?token=abc123', 'https://bit.ly:8443/x', 'http://93.184.216.34/x', 'ftp://bit.ly/x', 'https://user:pw@bit.ly/x']) assert.equal(f.eligible(u), false, u);
    assert.equal(f.eligible('https://bit.ly/x', 'Unsubscribe'), false, 'an unsubscribe link');
    const r = await f.follow('https://bit.ly/abc');
    assert.deepEqual([r.final, r.hops, r.from], ['https://login.fresh-phish.example/x?u=1', ['bit.ly', 'tinyurl.com'], 'network']);
    assert.deepEqual(asked, ['HEAD https://bit.ly/abc', 'HEAD https://tinyurl.com/def'], 'the page at the end is never requested');
    assert.equal((await f.follow('https://bit.ly/abc')).from, 'cache');
    assert.equal(asked.length, 2, 'asked once a day');
    assert.equal((await f.follow('https://bit.ly/head')).final, 'https://news.example/story', 'a GET when HEAD is refused');
    assert.equal(await f.follow('https://evil.example/x'), null);
    // At most PER_HOUR requests an hour per instance.
    for (let i = 0; i < 400; i++) await f.follow(`https://bit.ly/n${i}`);
    assert.ok(asked.length <= 2 + 2 + 300, String(asked.length));
    assert.ok(f.stats.refused > 0);
});

test('Follow short links in the analysis: the destination is judged; never for a Trusted sender; off unless set', async () => {
    const follow = { PER_EMAIL: 5, eligible: (u) => u.startsWith('https://bit.ly/'), follow: async () => ({ final: 'https://login.fresh-phish.example/x', hops: ['bit.ly'] }) };
    const body = '<p>Your account needs attention.</p><p><a href="https://bit.ly/abc">paypal.com</a></p>';
    const r = await analyze(await mail({ html: true, body }), { mailbox: USER, orgDomains: [ORG], follow });
    assert.ok(r.signals.some(s => s.kind === 'links-followed' && s.weight === 0 && /bit\.ly → login\.fresh-phish\.example/.test(s.text)), JSON.stringify(kinds(r)));
    assert.ok(r.links.some(l => l.finalUrl === 'https://login.fresh-phish.example/x' && l.severity === 'danger'), 'a well-known site\'s name on a short link to another site');
    const trusted = await analyze(await mail({ html: true, body }), { mailbox: USER, orgDomains: [ORG], follow, trusted: true });
    assert.ok(!trusted.signals.some(s => s.kind === 'links-followed'));
    const off = await analyze(await mail({ html: true, body }), { mailbox: USER, orgDomains: [ORG] });
    assert.ok(!off.signals.some(s => s.kind === 'links-followed'));
    // The setting: off by default; on from Settings → Policy, said in Activity with its risks.
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    assert.equal(svc.cfg.followLinks, 'off');
    assert.equal(svc.linkFollower(), null);
    await svc.setPolicy('followLinks', true, `it.madeup@${ORG}`);
    await svc.refreshPolicy({ force: true });
    assert.equal(svc.cfg.followLinks, 'short', 'on is short links only');
    assert.equal(svc.linkFollower().mode, 'short');
    let ev = (await svc.store.listEvents(0)).find(e => /Follow links to short links only/.test(e.text));
    assert.match(ev.text, /the page it leads to is never opened/);
    await svc.setPolicy('followLinks', 'all', `it.madeup@${ORG}`);
    await svc.refreshPolicy({ force: true });
    assert.equal(svc.linkFollower().mode, 'all');
    ev = (await svc.store.listEvents(0)).find(e => /Follow links to all links/.test(e.text));
    assert.match(ev.text, /reads up to 64 KB of a web page at the end as text, never run.*a sender may learn the email arrived/);
    await assert.rejects(svc.setPolicy('followLinks', 'everything', `it.madeup@${ORG}`), /off, short \(short links only\) or all/);
});

test('Follow short links respects each short-link service\'s limits: an hourly share per service, a pause after "too many requests"', async () => {
    let now = Date.UTC(2026, 11, 1, 9);
    const asked = [];
    let busy = true;
    const request = async (url, method) => { asked.push(`${method} ${url}`); return busy && url.startsWith('https://tinyurl.com/') ? { status: 429, retryAfter: '120' } : { status: 301, location: `https://news.example/${asked.length}` }; };
    const f = createFollower({ engine: E, request, log: { warn() {} }, now: () => now });
    assert.equal(await f.follow('https://tinyurl.com/a1'), null, '429: no answer');
    assert.ok(f.pausedUntil('tinyurl.com') >= now + 10 * 60 * 1000, 'paused at least 10 minutes, even when it says 2');
    assert.equal(await f.follow('https://tinyurl.com/a2'), null);
    assert.equal(asked.length, 1, 'not asked again while paused');
    assert.ok((await f.follow('https://bit.ly/b1')).final, 'another service is still asked');
    busy = false;
    now += 11 * 60 * 1000;
    assert.ok((await f.follow('https://tinyurl.com/a3')).final, 'asked again after the pause');
    // At most 100 requests an hour to one service.
    const before = asked.length;
    for (let i = 0; i < 150; i++) await f.follow(`https://bit.ly/c${i}`);
    assert.equal(asked.length - before, 99, 'bit.ly\'s hourly share (1 used above)');
    now += 3600 * 1000;
    assert.ok((await f.follow('https://bit.ly/d1')).final, 'a new hour');
});

test('Follow links, all links: any link through its redirects, as a click would, headers only; never what acts for the reader', async () => {
    const asked = [];
    const answers = {
        'https://bakery-shop.example/wp/go.php?id=7': { status: 302, location: 'https://fresh-phish.example/a' },
        'https://fresh-phish.example/a': { status: 200 },
        'https://bakery-shop.example/wp/go.php?id=8': { status: 302, location: 'https://login.fresh-phish.example/a' },
        'https://redirect-hub.example/r/1': { status: 301, location: 'https://news.example/unsubscribe?u=abc' },
        'https://redirect-hub.example/r/2': { status: 301, location: 'https://ct.sendgrid.net/ls/click?upn=x' },
        'https://redirect-hub.example/r/3': { status: 301, location: 'http://10.0.0.7/admin' },
        'https://plain-site.example/page': { status: 200 }
    };
    const request = async (url, method) => { asked.push(`${method} ${url}`); return answers[url] || { status: 404 }; };
    const f = createFollower({ engine: E, request, log: { warn() {} } });
    const all = { mode: 'all', orgDomains: [ORG] };
    assert.equal(f.eligible('https://bakery-shop.example/wp/go.php?id=7', '', all), true, 'any site in all-links mode');
    assert.equal(f.eligible('https://bakery-shop.example/wp/go.php?id=7', '', { mode: 'short' }), false, 'not in short-links mode');
    for (const [u, why, o] of [['https://ct.sendgrid.net/ls/click?upn=x', 'a mailing service\'s click tracking'], [`https://www.${ORG}/calendar`, 'your own site'],
        ['https://accounts.google.com/x', 'a big brand\'s site'], ['https://shop.renewal-desk.example/x', 'a verified sender\'s own link', { senderDomain: 'renewal-desk.example', verified: true }],
        ['https://bakery-shop.example/account/reset?token=1', 'a one-time link']]) assert.equal(f.eligible(u, '', Object.assign({}, all, o)), false, why);
    assert.equal(f.eligible('https://shop.renewal-desk.example/x', '', Object.assign({}, all, { senderDomain: 'renewal-desk.example', verified: false })), true, 'an unverified sender\'s "own" link is followed');
    // Followed to where it ends: each step asked for its headers.
    const r = await f.follow('https://bakery-shop.example/wp/go.php?id=7', '', all);
    assert.equal(r.final, 'https://fresh-phish.example/a');
    assert.deepEqual(asked, ['HEAD https://bakery-shop.example/wp/go.php?id=7', 'HEAD https://fresh-phish.example/a', 'PAGE https://fresh-phish.example/a'], '(0.6.135) and the page at the end read for a redirect written in it');
    // A step that looks like a sign-in page is where it leads, judged, but never requested.
    asked.length = 0;
    assert.equal((await f.follow('https://bakery-shop.example/wp/go.php?id=8', '', all)).final, 'https://login.fresh-phish.example/a');
    assert.deepEqual(asked, ['HEAD https://bakery-shop.example/wp/go.php?id=8']);
    // A chain stops, unrequested, at an unsubscribe link, a mailing service's tracking, or an address written as numbers.
    for (const [u, end] of [['https://redirect-hub.example/r/1', 'https://news.example/unsubscribe?u=abc'], ['https://redirect-hub.example/r/2', 'https://ct.sendgrid.net/ls/click?upn=x'], ['https://redirect-hub.example/r/3', 'http://10.0.0.7/admin']]) {
        asked.length = 0;
        assert.equal((await f.follow(u, '', all)).final, end);
        assert.deepEqual(asked, [`HEAD ${u}`], `${end} isn't requested`);
    }
    // A link that doesn't redirect: asked once, nothing to say (and kept a day).
    asked.length = 0;
    assert.equal(await f.follow('https://plain-site.example/page', '', all), null);
    assert.equal(await f.follow('https://plain-site.example/page', '', all), null);
    assert.deepEqual(asked, ['HEAD https://plain-site.example/page', 'PAGE https://plain-site.example/page']);
});

test('Follow links\' answers: shared by every instance; a failure kept 30 minutes; tracking codes never sent nor matched; a re-check follows afresh', async () => {
    const { withoutTracking, FAIL_MS } = require('../src/intel/follow');
    assert.equal(withoutTracking('https://bit.ly/abc?utm_source=news&id=7&fbclid=x1#top'), 'https://bit.ly/abc?id=7');
    let now = Date.UTC(2026, 11, 1, 10);
    // The shared store's cache, on the test's clock (as Firestore's is, on the real one).
    const kept = new Map();
    const store = { getCached: async (kind, key) => { const m = kept.get(`${kind}|${key}`); return m && m.exp > now ? m.value : null; },
        setCached: async (kind, key, value, ttl) => { kept.set(`${kind}|${key}`, { value, exp: now + ttl }); } };
    const asked = [];
    let down = true, target = 'https://news.example/a';
    const request = async (url) => { asked.push(url); if (url.startsWith('https://tinyurl.com/')) { if (down) throw new Error('no answer in time'); } if (url.startsWith('https://rb.gy/')) return { status: 429 }; return { status: 301, location: target }; };
    const one = createFollower({ engine: E, store, request, log: { warn() {} }, now: () => now });
    const two = createFollower({ engine: E, store, request, log: { warn() {} }, now: () => now });   // another instance
    // Tracking codes: never sent, and every copy shares one answer.
    assert.equal((await one.follow('https://bit.ly/abc?utm_source=news&utm_medium=email')).final, 'https://news.example/a');
    assert.deepEqual(asked, ['https://bit.ly/abc']);
    assert.equal((await two.follow('https://bit.ly/abc?utm_source=other')).from, 'cache', 'another instance, another copy: the shared answer');
    assert.equal(asked.length, 1);
    // A failure: not asked again for 30 minutes, by any instance.
    assert.equal(await one.follow('https://tinyurl.com/x'), null);
    assert.equal(await two.follow('https://tinyurl.com/x'), null);
    assert.equal(asked.filter(u => u.startsWith('https://tinyurl.com/')).length, 1);
    down = false;
    now += FAIL_MS + 1000;
    assert.ok((await two.follow('https://tinyurl.com/x')).final, 'asked again after 30 minutes');
    // A site that says it is busy: paused for every instance.
    assert.equal(await one.follow('https://rb.gy/p1'), null);
    assert.ok((await two.follow('https://rb.gy/p2')) === null && !asked.includes('https://rb.gy/p2'), 'the other instance doesn\'t ask it either');
    // A re-check follows afresh, and keeps the new answer.
    target = 'https://swapped-phish.example/login-now';
    assert.equal((await one.follow('https://bit.ly/abc')).final, 'https://news.example/a', 'arrival: the answer kept');
    const fresh = await one.follow('https://bit.ly/abc', '', { fresh: true });
    assert.deepEqual([fresh.final, fresh.from], ['https://swapped-phish.example/login-now', 'network']);
    now += 11 * 60 * 1000;   // (another instance's memory keeps an answer at most 10 minutes; the shared store, a day)
    assert.equal((await two.follow('https://bit.ly/abc')).final, 'https://swapped-phish.example/login-now', 'the new answer is shared');
    // In the analysis: a re-check asks for a fresh answer.
    const seen = [];
    const follow = { PER_EMAIL: 5, eligible: () => true, follow: async (u, t, who) => { seen.push(!!who.fresh); return null; } };
    const raw = Buffer.from(['From: Offers <offers@deals-mail.example>', `To: ${USER}`, 'Subject: x', 'Message-ID: <f1@deals-mail.example>', 'Content-Type: text/html', '', '<a href="https://bit.ly/q">Open</a>'].join('\r\n'));
    await analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], follow });
    await analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], follow, followFresh: true });
    assert.deepEqual(seen, [false, true]);
});

test('0.6.116: your own domains on the allowed list: only those may run classes; a students-only domain left off can\'t', async () => {
    const STUDENTS = 'maple-students.example';
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: `${ORG},${STUDENTS}`, PILOT_USERS: USER }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    const ok = await svc.setClassroom({ allowedDomains: `${ORG}\npartner-school.example` }, `it.madeup@${ORG}`);
    assert.ok(ok.ok, JSON.stringify(ok));
    const cr = await svc.classroomContext();
    assert.deepEqual(cr.ownAllowed, [ORG]);
    const inv = (address, c = cr) => N.classroomInviteSigns(E, { classroom: true, invitation: true, name: 'Sky Placeholder', address, inside: address.endsWith(ORG) || address.endsWith(STUDENTS) }, { classroom: c, mailbox: USER });
    const k = (x) => x.map(s => [s.kind, s.weight]);
    assert.deepEqual(k(inv(`sky.placeholder@${STUDENTS}`)), [['classroom-invite-domain-not-allowed', 3]], 'a student made a class');
    assert.match(inv(`sky.placeholder@${STUDENTS}`)[0].text, /an account of maple-students\.example .*one of your domains that isn't allowed to run classes/);
    assert.deepEqual(inv(`jordan.placeholder@${ORG}`), [], 'the staff domain may');
    assert.deepEqual(inv('coach.pat@partner-school.example'), [], 'an allowed outside school');
    // None of your own domains listed: all of yours may, as before.
    const outsideOnly = Object.assign({}, cr, { allowedDomains: ['partner-school.example'], ownAllowed: [] });
    assert.deepEqual(inv(`sky.placeholder@${STUDENTS}`, outsideOnly), []);
});

test('0.6.121: a Classroom notification about one of your teachers or students is your organization\'s for the AI, and the AI alone doesn\'t move it', async () => {
    const { decide } = require('../src/policy');
    const classroom = { allowedDomains: [ORG], ownAllowed: [ORG], teachers: new Set([`jordan.placeholder@${ORG}`]), students: new Set([`sky.student@${ORG}`]),
        teacherNames: new Set([E.colleagueNameHash('Jordan Placeholder')]), studentNames: new Set([E.colleagueNameHash('Sky Studentson')]) };
    const rel = (o) => Object.assign({ classroom: true, invitation: false, name: 'Sky Studentson', address: null, inside: null }, o);
    assert.equal(N.classroomPersonInside(E, rel({}), classroom), true, 'a student of yours, by name (a late submission)');
    assert.equal(N.classroomPersonInside(E, rel({ name: 'Jordan Placeholder' }), classroom), true, 'a teacher of yours');
    assert.equal(N.classroomPersonInside(E, rel({ name: 'Coach Pat' }), classroom), false, 'a name that isn\'t in your groups');
    assert.equal(N.classroomPersonInside(E, rel({ invitation: true, name: 'Jordan Placeholder' }), classroom), false, 'an invitation showing only a name: never (a fake class can copy it)');
    assert.equal(N.classroomPersonInside(E, rel({ invitation: true, address: `jordan.placeholder@${ORG}`, inside: true }), classroom), true, 'an invitation from your teacher\'s own account');
    assert.equal(N.classroomPersonInside(E, rel({ address: 'coach.pat@other-district.example', inside: false }), classroom), false);
    assert.equal(N.classroomPersonInside(E, rel({}), {}), false, 'no Classroom settings: as before');
    // In the analysis: the AI is told "your organization"; the policy doesn't move it on the AI alone.
    const raw = Buffer.from(['From: "Sky Studentson (Classroom)" <no-reply@classroom.google.com>', `To: ${USER}`, 'Subject: Submitted late: "Unit 3 review"', 'Message-ID: <cl1@classroom.google.com>',
        'X-Notifications: SUBMISSION_LATE:1:2-3', 'Authentication-Results: mx.google.com; dkim=pass header.d=classroom.google.com; spf=pass; dmarc=pass header.from=classroom.google.com',
        'Content-Type: text/html', '', '<p>Sky Studentson submitted late.</p><p><a href="https://notifications.googleapis.com/email/redirect?t=x">View their work</a></p>'].join('\r\n'));
    const r = await analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], classroom, keepAiFacts: true });
    assert.equal(r.classroomInside, true, JSON.stringify(r.signals.map(s => s.kind)));
    assert.equal(r.aiFacts.org, 'inside');
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce' });
    const d = decide({ status: 'clean', score: 0, signals: [], classroomInside: true, ai: { probability: 0.98 } }, cfg);
    assert.equal(d.action, 'flag', 'suspicious at most');
    assert.equal(decide({ status: 'clean', score: 0, signals: [], ai: { probability: 0.98 } }, cfg).action, 'move', 'anyone else: as before');
});

test('0.6.133: a followed short link is judged by where it ends: a list naming the short-link service whole doesn\'t flag it; an exact entry for that link, or a short link not followed, still does', async () => {
    assert.ok(E.publicShorteners.includes('dub.sh'), 'dub.sh is a known short-link service');
    // A list that names all of dub.sh, and one exact dub.sh link (the made-up /bad-file).
    const feeds = {
        urlHit: async (u, { exactOnly = false } = {}) => {
            if (u === 'https://dub.sh/bad-file') return 'Made-up List';
            if (exactOnly) return null;
            const h = new URL(u).hostname;
            return h === 'dub.sh' || h.endsWith('.dub.sh') ? 'Made-up List' : null;
        },
        addressHit: async () => null, domainHit: async () => null, confidenceOf: () => 'list'
    };
    const ends = { 'https://dub.sh/school-calendar': 'https://calendar.maple-schools.example/events', 'https://dub.sh/bad-file': 'https://files.storage-madeup.example/f' };
    const follow = { PER_EMAIL: 5, eligible: (u) => u.startsWith('https://dub.sh/'), follow: async (u) => ({ final: ends[u], hops: ['dub.sh'] }) };
    const run = async (path, f) => {
        const facts = await mail({ html: true, body: `<p>The calendar for this month.</p><p><a href="https://dub.sh/${path}">See the calendar</a></p>` });
        return analyze(facts, { mailbox: USER, orgDomains: [ORG], intel: { feeds }, ...(f ? { follow: f } : {}) });
    };
    const flagged = (r) => r.links.some(l => /dub\.sh/.test(l.url) && /listed as phishing by Made-up List/.test(String(l.reason || '')));
    assert.ok(!flagged(await run('school-calendar', follow)), 'followed to a clean destination: the whole-domain listing doesn\'t flag it');
    assert.ok(flagged(await run('bad-file', follow)), 'the exact short link listed: still flagged');
    assert.ok(flagged(await run('school-calendar', null)), 'not followed (the setting off): the domain listing counts, as before');
});

test('0.6.133: a Classroom notification about one of your teachers isn\'t "a colleague\'s name on an outside address" for the AI; one about anyone else still is', async () => {
    const classroom = { allowedDomains: [ORG], ownAllowed: [ORG], teachers: new Set([`jordan.placeholder@${ORG}`]), students: null,
        teacherNames: new Set([E.colleagueNameHash('Jordan Placeholder')]), studentNames: null };
    const colleagues = new Set([E.colleagueNameHash('Jordan Placeholder'), E.colleagueNameHash('Robin Madeup')]);
    const raw = (name) => Buffer.from([`From: "${name} (Classroom)" <no-reply@classroom.google.com>`, `To: ${USER}`, 'Subject: New assignment: "Unit 3 essay"', 'Message-ID: <cl2@classroom.google.com>',
        'X-Notifications: NEW_ASSIGNMENT:1:2-3', 'Authentication-Results: mx.google.com; dkim=pass header.d=classroom.google.com; spf=pass; dmarc=pass header.from=classroom.google.com',
        'Content-Type: text/html', '', `<p>${name} posted a new assignment: write a five-paragraph essay on the unit.</p><p><a href="https://notifications.googleapis.com/email/redirect?t=x">See details</a></p>`].join('\r\n'));
    const ours = await analyze(await readMessage(raw('Jordan Placeholder')), { mailbox: USER, orgDomains: [ORG], classroom, colleagues, keepAiFacts: true });
    assert.equal(ours.classroomInside, true);
    assert.ok(!(ours.aiFacts.identity && ours.aiFacts.identity.colleague), JSON.stringify(ours.aiFacts.identity));
    // A colleague's name the Classroom groups don't hold: as before.
    const other = await analyze(await readMessage(raw('Robin Madeup')), { mailbox: USER, orgDomains: [ORG], classroom, colleagues, keepAiFacts: true });
    assert.equal(other.classroomInside, undefined);
    assert.equal(other.aiFacts.identity && other.aiFacts.identity.colleague, true);
});

test('0.6.134: a followed link\'s sites on the way are checked against the lists and Cloudflare, kept for the re-checks; its destination is asked of Spamhaus first', async () => {
    const feeds = {
        urlHit: async (u, { exactOnly = false } = {}) => (!exactOnly && new URL(u).hostname === 'hop.bad-redirect.example' ? 'Made-up List' : null),
        addressHit: async () => null, domainHit: async () => null, confidenceOf: () => 'list'
    };
    const asked = { hosts: [], spamhaus: [] };
    const threats = { checkHosts: async (hosts) => { asked.hosts.push(...hosts); return new Map(); }, checkUrls: async () => new Map(), enabled: { safeBrowsing: false } };
    const spamhaus = { checkDomains: async (d) => { asked.spamhaus.push(...d); return new Map(); } };
    const follow = { PER_EMAIL: 5, eligible: (u) => u.startsWith('https://dub.sh/'),
        follow: async () => ({ final: 'https://calendar.events-madeup.example/december', hops: ['dub.sh', 'hop.bad-redirect.example', 'calendar.events-madeup.example'] }) };
    const body = '<p>Our calendar: <a href="https://www.sign-in-portal-madeup.example/login">sign in</a> and <a href="https://another-site-madeup.example/a">news</a> and <a href="https://third-madeup.example/b">more</a> and <a href="https://fourth-madeup.example/c">more</a> and <a href="https://fifth-madeup.example/d">more</a> and <a href="https://sixth-madeup.example/e">more</a> and <a href="https://dub.sh/december">the calendar</a></p>';
    const r = await analyze(await mail({ html: true, body }), { mailbox: USER, orgDomains: [ORG], intel: { feeds, threats, spamhaus }, follow });
    const link = r.links.find(l => /dub\.sh/.test(l.url));
    assert.equal(link.severity, 'danger');
    assert.match(link.reason, /listed as phishing by Made-up List \(hop\.bad-redirect\.example, a site the link passes through on the way\)/);
    assert.ok(asked.hosts.includes('hop.bad-redirect.example'), 'the site on the way is asked of Cloudflare');
    assert.ok(r.followedVia.includes('hop.bad-redirect.example'), 'kept for the re-checks');
    const links = asked.spamhaus.filter(d => d !== 'renewal-desk.example');
    assert.equal(links[0], 'calendar.events-madeup.example', `the destination first: ${links.join(', ')}`);
});

test('0.6.135: All links reads a web page at the end for a redirect written in it (a meta refresh, a written-out script address), never runs it; short links never reads a page', async () => {
    const asked = [];
    const answers = {
        'https://dub.sh/calendar': { status: 301, location: 'https://landing-madeup.example/c' },
        'https://landing-madeup.example/c': { status: 200 },
        'PAGE https://landing-madeup.example/c': { status: 200, html: '<html><head><meta http-equiv="refresh" content="0; url=https://step2-madeup.example/s"></head></html>' },
        'https://step2-madeup.example/s': { status: 200 },
        'PAGE https://step2-madeup.example/s': { status: 200, html: '<script>window.location.href = "https://login.final-phish-madeup.example/sign";</script>' },
        'https://code-built-madeup.example/x': { status: 200 },
        'PAGE https://code-built-madeup.example/x': { status: 200, html: '<script>var a = "https://hid" + "den.example"; location = a;</script>' },
        'https://loop-madeup.example/1': { status: 200 },
        'PAGE https://loop-madeup.example/1': { status: 200, html: '<meta http-equiv="refresh" content="0;url=https://loop-madeup.example/2">' },
        'https://loop-madeup.example/2': { status: 200 },
        'PAGE https://loop-madeup.example/2': { status: 200, html: '<meta http-equiv="refresh" content="0;url=https://loop-madeup.example/3">' },
        'https://loop-madeup.example/3': { status: 200 },
        'PAGE https://loop-madeup.example/3': { status: 200, html: '<meta http-equiv="refresh" content="0;url=https://loop-madeup.example/4">' }
    };
    const request = async (url, method) => { asked.push(`${method} ${url}`); return answers[method === 'PAGE' ? `PAGE ${url}` : url] || { status: 404 }; };
    const f = createFollower({ engine: E, request, log: { warn() {} } });
    const all = { mode: 'all', orgDomains: [ORG] };
    // Through a meta refresh, then a script's written-out address; the sign-in page at the end is where it leads, never requested.
    const r = await f.follow('https://dub.sh/calendar', '', all);
    assert.equal(r.final, 'https://login.final-phish-madeup.example/sign');
    assert.equal(r.pageSteps, 2);
    assert.ok(!asked.some(a => a.includes('login.final-phish-madeup.example')), 'the sign-in page itself is never requested');
    // An address built by code isn't found: the page is where it leads (nothing to say).
    assert.equal(await f.follow('https://code-built-madeup.example/x', '', all), null);
    // At most 2 page steps a link.
    assert.equal((await f.follow('https://loop-madeup.example/1', '', all)).final, 'https://loop-madeup.example/3');
    // Short links only: the short-link service's redirect, never a page.
    asked.length = 0;
    const g = createFollower({ engine: E, request, log: { warn() {} } });
    assert.equal((await g.follow('https://dub.sh/calendar', '', { mode: 'short', orgDomains: [ORG] })).final, 'https://landing-madeup.example/c');
    assert.ok(!asked.some(a => a.startsWith('PAGE')), 'no page read in short-links mode');
});

test('0.6.135: the page read itself: only a web page (text/html) is read, at most 64 KB; anything else is closed at its headers', async () => {
    const http = require('http');
    const { PAGE_MAX } = require('../src/intel/follow');
    let sent = 0;
    const server = http.createServer((req, res) => {
        if (req.url === '/page') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); return res.end(`<meta http-equiv="refresh" content="0;url=https://next-madeup.example/n">`); }
        if (req.url === '/big') {   // a page far larger than PAGE_MAX: the read stops
            res.writeHead(200, { 'content-type': 'text/html' });
            const chunk = 'x'.repeat(16 * 1024);
            const more = () => { while (sent < 10 * PAGE_MAX) { sent += chunk.length; if (!res.write(chunk)) return res.once('drain', more); } res.end(); };
            res.on('close', () => {}); return more();
        }
        if (req.url === '/file') { res.writeHead(200, { 'content-type': 'application/pdf' }); return res.end('%PDF-1.4 window.location="https://no.example"'); }
        res.writeHead(200, { 'content-type': 'text/html' }); res.end('<p>nothing</p>');
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    // (the test's own server: its address allowed here only; the service refuses private addresses)
    const resolve = (host, opts, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]);
    const f = createFollower({ engine: E, resolve, log: { warn() {} } });
    try {
        // Port 80/443 only in eligible(): the request function itself is tried directly.
        const ask = f._ask;
        const page = await ask(`http://page-madeup.example:${port}/page`, 'PAGE');
        assert.match(page.html, /next-madeup\.example/);
        const file = await ask(`http://page-madeup.example:${port}/file`, 'PAGE');
        assert.equal(file.html, undefined, 'not a web page: never read');
        const big = await ask(`http://page-madeup.example:${port}/big`, 'PAGE');
        assert.ok(big.html.length >= PAGE_MAX && big.html.length < PAGE_MAX + 64 * 1024, `read ${big.html.length}`);
        const head = await ask(`http://page-madeup.example:${port}/page`, 'HEAD');
        assert.equal(head.html, undefined, 'a HEAD answer has no page');
    } finally { server.close(); }
});
