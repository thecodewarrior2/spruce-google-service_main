'use strict';
// 0.6.162: the sender's mail records, measured (src/intel/mailrecords.js): whether the sender's domain (and the Reply-To's) can
// receive mail (MX, or an address as the implicit MX), and, for a sender Gmail confirmed, its BIMI record (a Verified Mark
// Certificate?) and its DMARC policy. Two signs at weight 0 (bimi-vmc, sender-no-mx): shown and measured, no verdict changes.
// Every domain, address and record here is made up; DNS is answered by a fake resolver.
const test = require('node:test');
const assert = require('node:assert');
const M = require('../src/intel/mailrecords');
const CF = require('../src/context-facts');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const nearCopy = require('../src/near-copy');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', PAT = `pat.fakewell@${ORG}`;
const DAY = 24 * 3600 * 1000;
const silent = { warn() {}, error() {} };

// The made-up DNS: name → { TXT, MX, A, AAAA }; a name not here doesn't exist (NXDOMAIN). 'broken-madeup.example' fails.
const ZONE = {
    // A verified brand: BIMI with a certificate, DMARC at p=reject.
    'brand-madeup.example': { MX: ['10 mx1.brand-madeup.example.'] },
    'default._bimi.brand-madeup.example': { TXT: ['"v=BIMI1; l=https://logos.brand-madeup.example/logo.svg; a=https://logos.brand-madeup.example/vmc.pem"'] },
    '_dmarc.brand-madeup.example': { TXT: ['"v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@brand-madeup.example"'] },
    // A subdomain sending for it: no records of its own, its organizational domain's apply (sp=quarantine).
    'news.brand-madeup.example': { MX: ['10 mx1.brand-madeup.example.'] },
    // A logo without a certificate (a=), DMARC at p=none.
    'shop-madeup.example': { MX: ['10 mail.shop-madeup.example.'] },
    'default._bimi.shop-madeup.example': { TXT: ['"v=BIMI1; l=https://shop-madeup.example/logo.svg;"'] },
    '_dmarc.shop-madeup.example': { TXT: ['"v=DMARC1; p=none"'] },
    // A certificate, but DMARC at p=quarantine for half the failing mail only (BIMI needs all of it).
    'half-madeup.example': { MX: ['10 mail.half-madeup.example.'] },
    'default._bimi.half-madeup.example': { TXT: ['"v=BIMI1; l=https://half-madeup.example/l.svg; a=https://half-madeup.example/a.pem"'] },
    '_dmarc.half-madeup.example': { TXT: ['"v=DMARC1; p=quarantine; pct=50"'] },
    // (0.6.183) Subdomains whose own policy is at enforcement but whose organizational domain's isn't (p=none; sp=none), and
    // a brand in DMARC's testing mode (t=y).
    'mail.loose-madeup.example': { MX: ['10 mx.loose-madeup.example.'] },
    'default._bimi.mail.loose-madeup.example': { TXT: ['"v=BIMI1; l=https://loose-madeup.example/l.svg; a=https://loose-madeup.example/a.pem"'] },
    '_dmarc.mail.loose-madeup.example': { TXT: ['"v=DMARC1; p=reject"'] },
    '_dmarc.loose-madeup.example': { TXT: ['"v=DMARC1; p=none"'] },
    'news.subnone-madeup.example': { MX: ['10 mx.subnone-madeup.example.'] },
    'default._bimi.subnone-madeup.example': { TXT: ['"v=BIMI1; l=https://subnone-madeup.example/l.svg; a=https://subnone-madeup.example/a.pem"'] },
    '_dmarc.news.subnone-madeup.example': { TXT: ['"v=DMARC1; p=reject"'] },
    '_dmarc.subnone-madeup.example': { TXT: ['"v=DMARC1; p=reject; sp=none"'] },
    'news.strict-madeup.example': { MX: ['10 mx.strict-madeup.example.'] },
    'default._bimi.strict-madeup.example': { TXT: ['"v=BIMI1; l=https://strict-madeup.example/l.svg; a=https://strict-madeup.example/a.pem"'] },
    '_dmarc.news.strict-madeup.example': { TXT: ['"v=DMARC1; p=quarantine"'] },
    '_dmarc.strict-madeup.example': { TXT: ['"v=DMARC1; p=reject"'] },
    'trial-madeup.example': { MX: ['10 mx.trial-madeup.example.'] },
    'default._bimi.trial-madeup.example': { TXT: ['"v=BIMI1; l=https://trial-madeup.example/l.svg; a=https://trial-madeup.example/a.pem"'] },
    '_dmarc.trial-madeup.example': { TXT: ['"v=DMARC1; p=reject; t=y"'] },
    // No MX but an address (the implicit MX); a null MX; nothing at all.
    'aonly-madeup.example': { A: ['192.0.2.20'] },
    'nullmx-madeup.example': { MX: ['0 .'], A: ['192.0.2.21'] },
    'nomail-madeup.example': {},
    'v6only-madeup.example': { AAAA: ['2001:db8::25'] }
};
const TYPES = { A: 1, MX: 15, TXT: 16, AAAA: 28 };
function fakeDns() {
    const asked = [];
    const resolve = async (name, type) => {
        asked.push(`${type}:${name}`);
        if (name === 'broken-madeup.example' || name.endsWith('.broken-madeup.example')) throw new Error('no answer');
        const z = ZONE[name];
        if (!z) return { status: 3, answers: [] };
        return { status: 0, answers: (z[type] || []).map(data => ({ type: TYPES[type], data })) };
    };
    return { resolve, asked };
}
const reader = (o = {}) => { const d = fakeDns(); return Object.assign(d, { r: M.createMailRecords(Object.assign({ resolve: d.resolve, engine: E, log: silent }, o)) }); };

test('the record readers: BIMI with and without a certificate, a declination; DMARC p=none, p=reject, pct, an organizational domain\'s sp=', () => {
    assert.deepEqual(M.parseBimi(['v=BIMI1; l=https://x.example/l.svg; a=https://x.example/a.pem']), { record: true, vmc: true });
    assert.deepEqual(M.parseBimi(['"v=BIMI1; l=https://x.example/l.svg;"']), { record: true, vmc: false });
    assert.deepEqual(M.parseBimi(['v=BIMI1; l=; a=;']), { record: false, vmc: false }, 'a declination');
    assert.deepEqual(M.parseBimi(['v=BIMI1; l=https://a.example/l.svg', 'v=BIMI1; l=https://b.example/l.svg']), { record: false, vmc: false }, 'two records: ignored');
    assert.deepEqual(M.parseBimi(['v=spf1 -all']), { record: false, vmc: false });
    assert.deepEqual(M.parseBimi(['"v=BIMI1; l=https://x.example/l.svg; a=http://x.example/a.pem"']), { record: true, vmc: false }, 'a certificate needs https');
    assert.deepEqual(M.dmarcPolicy(['v=DMARC1; p=reject']), { policy: 'reject', pct: 100, enforced: true });
    assert.deepEqual(M.dmarcPolicy(['v=DMARC1; p=none; rua=mailto:x@x.example']), { policy: 'none', pct: 100, enforced: false });
    assert.deepEqual(M.dmarcPolicy(['v=DMARC1; p=quarantine; pct=50']), { policy: 'quarantine', pct: 50, enforced: false });
    assert.deepEqual(M.dmarcPolicy(['v=DMARC1; p=reject; sp=none'], { inherited: true }), { policy: 'none', pct: 100, enforced: false }, 'a subdomain reads sp=');
    assert.deepEqual(M.dmarcPolicy([]), { policy: '', pct: null, enforced: false });
    assert.equal(M.dmarcPolicy(['v=DMARC1; p=reject; t=y']).enforced, false, 'DMARCbis testing mode');
    assert.equal(M.dmarcPolicy(['v=DMARC1; p=reject; t=n']).enforced, true);
});

test('BIMI: a verified brand (a=, p=reject), a logo without a certificate, p=none, pct below 100, a subdomain under its organizational domain', async () => {
    const { r } = reader();
    assert.deepEqual(await r.bimiOf('brand-madeup.example'), { domain: 'brand-madeup.example', record: true, vmc: true, dmarc: 'reject', pct: 100, enforced: true, org: '' });
    assert.deepEqual(await r.bimiOf('shop-madeup.example'), { domain: 'shop-madeup.example', record: true, vmc: false, dmarc: 'none', pct: 100, enforced: false, org: '' });
    assert.deepEqual(await r.bimiOf('half-madeup.example'), { domain: 'half-madeup.example', record: true, vmc: true, dmarc: 'quarantine', pct: 50, enforced: false, org: '' });
    assert.deepEqual(await r.bimiOf('news.brand-madeup.example'), { domain: 'brand-madeup.example', record: true, vmc: true, dmarc: 'quarantine', pct: 100, enforced: true, org: 'brand-madeup.example' }, 'the organizational domain\'s record and sp=');
    assert.deepEqual(await r.bimiOf('nomail-madeup.example'), { domain: 'nomail-madeup.example', record: false, vmc: false, dmarc: '', pct: null, enforced: false, org: '' });
    const signs = (b) => M.mailRecordSigns({ sender: null, replyTo: [], bimi: b }).map(s => [s.kind, s.weight]);
    assert.deepEqual(signs(await r.bimiOf('brand-madeup.example')), [['bimi-vmc', 0]]);
    assert.deepEqual(signs(await r.bimiOf('shop-madeup.example')), [], 'no certificate: no sign');
    assert.deepEqual(signs(await r.bimiOf('half-madeup.example')), [], 'DMARC not at enforcement: no sign');
    // (0.6.183) A subdomain needs its organizational domain's own policy at enforcement too; testing mode isn't enforcement.
    assert.deepEqual(await r.bimiOf('mail.loose-madeup.example'), { domain: 'mail.loose-madeup.example', record: true, vmc: true, dmarc: 'reject', pct: 100, enforced: false, org: 'loose-madeup.example' }, 'parent at p=none');
    assert.equal((await r.bimiOf('news.subnone-madeup.example')).enforced, false, 'parent with sp=none');
    assert.deepEqual(await r.bimiOf('news.strict-madeup.example'), { domain: 'strict-madeup.example', record: true, vmc: true, dmarc: 'quarantine', pct: 100, enforced: true, org: 'strict-madeup.example' }, 'both at enforcement');
    assert.equal((await r.bimiOf('trial-madeup.example')).enforced, false, 't=y');
    assert.deepEqual(signs(await r.bimiOf('mail.loose-madeup.example')), [], 'parent not at enforcement: no sign');
    assert.match(M.mailRecordSigns({ bimi: await r.bimiOf('news.strict-madeup.example') })[0].text, /p=quarantine, and strict-madeup\.example enforces it for itself and its subdomains/);
    assert.equal(M.cleanMailRecords({ bimi: await r.bimiOf('news.strict-madeup.example') }).bimi.org, 'strict-madeup.example');
    assert.match(M.mailRecordSigns({ bimi: await r.bimiOf('brand-madeup.example') })[0].text, /naming a mark certificate \(not checked here\).*p=reject.*weren't downloaded or checked.*Not counted yet: being measured\./);
});

test('MX: mail servers, an address only (the implicit MX), a null MX, nothing, a domain that doesn\'t exist, a failed lookup', async () => {
    const { r } = reader();
    assert.deepEqual(await r.mailOf('brand-madeup.example'), { mail: true, why: 'mx' });
    assert.deepEqual(await r.mailOf('aonly-madeup.example'), { mail: true, why: 'address' });
    assert.deepEqual(await r.mailOf('v6only-madeup.example'), { mail: true, why: 'address' });
    assert.deepEqual(await r.mailOf('nullmx-madeup.example'), { mail: false, why: 'null-mx' }, 'a null MX accepts no mail, whatever its address');
    assert.deepEqual(await r.mailOf('nomail-madeup.example'), { mail: false, why: 'none' });
    assert.deepEqual(await r.mailOf('gone-madeup.example'), { mail: false, why: 'nxdomain' });
    assert.equal(await r.mailOf('broken-madeup.example'), null, 'unknown');
    const sign = (sender, replyTo = []) => M.mailRecordSigns({ sender, replyTo, bimi: null });
    assert.deepEqual(sign({ domain: 'brand-madeup.example', mail: true, why: 'mx' }), []);
    assert.deepEqual(sign({ domain: 'aonly-madeup.example', mail: true, why: 'address' }), [], 'A-only receives mail');
    const no = sign({ domain: 'nomail-madeup.example', mail: false, why: 'none' });
    assert.deepEqual(no.map(s => [s.kind, s.weight]), [['sender-no-mx', 0]]);
    assert.match(no[0].text, /^The sender's domain nomail-madeup\.example can't receive mail \(it has no mail servers \(MX\) and no address\): an answer would bounce\. Not counted yet: being measured\.$/);
    assert.match(sign({ domain: 'nullmx-madeup.example', mail: false, why: 'null-mx' })[0].text, /null MX/);
    assert.deepEqual(sign({ domain: 'gone-madeup.example', mail: false, why: 'nxdomain' }), [], 'a domain that doesn\'t exist: the engine\'s own sign covers it');
    assert.deepEqual(sign({ domain: 'broken-madeup.example', mail: null, why: '' }), [], 'unknown: no sign');
});

test('one email\'s lookups: the Reply-To domain without MX, BIMI only for a confirmed sender, never your own domains', async () => {
    const d = reader();
    const r1 = await d.r.lookup({ senderDomain: 'brand-madeup.example', replyDomains: ['nomail-madeup.example', 'brand-madeup.example', `${ORG}`], verified: true, orgDomains: [ORG] });
    assert.deepEqual(r1.sender, { domain: 'brand-madeup.example', mail: true, why: 'mx' });
    assert.deepEqual(r1.replyTo, [{ domain: 'nomail-madeup.example', mail: false, why: 'none' }], 'only the Reply-To domain that differs, never your own');
    assert.equal(r1.bimi.vmc, true);
    const s1 = M.mailRecordSigns(r1);
    assert.deepEqual(s1.map(s => s.kind), ['bimi-vmc', 'sender-no-mx']);
    assert.match(s1[1].text, /^Replies go to nomail-madeup\.example, which can't receive mail/);
    assert.ok(!d.asked.some(a => a.includes(ORG)), 'nothing asked about your own domain');
    // Not confirmed by Gmail (DMARC didn't pass): no BIMI lookup at all.
    const u = reader();
    const r2 = await u.r.lookup({ senderDomain: 'brand-madeup.example', verified: false, orgDomains: [ORG] });
    assert.equal(r2.bimi, null);
    assert.ok(!u.asked.some(a => /_bimi|_dmarc/.test(a)), 'no BIMI or DMARC lookup');
    // Both the sender's domain and the Reply-To's can't receive mail: one sign naming both.
    const r3 = await u.r.lookup({ senderDomain: 'nomail-madeup.example', replyDomains: ['nullmx-madeup.example'], verified: false, orgDomains: [ORG] });
    assert.match(M.mailRecordSigns(r3)[0].text, /^The sender's domain nomail-madeup\.example can't receive mail .*, and replies go to nullmx-madeup\.example/);
    assert.equal(await u.r.lookup({ senderDomain: `${ORG}`, orgDomains: [ORG] }), null, 'mail from your own domain: nothing');
    assert.equal(await M.createMailRecords({ engine: E }).lookup({ senderDomain: 'brand-madeup.example' }), null, 'no way to reach DNS: nothing');
});

test('caching: a day per domain, shared by instances through the store; a failure 30 minutes; one lookup at a time', async () => {
    let now = Date.UTC(2026, 11, 5, 9);
    const store = new MemoryStore();
    const a = reader({ store, now: () => now });
    await Promise.all([a.r.mailOf('brand-madeup.example'), a.r.mailOf('brand-madeup.example')]);
    assert.equal(a.asked.filter(x => x === 'MX:brand-madeup.example').length, 1, 'one lookup at a time per domain');
    await a.r.mailOf('brand-madeup.example');
    await a.r.bimiOf('brand-madeup.example'); const n = a.asked.length; await a.r.bimiOf('brand-madeup.example');
    assert.equal(a.asked.length, n, 'kept');
    // Another instance (its own memory, the same store): nothing asked.
    const b = reader({ store, now: () => now });
    assert.deepEqual(await b.r.mailOf('brand-madeup.example'), { mail: true, why: 'mx' });
    assert.equal((await b.r.bimiOf('brand-madeup.example')).vmc, true);
    assert.equal(b.asked.length, 0, 'from the shared store');
    // A failure is kept 30 minutes, then asked again.
    const c = reader({ now: () => now });
    assert.equal(await c.r.mailOf('broken-madeup.example'), null);
    assert.equal(await c.r.mailOf('broken-madeup.example'), null);
    assert.equal(c.asked.filter(x => x === 'MX:broken-madeup.example').length, 1);
    now += 31 * 60 * 1000;
    await c.r.mailOf('broken-madeup.example');
    assert.equal(c.asked.filter(x => x === 'MX:broken-madeup.example').length, 2);
    // A day later, asked again (an instance without the store: the memory store keeps time by the real clock).
    await c.r.mailOf('aonly-madeup.example');
    const m = c.asked.length;
    now += DAY;
    await c.r.mailOf('aonly-madeup.example');
    assert.ok(c.asked.length > m);
});

// An outside email (a confirmed sender, a Reply-To elsewhere) and an inside one.
let n = 0;
const raw = ({ from = 'news@brand-madeup.example', replyTo = '', dmarc = 'pass', to = PAT } = {}) => Buffer.from([
    `From: "Brand News" <${from}>`, `To: ${to}`, ...(replyTo ? [`Reply-To: ${replyTo}`] : []), 'Subject: Your order update', `Message-ID: <mr${++n}@madeup.example>`,
    `Authentication-Results: mx.google.com; spf=${dmarc === 'pass' ? 'pass' : 'fail'}; dkim=${dmarc === 'pass' ? 'pass' : 'none'}; dmarc=${dmarc} header.from=${from.split('@')[1]}`,
    'Content-Type: text/html', '', '<p>Your order shipped. Track it any time from your account.</p><p><a href="https://track-madeup.example/o/123">Track my order</a></p>'].join('\r\n'));

test('analyze: the signs weigh 0 and change no verdict; aiFacts5.senderMx; nothing looked up for inside mail or Trusted senders', async () => {
    const ctx = { mailbox: PAT, orgDomains: [ORG] };
    const cases = [
        [{ from: 'news@brand-madeup.example' }, ['bimi-vmc'], true],
        [{ from: 'billing@nomail-madeup.example', dmarc: 'none' }, ['sender-no-mx'], false],
        [{ from: 'news@brand-madeup.example', replyTo: 'desk@nullmx-madeup.example' }, ['bimi-vmc', 'sender-no-mx'], true],
        [{ from: 'news@aonly-madeup.example', dmarc: 'none' }, [], true],
        [{ from: 'news@broken-madeup.example', dmarc: 'none' }, [], null]
    ];
    for (const [o, kinds, mx] of cases) {
        const facts = await readMessage(raw(o));
        const without = await analyze(facts, ctx);
        const d = reader();
        const withIt = await analyze(facts, Object.assign({}, ctx, { mailRecords: d.r }));
        const signs = withIt.signals.filter(s => s.kind === 'bimi-vmc' || s.kind === 'sender-no-mx');
        assert.deepEqual(signs.map(s => s.kind), kinds, o.from);
        assert.ok(signs.every(s => s.weight === 0));
        assert.deepEqual([withIt.status, withIt.score, withIt.strong, withIt.confirmedBy], [without.status, without.score, without.strong, without.confirmedBy], `the same verdict: ${o.from}`);
        assert.deepEqual(withIt.signals.filter(s => !signs.includes(s)), without.signals);
        assert.equal(withIt.aiFacts5.senderMx, mx, o.from);
        assert.equal(without.aiFacts5.senderMx, null, 'not looked up');
        assert.deepEqual(nearCopy.signKindsOf(withIt.signals), nearCopy.signKindsOf(without.signals), 'never decides whether a Mark safe carries');
        assert.equal(withIt.mailRecords.sender.domain, o.from.split('@')[1]);
    }
    // Inside mail (your domain, Gmail confirming it) and Trusted senders: nothing looked up.
    const inside = reader();
    const r1 = await analyze(await readMessage(raw({ from: `office@${ORG}` })), Object.assign({}, ctx, { mailRecords: inside.r }));
    const trusted = reader();
    await analyze(await readMessage(raw()), Object.assign({}, ctx, { mailRecords: trusted.r, trusted: true }));
    assert.deepEqual([inside.asked.length, trusted.asked.length], [0, 0]);
    assert.equal(r1.aiFacts5.senderMx, null);
    assert.equal(r1.mailRecords, null);
    // A reader that never answers doesn't hold the email up past the wait (unknown then).
    const t0 = Date.now();
    const stuck = await analyze(await readMessage(raw()), Object.assign({}, ctx, { mailRecords: { lookup: () => new Promise(() => {}) } }));
    assert.ok(Date.now() - t0 < 8000);
    assert.equal(stuck.aiFacts5.senderMx, null);
});

test('the pipeline: mailRecords and aiFacts5.senderMx on the record, the same decision; measured in Proposed weights', async (t) => {
    const was = E.model.analyze;
    E.model.analyze = async () => ({ probability: 0.97, reasons: [], model: 'phish-tiny', version: 'test' });
    t.after(() => { E.model.analyze = was; });
    const now = Date.UTC(2026, 11, 5, 15);
    const raws = new Map();
    const gmail = {
        raw: async (u, id) => ({ id, threadId: 't', labelIds: ['INBOX'], internalDate: now, raw: raws.get(`${u}|${id}`) }),
        threadInfo: async () => ({ size: 1, readerWrote: false }), labelId: async (u, l) => `L_${l}`, modify: async () => ({})
    };
    const run = async (intel) => {
        const store = new MemoryStore();
        const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: 'monitor' }), store, gmail, intel, log: silent, now: () => now });
        const id = `m${++n}`;
        raws.set(`${PAT}|${id}`, raw({ from: 'billing@nomail-madeup.example', dmarc: 'none', replyTo: 'desk@nullmx-madeup.example' }));
        await svc.judge(PAT, { id, threadId: 't', labelIds: ['INBOX'], internalDate: now }, await readMessage(raws.get(`${PAT}|${id}`)));
        return { svc, store, rec: (await store.listRecords({ sinceMs: 0 }))[0] };
    };
    const off = await run({});
    const d = reader();
    const on = await run({ mailRecords: d.r });
    assert.ok(off.rec && on.rec, 'both recorded');
    assert.deepEqual([on.rec.action, on.rec.score, on.rec.status, on.rec.trigger], [off.rec.action, off.rec.score, off.rec.status, off.rec.trigger], 'the same decision');
    assert.deepEqual(on.rec.signals.filter(s => s.kind === 'sender-no-mx').map(s => s.weight), [0]);
    assert.deepEqual(on.rec.mailRecords, { sender: { domain: 'nomail-madeup.example', mail: false, why: 'none' }, replyTo: [{ domain: 'nullmx-madeup.example', mail: false, why: 'null-mx' }], bimi: null });
    assert.equal(on.rec.aiFacts5.senderMx, false);
    assert.equal(off.rec.aiFacts5.senderMx, null);
    assert.equal(off.rec.mailRecords, undefined);
    assert.equal(CF.cleanFacts5(on.rec.aiFacts5, { forExport: true }).senderMx, false, 'the export keeps it');
    // Health: a measured sign (weight 0) is kept for Signs on false alarms and Proposed weights.
    const { slimmer } = require('../src/dashboard/cache');
    const slim = slimmer()(Object.assign({}, on.rec, { markedBy: `it.madeup@${ORG}`, falseAlarm: false }));
    assert.ok(slim.signals.some(s => s.kind === 'sender-no-mx'), 'the dashboard keeps the measured sign');
    assert.ok(slim.answerSigns.some(s => s.k === 'sender-no-mx' && s.w === 0), 'and the proposal counts it');
});
