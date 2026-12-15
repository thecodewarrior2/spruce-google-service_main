'use strict';
// 0.6.140: Google Safe Browsing's Update API. Google's lists (hash prefixes) are downloaded and kept here; a link is checked
// against them, and Google is asked only for the full hashes of a prefix that matches (never the link). A stand-in for
// Google below; every address is made up.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const S = require('../src/intel/sbupdate');
const { createThreats } = require('../src/intel/threats');
const { createHttp } = require('../src/intel/http');
const { MemoryStore } = require('../src/store/memory');
const spruce = require('../src/engine/spruce');

const E = spruce.load();
const KEY = 'made-up-test-key-0123456789abcdefghij';
const sha = (s) => crypto.createHash('sha256').update(s).digest();
const json = (body, status = 200) => ({ ok: status < 400, status, json: async () => body, text: async () => JSON.stringify(body), headers: { get: () => null } });

test('Google\'s form of an address: its published examples', () => {
    const cases = [
        ['http://host/%25%32%35', 'http://host/%25'], ['http://host/%25%32%35%25%32%35', 'http://host/%25%25'], ['http://host/%2525252525252525', 'http://host/%25'],
        ['http://host/asdf%25%32%35asd', 'http://host/asdf%25asd'], ['http://host/%%%25%32%35asd%%', 'http://host/%25%25%25asd%25%25'], ['http://www.google.com/', 'http://www.google.com/'],
        ['http://%31%36%38%2e%31%38%38%2e%39%39%2e%32%36/%2E%73%65%63%75%72%65/%77%77%77%2E%65%62%61%79%2E%63%6F%6D/', 'http://168.188.99.26/.secure/www.ebay.com/'],
        ['http://195.127.0.11/uploads/%20%20%20%20/.verify/.eBaysecure=updateuserdataxplimnbqmn-xplmvalidateinfoswqpcmlx=hgplmcx/', 'http://195.127.0.11/uploads/%20%20%20%20/.verify/.eBaysecure=updateuserdataxplimnbqmn-xplmvalidateinfoswqpcmlx=hgplmcx/'],
        ['http://host%23.com/%257Ea%2521b%2540c%2523d%2524e%25f%255E00%252611%252A22%252833%252944_55%252B', 'http://host%23.com/~a!b@c%23d$e%25f^00&11*22(33)44_55+'],
        ['http://3279880203/blah', 'http://195.127.0.11/blah'], ['http://www.google.com/blah/..', 'http://www.google.com/'], ['www.google.com/', 'http://www.google.com/'],
        ['www.google.com', 'http://www.google.com/'], ['http://www.evil.com/blah#frag', 'http://www.evil.com/blah'], ['http://www.GOOgle.com/', 'http://www.google.com/'],
        ['http://www.google.com.../', 'http://www.google.com/'], ['http://www.google.com/foo\tbar\rbaz\n2', 'http://www.google.com/foobarbaz2'], ['http://www.google.com/q?', 'http://www.google.com/q?'],
        ['http://www.google.com/q?r?', 'http://www.google.com/q?r?'], ['http://www.google.com/q?r?s', 'http://www.google.com/q?r?s'], ['http://evil.com/foo#bar#baz', 'http://evil.com/foo'],
        ['http://evil.com/foo;', 'http://evil.com/foo;'], ['http://evil.com/foo?bar;', 'http://evil.com/foo?bar;'], ['http://\x01.com/', 'http://%01.com/'],
        ['http://notrailingslash.com', 'http://notrailingslash.com/'], ['http://www.gotaport.com:1234/', 'http://www.gotaport.com/'], ['  http://www.google.com/  ', 'http://www.google.com/'],
        ['http:// leadingspace.com/', 'http://%20leadingspace.com/'], ['http://%20leadingspace.com/', 'http://%20leadingspace.com/'], ['%20leadingspace.com/', 'http://%20leadingspace.com/'],
        ['https://www.securesite.com/', 'https://www.securesite.com/'], ['http://host.com/ab%23cd', 'http://host.com/ab%23cd'], ['http://host.com//twoslashes?more//slashes', 'http://host.com/twoslashes?more//slashes']
    ];
    for (const [a, b] of cases) assert.equal(S.canonicalUrl(a), b, JSON.stringify(a));
    // (and what isn't a web address; a user name and a port left out)
    assert.equal(S.canonicalUrl('mailto:someone@maple-schools.example'), null);
    assert.equal(S.canonicalUrl('https://user:pw@login.madeup-bank.example:8443/a'), 'https://login.madeup-bank.example/a');
    assert.equal(S.canonicalUrl('http://0xc3.0177.0.11/'), 'http://195.127.0.11/');
});

test('the expressions hashed for a link (Google\'s examples)', () => {
    assert.deepEqual(S.expressions('http://a.b.c/1/2.html?param=1').sort(), ['a.b.c/1/2.html?param=1', 'a.b.c/1/2.html', 'a.b.c/', 'a.b.c/1/', 'b.c/1/2.html?param=1', 'b.c/1/2.html', 'b.c/', 'b.c/1/'].sort());
    assert.deepEqual(S.expressions('http://a.b.c.d.e.f.g/1.html').sort(), ['a.b.c.d.e.f.g/1.html', 'a.b.c.d.e.f.g/', 'c.d.e.f.g/1.html', 'c.d.e.f.g/', 'd.e.f.g/1.html', 'd.e.f.g/', 'e.f.g/1.html', 'e.f.g/', 'f.g/1.html', 'f.g/'].sort());
    assert.deepEqual(S.expressions('http://1.2.3.4/1/').sort(), ['1.2.3.4/1/', '1.2.3.4/'].sort());
    assert.deepEqual(S.expressions('http://a.b.c/1/2/3/4/5/6/7.html').filter(x => x.startsWith('a.b.c')).sort(), ['a.b.c/1/2/3/4/5/6/7.html', 'a.b.c/', 'a.b.c/1/', 'a.b.c/1/2/', 'a.b.c/1/2/3/'].sort());
    assert.ok(S.expressions('https://w.x.y.z.madeup.example/a/b/c/d/e/f.html?q=1').length <= 30);
});

// Google's checksum, computed here independently: every prefix (of any length) sorted byte by byte, joined, SHA-256.
const sumOf = (prefixes) => crypto.createHash('sha256').update(Buffer.concat([...prefixes].sort(Buffer.compare))).digest('base64');
const raw = (prefixes, size) => ({ compressionType: 'RAW', rawHashes: { prefixSize: size, rawHashes: Buffer.concat(prefixes).toString('base64') } });

test('a list: a whole download, then changes (removals by their place, additions of any length), checked against Google\'s checksum', () => {
    const p4 = [0, 1, 2, 3, 4, 5].map(i => sha(`made-up-${i}`).subarray(0, 4));
    const longs = [sha('made-up-0').subarray(0, 6), sha('made-up-long').subarray(0, 8)];   // (one starts with a 4-byte one)
    let list = S.applyUpdate(S.emptyList(), { responseType: 'FULL_UPDATE', additions: [raw(p4, 4), raw([longs[0]], 6), raw([longs[1]], 8)], newClientState: 's1' });
    let all = [...p4, ...longs];
    assert.equal(list.count, 8);
    assert.equal(S.checksumOf(list), sumOf(all));
    // Remove the 2nd and 5th prefixes of Google's order; add two.
    const order = [...all].sort(Buffer.compare);
    const gone = [order[1], order[4]];
    const added = [sha('made-up-new-a').subarray(0, 4), sha('made-up-new-b').subarray(0, 4)];
    list = S.applyUpdate(list, { responseType: 'PARTIAL_UPDATE', removals: [{ compressionType: 'RAW', rawIndices: { indices: [1, 4] } }], additions: [raw(added, 4)], newClientState: 's2' });
    all = [...all.filter(x => !gone.includes(x)), ...added];
    assert.equal(S.checksumOf(list), sumOf(all));
    assert.equal(list.state, 's2');
    // Kept and read back the same; a full hash found by any of its prefixes.
    const back = S.decode(S.encode(list), 's2');
    assert.equal(S.checksumOf(back), S.checksumOf(list));
    for (const x of all) assert.ok(S.hasPrefix(back, Buffer.concat([x, Buffer.alloc(32 - x.length)])), x.toString('hex'));
    assert.equal(S.hasPrefix(back, sha('made-up-not-listed')), 0);
    assert.throws(() => S.applyUpdate(list, { responseType: 'PARTIAL_UPDATE', additions: [{ compressionType: 'RICE', riceHashes: {} }] }), /unknown compression/);
});

// Google, as far as these tests need it: two lists; what's listed is a set of expressions per list; each update hands out
// the changes since the client's state. Every request is noted (what was sent).
function fakeGoogle() {
    const listed = { SOCIAL_ENGINEERING: new Set(['phish-page.madeup.example/', 'good-school.madeup.example/hacked/login.html']), MALWARE: new Set(['bad-download.madeup.example/']) };
    const extraPrefixes = { SOCIAL_ENGINEERING: [], MALWARE: [] };     // a prefix with no full hash of ours behind it
    const versions = { SOCIAL_ENGINEERING: [], MALWARE: [] };          // each state's prefixes
    const calls = [];
    let lookups = 0, corrupt = false, refuse = 0;
    const prefixesOf = (t) => [...[...listed[t]].map(x => sha(x).subarray(0, 4)), ...extraPrefixes[t]].filter((x, i, a) => a.findIndex(y => y.equals(x)) === i);
    const snapshot = (t) => { versions[t].push(prefixesOf(t)); return `${t}-v${versions[t].length}`; };
    const fetch = async (url, init = {}) => {
        const body = init.body ? JSON.parse(init.body) : null;
        calls.push({ url: String(url), body });
        if (refuse) { refuse--; return json({ error: { code: 503, message: 'unavailable' } }, 503); }
        if (/threatLists$/.test(url)) return json({ threatLists: [
            { threatType: 'MALWARE', platformType: 'ANY_PLATFORM', threatEntryType: 'URL' }, { threatType: 'SOCIAL_ENGINEERING', platformType: 'ANY_PLATFORM', threatEntryType: 'URL' },
            { threatType: 'MALWARE', platformType: 'WINDOWS', threatEntryType: 'URL' }, { threatType: 'SOCIAL_ENGINEERING', platformType: 'ANY_PLATFORM', threatEntryType: 'IP_RANGE' }] });
        if (/threatListUpdates:fetch$/.test(url)) {
            return json({ minimumWaitDuration: '1500s', listUpdateResponses: body.listUpdateRequests.map(r => {
                const t = r.threatType, now = prefixesOf(t);
                const m = /-v(\d+)$/.exec(r.state || '');
                const state = snapshot(t);
                const out = { threatType: t, platformType: r.platformType, threatEntryType: 'URL', newClientState: state, checksum: { sha256: corrupt === t ? sumOf([sha('wrong').subarray(0, 4)]) : sumOf(now) } };
                if (!m) return Object.assign(out, { responseType: 'FULL_UPDATE', additions: [raw(now, 4)] });
                const before = versions[t][Number(m[1]) - 1], order = [...before].sort(Buffer.compare);
                const removals = order.map((x, i) => (now.some(y => y.equals(x)) ? -1 : i)).filter(i => i >= 0);
                const additions = now.filter(x => !before.some(y => y.equals(x)));
                return Object.assign(out, { responseType: 'PARTIAL_UPDATE' }, removals.length ? { removals: [{ compressionType: 'RAW', rawIndices: { indices: removals } }] } : {}, additions.length ? { additions: [raw(additions, 4)] } : {});
            }) });
        }
        if (/fullHashes:find$/.test(url)) {
            const asked = body.threatInfo.threatEntries.map(e => Buffer.from(e.hash, 'base64'));
            const matches = [];
            for (const t of Object.keys(listed)) for (const x of listed[t]) { const h = sha(x); if (asked.some(p => h.subarray(0, p.length).equals(p))) matches.push({ threatType: t, platformType: 'ANY_PLATFORM', threatEntryType: 'URL', threat: { hash: h.toString('base64') }, cacheDuration: '300s' }); }
            return json({ matches, negativeCacheDuration: '300s' });
        }
        if (/threatMatches:find$/.test(url)) { lookups++; return json({ matches: [] }); }
        return json({ error: { message: 'unknown' } }, 404);
    };
    return { fetch, calls, listed, extraPrefixes, get lookups() { return lookups; }, set corrupt(v) { corrupt = v; }, set refuse(v) { refuse = v; } };
}
function setup() {
    const g = fakeGoogle(), store = new MemoryStore();
    let now = Date.UTC(2026, 11, 2, 15);
    const http = createHttp({ fetch: g.fetch });
    const cfg = { cloudflareThreats: false, safeBrowsing: true, safeBrowsingKey: KEY };
    const lists = S.createSbLists({ http, store, key: async () => KEY, now: () => now, log: { error() {} } });
    const threats = createThreats({ http, cfg, engine: E, store, sbLists: lists, now: () => now });
    return { g, store, lists, threats, clock: { get now() { return now; }, add(ms) { now += ms; } },
        // (a new instance, sharing the store)
        another: () => S.createSbLists({ http, store, key: async () => KEY, now: () => now, log: { error() {} } }) };
}
const L = (...urls) => urls.map(url => ({ url, text: 'x' }));

test('links checked against the lists kept here: nothing sent for a clean link, a prefix only for a listed one, never the link', async () => {
    const t = setup();
    // Before the first download: the Lookup API, as before.
    assert.equal(await t.lists.check(['https://fine.madeup.example/']), null);
    const up = await t.lists.update();
    assert.deepEqual(up.updated.sort(), ['MALWARE_ANY_PLATFORM', 'SOCIAL_ENGINEERING_ANY_PLATFORM'], 'the URL lists for any platform only');
    assert.equal(up.entries, 3);
    const requests = t.g.calls.length;
    const links = L('https://fine.madeup.example/news', 'https://phish-page.madeup.example/login?u=1', 'http://good-school.madeup.example/hacked/login.html#x',
        'http://good-school.madeup.example/calendar.html', 'https://bad-download.madeup.example/setup.exe');
    const r = await t.threats.checkUrls(links);
    assert.deepEqual(links.map(l => r.get(l.url).verdict), ['clean', 'unsafe', 'unsafe', 'clean', 'unsafe']);
    assert.match(r.get(links[1].url).reason, /phishing or a deceptive site/);
    assert.match(r.get(links[4].url).reason, /malware/);
    assert.equal(r.get(links[0].url).from, undefined, '(the answer as the Lookup API\'s)');
    const sent = t.g.calls.slice(requests);
    assert.equal(t.g.lookups, 0, 'the Lookup API isn\'t asked');
    assert.deepEqual(sent.map(c => c.url.split('/').pop()), ['fullHashes:find'], 'one request, for the prefixes found');
    const body = JSON.stringify(sent[0].body);
    for (const host of ['fine.madeup', 'phish-page', 'good-school', 'bad-download']) assert.ok(!body.includes(host), `no address sent (${host})`);
    assert.ok(sent[0].body.threatInfo.threatEntries.every(e => Buffer.from(e.hash, 'base64').length === 4), 'only 4-byte prefixes');
    // Google's answer kept: asked again, nothing is sent.
    await t.threats.checkUrls(L('https://phish-page.madeup.example/other'));
    assert.equal(t.g.calls.length, requests + 1);
    // A prefix that matches a link's but no full hash of it (another address): asked once, clean.
    const t2 = setup();
    t2.g.extraPrefixes.SOCIAL_ENGINEERING.push(sha('fine.madeup.example/').subarray(0, 4));
    await t2.lists.update();
    const n = t2.g.calls.length;
    assert.equal((await t2.threats.checkUrls(L('https://fine.madeup.example/'))).get('https://fine.madeup.example/').verdict, 'clean');
    assert.equal(t2.g.calls.length, n + 1);
    // Google not answering the full-hash request: "not checked", never clean.
    const t3 = setup();
    t3.g.extraPrefixes.SOCIAL_ENGINEERING.push(sha('fine.madeup.example/').subarray(0, 4));
    await t3.lists.update();
    t3.g.refuse = 3;
    assert.equal((await t3.threats.checkUrls(L('https://fine.madeup.example/'))).get('https://fine.madeup.example/').verdict, 'unknown');
});

test('updates: only the changes; another instance loads the shared copy; a copy that doesn\'t match is downloaded whole again; an old copy isn\'t used', async () => {
    const t = setup();
    await t.lists.update();
    assert.deepEqual(await t.lists.update(), { skipped: 'not due' }, 'Google\'s wait (and 30 minutes at least)');
    // Google lists a new page, and drops one.
    t.g.listed.SOCIAL_ENGINEERING.add('new-phish.madeup.example/');
    t.g.listed.SOCIAL_ENGINEERING.delete('phish-page.madeup.example/');
    t.clock.add(26 * 60 * 1000);
    assert.deepEqual(await t.lists.update(), { skipped: 'not due' }, '26 minutes: Google asked for 25, but 30 at least');
    t.clock.add(5 * 60 * 1000);
    const up = await t.lists.update();
    assert.equal(up.changed, 1, 'only the list that changed is written');
    const fetches = t.g.calls.filter(c => /threatListUpdates/.test(c.url));
    assert.ok(fetches[1].body.listUpdateRequests.every(r => r.state), 'the second asks from its state');
    const b = t.another();
    const r = await b.check(['https://new-phish.madeup.example/x', 'https://phish-page.madeup.example/']);
    assert.deepEqual([r.get('https://new-phish.madeup.example/x').verdict, r.get('https://phish-page.madeup.example/').verdict], ['unsafe', 'clean'], 'another instance, from the shared copy');
    // A copy that doesn't match Google's checksum: cleared; the Lookup API meanwhile; the next update downloads it whole.
    t.g.corrupt = 'MALWARE';
    t.clock.add(31 * 60 * 1000);
    t.g.listed.MALWARE.add('more-malware.madeup.example/');
    const bad = await t.lists.update();
    assert.equal(bad.again.length, 1);
    assert.match((await t.lists.status()).error, /checksum/);
    t.clock.add(6 * 60 * 1000);
    assert.equal(await t.lists.check(['https://fine.madeup.example/']), null, 'not used while a list is cleared');
    t.g.corrupt = false;
    t.clock.add(60 * 1000);
    const again = await t.lists.update();
    assert.ok(again.updated.length === 2 && !again.error);
    const last = t.g.calls.filter(c => /threatListUpdates/.test(c.url)).pop();
    assert.equal(last.body.listUpdateRequests.find(r => r.threatType === 'MALWARE').state, '', 'the cleared list asked for whole');
    t.clock.add(6 * 60 * 1000);
    assert.equal((await t.lists.check(['https://more-malware.madeup.example/a'])).get('https://more-malware.madeup.example/a').verdict, 'unsafe');
    // Not updated for 6 hours: not used (the Lookup API instead), and Status says why.
    t.g.refuse = 100;
    t.clock.add(7 * 60 * 60 * 1000);
    assert.ok((await t.lists.update()).error);
    t.clock.add(6 * 60 * 1000);
    assert.equal(await t.lists.check(['https://fine.madeup.example/']), null);
    const st = await t.lists.status();
    assert.equal(st.usable, false); assert.match(st.error, /HTTP 503/);
    t.g.refuse = 0;
    const before = t.g.lookups;
    await t.threats.checkUrls(L('https://fine.madeup.example/'));
    assert.equal(t.g.lookups, before + 1, 'the Lookup API, while the lists can\'t be used');
});

test('off, or without a key: nothing downloaded', async () => {
    const g = fakeGoogle(), store = new MemoryStore();
    const http = createHttp({ fetch: g.fetch });
    assert.deepEqual(await S.createSbLists({ http, store, key: async () => KEY, on: () => false }).update(), { skipped: 'Safe Browsing is off' });
    assert.deepEqual(await S.createSbLists({ http, store, key: async () => null }).update(), { skipped: 'no key' });
    assert.equal(g.calls.length, 0);
});

test('the worker: the lists downloaded at most every 30 minutes for the whole installation, only while Safe Browsing is on', async () => {
    const { Service } = require('../src/pipeline');
    const { loadConfig } = require('../src/config');
    const t = setup();
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', SAFE_BROWSING: 'on' });
    assert.equal(cfg.safeBrowsing, true);
    const svc = new Service({ cfg, store: t.store, gmail: {}, intel: { sbLists: t.lists }, now: () => t.clock.now, log: { error() {}, warn() {}, info() {} } });
    const first = await svc.sbListsStep();
    assert.equal(first.updated.length, 2);
    const n = t.g.calls.length;
    assert.equal(await svc.sbListsStep(), null, 'not due: not even the store is asked');
    t.clock.add(10 * 60 * 1000);
    assert.equal(await svc.sbListsStep(), null);
    t.clock.add(21 * 60 * 1000);
    assert.equal((await svc.sbListsStep()).updated.length, 2);
    assert.equal(t.g.calls.filter(c => /threatListUpdates/.test(c.url)).length, 2);
    assert.ok(t.g.calls.length > n);
    await svc.setPolicy('safeBrowsing', false, 'admin@maple-schools.example');
    assert.equal(cfg.safeBrowsing, false);
    t.clock.add(60 * 60 * 1000);
    assert.equal(await svc.sbListsStep(), null, 'off: nothing');
});

test('0.6.244: Google\'s full-hash answers are kept in the shared store: another instance (or one after a restart) doesn\'t ask again', async () => {
    const t = setup();
    await t.lists.update();
    const links = L('https://phish-page.madeup.example/login', 'https://fine.madeup.example/');
    const before = t.g.calls.length;
    const first = await t.threats.checkUrls(links);
    assert.equal(first.get(links[0].url).verdict, 'unsafe');
    assert.equal(t.g.calls.length, before + 1, 'Google asked once, for the prefix');
    // A new instance (an update, a restart, another copy of the service) with empty memory, the same store.
    const other = t.another();
    const r = await other.check([links[0].url, 'https://phish-page.madeup.example/other']);
    assert.deepEqual([...r.values()].map(x => x.verdict), ['unsafe', 'unsafe']);
    assert.match(r.get(links[0].url).reason, /phishing or a deceptive site/);
    assert.equal(t.g.calls.length, before + 1, 'answered from the store: nothing more sent to Google');
    // Kept by the prefix only: the store holds no address.
    const kept = JSON.stringify([...t.store.cached].filter(([k]) => k.startsWith('sbfh|')));
    assert.ok(kept.length > 20 && !/phish-page|madeup/.test(kept), 'only fingerprints in the store');
    // Once Google's answer runs out (300 s here), it is asked again.
    t.clock.add(301 * 1000);
    const fresh = t.another();
    await fresh.check([links[0].url]);
    assert.equal(t.g.calls.length, before + 2);
});
