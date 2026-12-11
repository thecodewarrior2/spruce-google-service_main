'use strict';
// (0.6.145) How an email reached Gmail (src/engine/route.js): the delivering server, a signed email re-sent to others, a
// signature that leaves out what the reader sees, and that server's lookups. All emails here are made up.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const R = require('../src/engine/route');
const { createSpamhaus } = require('../src/intel/spamhaus');
const { createFeeds } = require('../src/intel/feeds');
const { createHttp } = require('../src/intel/http');
const { MemoryStore } = require('../src/store/memory');
const { lumuIps } = require('../src/intel/lumu');
const { abusechFeeds } = require('../src/intel/abusech');

const E = spruce.load();
const ORG = 'maple-schools.example';
const CTX = { mailbox: `reader@${ORG}`, orgDomains: [ORG] };
const BODY = 'Hello,\nYour statement is ready.\n';
function signed({ to = `reader@${ORG}`, spf = 'pass', spfFrom = 'bounce@mail.bank.example', l = '', h = 'from:to:subject:date',
    relay = 'mail-out.bank.example (mail-out.bank.example. [203.0.113.10])', extra = '', t = 1796262000, replyTo = '', list = '', top = '' } = {}) {
    return Buffer.from(`Delivered-To: reader@${ORG}
${top}Received: from ${relay} by mx.google.com with ESMTPS id x1 for <reader@${ORG}>; Thu, 03 Dec 2026 01:44:10 +0000
Authentication-Results: mx.google.com;
 dkim=pass header.i=@bank.example header.s=s1 header.b=AbCdEf12;
 spf=${spf} smtp.mailfrom=${spfFrom};
 dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=bank.example
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=bank.example; s=s1; t=${t};${l}
 h=${h}; bh=xx; b=AbCdEf12345
From: Madeup Bank <alerts@bank.example>
To: ${to}
${replyTo}${list}Subject: Your statement
Date: Thu, 03 Dec 2026 01:44:00 +0000
Message-ID: <a1@bank.example>
Content-Type: text/plain

${BODY}${extra}`.replace(/\r?\n/g, '\r\n'));
}
const kinds = (r) => r.signals.filter(s => /^(route|dkim)-/.test(s.kind || '')).map(s => s.kind).sort();
const read = (raw) => readMessage(raw, { ownDomains: [ORG] });

test('the delivering server is read from Gmail\'s own Received line only', () => {
    // (0.6.180) In a real email's order: Gmail's line on top, the sender's own below it.
    const h = E.parseRawHeaders('Received: from mail-out.bank.example (mail-out.bank.example. [203.0.113.10]) by mx.google.com with ESMTPS id x; Thu, 03 Dec 2026 01:44:10 +0000\nReceived: from evil.example (evil.example [198.51.100.9]) by relay.example; Thu, 03 Dec 2026 01:00:00 +0000\n\n');
    assert.deepEqual(R.deliveringServer(h), { ip: '203.0.113.10', name: 'mail-out.bank.example', rdns: true, helo: 'mail-out.bank.example' });
    assert.equal(R.deliveringServer(E.parseRawHeaders('Received: by 2002:a05::1 with SMTP id x; Thu, 03 Dec 2026 01:44:10 +0000\n\n')), null);
    assert.equal(R.deliveringServer(E.parseRawHeaders('Received: from lan (lan [10.0.0.5]) by mx.google.com; Thu, 03 Dec 2026 01:44:10 +0000\n\n')), null, 'never a private address');
    assert.equal(R.reversedIp('198.51.100.7'), '7.100.51.198');
    assert.equal(R.reversedIp('2001:db8::1'), `1.${'0.'.repeat(23)}8.b.d.0.1.0.0.2`);
});

test('a company\'s signed mail from its own server: no route signs, the sender confirmed', async () => {
    const r = await analyze(await read(signed()), CTX);
    assert.deepEqual(kinds(r), []);
    assert.equal(r.verified, true);
    assert.deepEqual(r.route, { server: 'mail-out.bank.example', ip: '203.0.113.10', listed: [] });
});

test('a signed email for someone else, old, delivered by an unrelated server: measured (weight 0), nothing judged differently', async () => {
    const r = await analyze(await read(signed({ to: 'someone@elsewhere.example', spf: 'fail', spfFrom: 'x@relay.example',
        relay: 'smtp.relay.example (smtp.relay.example. [198.51.100.7])', t: 1795262000 })), CTX);
    assert.deepEqual(kinds(r), ['route-old-signature', 'route-resent-copy', 'route-unrelated-server']);
    assert.ok(r.signals.filter(s => /^route-/.test(s.kind)).every(s => s.weight === 0));
    assert.equal(r.verified, true);
    assert.deepEqual([...r.extraFacts.route].sort(), ['route-old-signature', 'route-resent-copy', 'route-unrelated-server']);
    // a mailing list's copy isn't a re-sent one
    const list = await analyze(await read(signed({ to: 'news@list.example', spf: 'fail', spfFrom: 'x@relay.example', relay: 'smtp.relay.example (smtp.relay.example. [198.51.100.7])', list: 'List-Id: <news.list.example>\n' })), CTX);
    assert.ok(!kinds(list).includes('route-resent-copy'));
});

test('text added after the signed length: the sender isn\'t confirmed, and it is a sign', async () => {
    const l = ` l=${Buffer.byteLength(BODY.replace(/\n/g, '\r\n'))};`;
    const f = await read(signed({ spf: 'none', spfFrom: 'x@relay.example', l, extra: 'URGENT: verify your account at https://bank-verify.example/login now.\n' }));
    assert.equal(f.auth.dmarc, 'none');
    assert.equal(f.auth.gmailDmarc, 'pass');
    assert.deepEqual(f.auth.tamper, ['dkim-appended']);
    const r = await analyze(f, CTX);
    assert.equal(r.verified, false);
    assert.deepEqual(kinds(r), ['dkim-appended']);
    // the same length limit with nothing after it, or with SPF confirming the sender: nothing
    assert.deepEqual(kinds(await analyze(await read(signed({ spf: 'none', spfFrom: 'x@relay.example', l })), CTX)), []);
    const spfOk = await read(signed({ l, extra: 'More text.\n' }));
    assert.equal(spfOk.auth.dmarc, 'pass');
});

test('a Reply-To or Subject the signature doesn\'t cover, with nothing else confirming the sender', async () => {
    // (0.6.223) A Reply-To above the sender's signature (added along the way): not confirmed. Below it, in the sender's own
    // headers, it counts as the sender's (test/reply-to-block-0.6.223.test.js).
    const f = await read(signed({ spf: 'none', spfFrom: 'x@relay.example', top: 'Reply-To: help@other.example\n' }));
    assert.equal(f.auth.dmarc, 'none');
    const r = await analyze(f, CTX);
    assert.deepEqual(kinds(r), ['dkim-unsigned-header']);
    assert.equal(r.signals.find(s => s.kind === 'dkim-unsigned-header').weight, 0);   // (0.6.169) shown, not counted (3 before)
    const subj = await analyze(await read(signed({ spf: 'none', spfFrom: 'x@relay.example', h: 'from:to:date' })), CTX);
    assert.equal(subj.signals.find(s => s.kind === 'dkim-unsigned-header').weight, 0);   // (0.6.169) shown, not counted (2 before)
    // covered by the signature: nothing
    assert.equal((await read(signed({ spf: 'none', spfFrom: 'x@relay.example', h: 'from:to:subject:reply-to:date', replyTo: 'Reply-To: help@bank.example\n' }))).auth.dmarc, 'pass');
    // (0.6.147) an unsigned Reply-To at the sender's own organization: replies go to the sender anyway, nothing
    const own = await read(signed({ spf: 'none', spfFrom: 'x@relay.example', replyTo: 'Reply-To: "Help desk" <help@news.bank.example>\n' }));
    assert.equal(own.auth.dmarc, 'pass');
    assert.deepEqual(kinds(await analyze(own, CTX)), []);
});

test('Spamhaus ZEN: the delivering server\'s address, one lookup, only the address sent', async () => {
    const asked = [];
    const resolver = { resolve4: async (n) => { asked.push(n); if (n.startsWith('7.100.51.198.')) return ['127.0.0.4']; const e = new Error('none'); e.code = 'ENOTFOUND'; throw e; } };
    const store = { incStats: async () => {}, getStats: async () => [], getCached: async () => null, setCached: async () => {} };
    const sh = createSpamhaus({ cfg: { spamhaus: true, spamhausDailyMax: 1000 }, store, resolver });
    sh.setKey({ get: async () => 'abcdefghijklmnopqrstuvwxyz', noteResult: async () => {} });
    assert.deepEqual(await sh.checkIp('198.51.100.7'), { codes: ['127.0.0.4'] });
    assert.deepEqual(await sh.checkIp('198.51.100.7'), { codes: ['127.0.0.4'] }, 'remembered');
    assert.deepEqual(asked, ['7.100.51.198.abcdefghijklmnopqrstuvwxyz.zen.dq.spamhaus.net']);
    const off = createSpamhaus({ cfg: { spamhaus: false, spamhausDailyMax: 1000 }, store, resolver });
    assert.equal(await off.checkIp('198.51.100.7'), null);
});

test('the lists of server addresses: ThreatFox\'s and Lumu\'s, public addresses only', () => {
    const feeds = createFeeds({ http: createHttp({ fetch: async () => { throw new Error('offline'); } }), store: new MemoryStore(), engine: E, log: { error() {}, warn() {} } });
    assert.deepEqual([...feeds.sanitize({ kind: 'ip' }, '198.51.100.7:443\n10.0.0.1:80\nnot-an-ip\n[2001:db8::5]:8080\n')], ['198.51.100.7', '2001:db8::5']);
    assert.ok(abusechFeeds({ cfg: {}, key: {}, http: {} }).some(f => f.id === 'threatfoxips' && f.kind === 'ip'));
    // (0.6.170) A "network-endpoint" offender is the district's own device that made the contact (Lumu's endpoint_ip), never
    // the adversary: not taken. A "network-location" one that is a server's address (with its port) is.
    assert.deepEqual(lumuIps({ items: [{ status: 'open', adversaryTypes: ['Malware'], incidentGroupingFields: { adversary: '198.51.100.20' }, offendersSamples: [{ type: 'network-endpoint', name: 'HOST1', endpoint_ip: '198.51.100.21', value: '198.51.100.21:443' }, { type: 'network-location', value: 'bad.example' }, { type: 'network-location', value: '198.51.100.24:8443' }] },
        { status: 'open', adversaryTypes: ['Spam'], incidentGroupingFields: { adversary: '198.51.100.22' } }] }), ['198.51.100.20', '198.51.100.24']);
});

test('a listed delivering server is shown and measured (weight 0)', async () => {
    const intel = { spamhaus: { checkIp: async () => ({ codes: ['127.0.0.4'] }), checkDomains: async () => new Map() }, feeds: { ipHit: async (ip) => (ip === '203.0.113.10' ? 'ThreatFox server addresses (abuse.ch)' : null), domainHit: async () => null, urlHit: async () => null, addressHit: async () => null } };
    const r = await analyze(await read(signed()), Object.assign({ intel }, CTX));
    const s = r.signals.find(x => x.kind === 'route-server-listed');
    assert.ok(s && s.weight === 0, JSON.stringify(r.signals));
    assert.match(s.text, /Spamhaus XBL/);
    assert.deepEqual(r.route.listed.sort(), ['Spamhaus XBL (hijacked or infected computers)', 'ThreatFox server addresses (abuse.ch)']);
});
