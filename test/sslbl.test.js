'use strict';
// 0.6.224: abuse.ch's SSL Blacklist: botnet control servers' addresses and the certificates they use. A link, the sender's
// domain or the server that delivered the email on it counts (5). Every address, host and fingerprint here is made up
// (documentation addresses, .example hosts).
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { column, isSslbl, sslblFeeds } = require('../src/intel/sslbl');
const { createFeeds } = require('../src/intel/feeds');
const { MemoryStore } = require('../src/store/memory');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const C2_IP = '198.51.100.23', C2_CERT = 'ab'.repeat(20);
const IPS = 'SSL Blacklist botnet control servers (abuse.ch)', CERTS = 'SSL Blacklist certificates (abuse.ch)';

test('the list: the CSV read by column, the fingerprints and addresses cleaned', async () => {
    const certCsv = '# comment\n2026-12-01 10:00:00,' + C2_CERT + ',Madeup C&C\n2026-12-01 11:00:00,' + 'CD:'.repeat(19) + 'CD,Other C&C\n';
    assert.equal(column(certCsv, 1).split('\n').length, 2);
    const feeds = createFeeds({ http: {}, store: new MemoryStore(), engine: E });
    // (0.6.231) Only the certificates: abuse.ch retired the servers' address list on 2025-01-03 (no entries, so it "failed" daily).
    const lists = sslblFeeds({ cfg: {}, http: {} });
    assert.deepEqual(lists.map(l => l.id), ['sslblcerts']);
    const [certs] = lists;
    assert.deepEqual([certs.kind, certs.enabled(), sslblFeeds({ cfg: { sslblLists: false }, http: {} })[0].enabled()], ['cert', true, false]);
    assert.deepEqual([...feeds.sanitize(certs, column(certCsv, 1))], [C2_CERT, 'cd'.repeat(20)], 'lower-case, no colons');
    assert.ok(isSslbl(IPS) && isSslbl(CERTS) && !isSslbl('ThreatFox server addresses (abuse.ch)'));
});

// The lookups, made up: Cloudflare's answer with each site's address; the lists know one botnet server and one certificate.
const intelOf = ({ addresses = {} } = {}) => ({
    threats: { enabled: { safeBrowsing: false }, checkUrls: async () => new Map(),
        checkHosts: async (hosts) => new Map(hosts.map(h => [h, { verdict: 'clean', by: 'Cloudflare Security', ips: [addresses[h] || '203.0.113.7'] }])) },
    feeds: { urlHit: async () => null, addressHit: async () => null, domainHit: async () => null, ipHit: async (ip) => (ip === C2_IP ? IPS : null),
        ipLists: async (ip) => (ip === C2_IP ? ['ThreatFox server addresses (abuse.ch)', IPS] : []), certHit: async (c) => (c === C2_CERT ? CERTS : null) },
    rdap: { ageDays: async () => 4000 }
});
const mail = ({ from = 'news@shop-madeup.example', link = 'https://files.shop-madeup.example/get', received = '' } = {}) => readMessage(Buffer.from([
    ...(received ? [received] : []), `From: Madeup Shop <${from}>`, `To: ${USER}`, 'Subject: Your order', 'Message-ID: <o1@shop-madeup.example>',
    `Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=${from.split('@')[1]}`, 'Content-Type: text/html; charset=utf-8', '',
    `<p>Your order is ready.</p><p><a href="${link}">Get your receipt</a></p>`].join('\r\n')));
const judge = async (raw, intel, extra = {}) => analyze(await raw, Object.assign({ mailbox: USER, orgDomains: [ORG], intel }, extra));

test('a link whose site is at a botnet control server\'s address: dangerous (5), the link named', async () => {
    const r = await judge(mail(), intelOf({ addresses: { 'files.shop-madeup.example': C2_IP } }));
    const sign = r.signals.find(s => s.kind === 'dangerous-links');
    assert.equal(sign.weight, 5);
    assert.match(sign.text, /botnet control server's address, 198\.51\.100\.23 \(SSL Blacklist botnet control servers \(abuse\.ch\)\)/);
    assert.match(sign.text, /The link: "Get your receipt", which goes to files\.shop-madeup\.example/, 'which link');
    const clean = await judge(mail(), intelOf());
    assert.ok(!clean.signals.some(s => s.kind === 'dangerous-links'));
});

test('the sender\'s domain at a botnet control server\'s address: a sign of 5', async () => {
    const r = await judge(mail({ link: 'https://other-site.example/x' }), intelOf({ addresses: { 'shop-madeup.example': C2_IP } }));
    const s = r.signals.find(x => x.kind === 'sender-domain-c2');
    assert.equal(s.weight, 5);
    assert.match(s.text, /shop-madeup\.example is at a botnet control server's address/);
});

test('the server that delivered it to Gmail on the SSL Blacklist: counted (5); on another list only: measured', async () => {
    const recv = (ip) => `Received: from mail.shop-madeup.example (mail.shop-madeup.example. [${ip}]) by mx.google.com with ESMTPS id m1 for <${USER}>; Mon, 1 Dec 2026 10:00:00 -0800 (PST)`;
    const r = await judge(mail({ received: recv(C2_IP) }), intelOf());
    const s = r.signals.find(x => x.kind === 'route-server-c2');
    assert.ok(s, JSON.stringify(r.signals.map(x => x.kind)));
    assert.equal(s.weight, 5);
    assert.equal(r.signals.find(x => x.kind === 'route-server-listed').weight, 0, 'ThreatFox alone: still measured');
});

test('a link whose server showed a certificate botnets use (Follow links): dangerous', async () => {
    const follow = { PER_EMAIL: 5, mode: 'short', eligible: () => true, follow: async () => ({ final: null, hops: ['files.shop-madeup.example'], certs: [{ host: 'files.shop-madeup.example', sha1: C2_CERT }] }) };
    const r = await judge(mail(), intelOf(), { follow });
    const sign = r.signals.find(s => s.kind === 'dangerous-links');
    assert.ok(sign, JSON.stringify(r.signals.map(x => x.kind)));
    assert.match(sign.text, /showed a certificate botnet control servers use \(SSL Blacklist certificates \(abuse\.ch\)\)/);
});

test('a user name before the site is dangerous only when it pretends to be a site or a brand', () => {
    const sev = (u) => E.linkProblemSeverity(E.detectLinkProblem('Open', u, u, new Set()));
    assert.equal(sev('https://paypal.com@login-review.example/x'), 'danger');
    assert.equal(sev('https://www.bank.example@login-review.example/'), 'danger');
    assert.equal(sev('https://microsoft@login-review.example/'), 'danger', 'a brand\'s name');
    assert.equal(sev('https://jdoe@files.vendor.example/share'), 'caution', 'an ordinary user name: not counted');
    assert.equal(sev('https://user:pass@ftp.vendor.example/'), 'caution');
});
