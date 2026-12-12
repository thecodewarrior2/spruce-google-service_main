'use strict';
// 0.6.237: a new storefront with sale wording, a delivery in a carrier's name from elsewhere, a tracking number with a wrong
// check digit (0.5 each, from outside only), and the Tranco list of the most visited sites. Every name, address, domain and
// number here is made up (the valid tracking numbers are built with the carriers' published check-digit formulas).
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const C = require('../src/engine/commerce');
const { createTranco, domainsOf, ID_URL } = require('../src/intel/tranco');
const { MemoryStore } = require('../src/store/memory');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const mail = ({ from = 'Deals <news@outlet-madeup.example>', subject = 'Sale', body, dmarc = 'pass' }) => Buffer.from([`From: ${from}`, `To: ${USER}`, `Subject: ${subject}`,
    'Message-ID: <c237@outlet-madeup.example>', `Authentication-Results: mx.google.com; dkim=${dmarc}; spf=${dmarc}; dmarc=${dmarc} header.from=${from.replace(/.*@|>.*/g, '')}`,
    'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', body].join('\r\n'));
const intelWith = (ages, tranco) => ({
    threats: { enabled: { safeBrowsing: false }, checkHosts: async (hosts) => new Map(hosts.map(h => [h, { verdict: 'clean' }])), checkUrls: async () => new Map() },
    rdap: { ageDays: async (d) => (d in ages ? ages[d] : null) },
    tranco: tranco ? { lookupFn: async () => (d) => tranco[d] || null } : null
});
const judge = async (raw, extra = {}) => analyze(await readMessage(raw), Object.assign({ mailbox: USER, orgDomains: [ORG] }, extra));
const sign = (r, kind) => r.signals.find(x => x.kind === kind);

// A valid UPS number: the check digit computed by the published formula.
function upsWithCheck(body15) {
    let sum = 0;
    for (let i = 0; i < 15; i++) { const c = body15[i]; const v = /\d/.test(c) ? Number(c) : (c.charCodeAt(0) - 63) % 10; sum += i % 2 === 1 ? v * 2 : v; }
    return `1Z${body15}${(10 - (sum % 10)) % 10}`;
}
function uspsWithCheck(body21) {
    let sum = 0;
    for (let i = 0; i < 21; i++) sum += Number(body21[i]) * ((20 - i) % 2 === 0 ? 3 : 1);
    return `${body21}${(10 - (sum % 10)) % 10}`;
}

test('check digits: the published UPS sample passes, a changed digit fails; USPS 22 digits and international S10', () => {
    assert.equal(C.upsValid('1Z999AA10123456784'), true, "UPS's own documented sample");
    assert.equal(C.upsValid('1Z999AA10123456785'), false);
    const u = upsWithCheck('4X7Q20M83911505');
    assert.equal(C.upsValid(u), true);
    const p = uspsWithCheck('940011189922319742849');
    assert.equal(C.mod10Valid(p), true);
    assert.equal(C.mod10Valid(p.slice(0, -1) + String((Number(p.slice(-1)) + 1) % 10)), false);
    assert.equal(C.s10Valid('XX123456785US'), true);
    assert.equal(C.s10Valid('XX123456781US'), false);
    assert.equal(C.upsValid('not a number'), null);
});

test('tracking number: 0.5 when a named carrier\'s number has a wrong check digit; nothing for a valid one, an unnamed carrier, or inside', () => {
    const bad = C.trackingNumberSigns({ bodyText: 'Your UPS package 1Z999AA10123456785 is held at the depot.' });
    assert.equal(bad.length, 1);
    assert.equal(bad[0].weight, 0.5);
    assert.equal(bad[0].kind, 'tracking-number-invalid');
    assert.deepEqual(C.trackingNumberSigns({ bodyText: `Your UPS package ${upsWithCheck('4X7Q20M83911505')} is on its way.` }), []);
    const p = uspsWithCheck('940011189922319742849');
    assert.deepEqual(C.trackingNumberSigns({ bodyText: `USPS tracking: ${p.replace(/(\d{4})(?=\d)/g, '$1 ')}` }), [], 'a valid number written in groups');
    const wrongUsps = p.slice(0, -1) + String((Number(p.slice(-1)) + 3) % 10);
    assert.equal(C.trackingNumberSigns({ bodyText: `USPS tracking: ${wrongUsps}` }).length, 1);
    assert.deepEqual(C.trackingNumberSigns({ bodyText: 'Reference 1Z999AA10123456785 for your records.' }), [], 'no carrier named');
    assert.deepEqual(C.trackingNumberSigns({ bodyText: 'UPS 1Z999AA10123456785', inside: true }), []);
});

test('delivery in a carrier\'s name: 0.5 from elsewhere with a fee or a package you didn\'t order; not the carrier, not a store\'s tracking link', () => {
    const regE = { registrableDomain: (h) => E.registrableDomain(h) };
    const scam = C.deliveryScamSigns(regE, { subject: 'USPS: your package is on hold', bodyText: 'We could not deliver your package because the address is incomplete. Pay the $1.99 redelivery fee here.', senderAddress: 'notice@parcel-desk-madeup.example', urls: ['https://usps-redeliver-madeup.top/pay'] });
    assert.equal(scam.length, 1);
    assert.equal(scam[0].weight, 0.5);
    assert.equal(scam[0].kind, 'delivery-mismatch');
    assert.match(scam[0].text, /USPS/);
    const brush = C.deliveryScamSigns(regE, { bodyText: 'Amazon: claim your free package today, reply with your address.', senderAddress: 'gifts@prize-madeup.example', urls: [] });
    assert.equal(brush.length, 1, 'brushing: a package you didn\'t order');
    // A link to the carrier's own site, a store's shipping note with the carrier's tracking link, no fee, no carrier named.
    assert.deepEqual(C.deliveryScamSigns(regE, { bodyText: 'Your package delivery failed. A redelivery fee may apply.', senderAddress: 'notices@courier-madeup.example', urls: ['https://www.ups.com/track'] }), []);
    assert.deepEqual(C.deliveryScamSigns(regE, { bodyText: 'Your order shipped via UPS. Delivery is pending; card ending 0000 was charged.', senderAddress: 'orders@bookshop-madeup.example', urls: ['https://www.ups.com/track?n=1'] }), []);
    assert.deepEqual(C.deliveryScamSigns(regE, { bodyText: 'Your UPS delivery failed. We will try again tomorrow.', senderAddress: 'x@courier-madeup.example', urls: ['https://courier-madeup.example/'] }), [], 'no fee');
    assert.deepEqual(C.deliveryScamSigns(regE, { bodyText: 'Your package delivery failed. Pay the redelivery fee.', senderAddress: 'x@courier-madeup.example', urls: ['https://courier-madeup.example/'] }), [], 'no carrier named');
    assert.deepEqual(C.deliveryScamSigns(regE, { bodyText: 'USPS: package on hold, pay the redelivery fee.', senderAddress: 'x@courier-madeup.example', urls: ['https://pay-madeup.example/'], inside: true }), []);
});

test('new storefront: 0.5 for a young shop link with sale wording; not an old one, not a popular one (Tranco), not without sale wording', async () => {
    const body = '<p>Store closing! Everything 80% off, today only.</p><p><a href="https://outlet-madeup.shop/collections/all">Shop now</a></p>';
    const r = await judge(mail({ body }), { intel: intelWith({ 'outlet-madeup.shop': 12 }) });
    const s = sign(r, 'new-storefront');
    assert.ok(s, JSON.stringify(r.signals.map(x => [x.kind, x.weight])));
    assert.equal(s.weight, 0.5);
    assert.match(s.text, /12 days ago/);
    const old = await judge(mail({ body }), { intel: intelWith({ 'outlet-madeup.shop': 2000 }) });
    assert.equal(sign(old, 'new-storefront'), undefined, 'an established shop');
    const popular = await judge(mail({ body }), { intel: intelWith({ 'outlet-madeup.shop': 12 }, { 'outlet-madeup.shop': 4200 }) });
    assert.equal(sign(popular, 'new-storefront'), undefined, 'among the most visited sites');
    const plain = await judge(mail({ body: '<p>Our new spring catalog is here.</p><p><a href="https://outlet-madeup.shop/collections/all">Browse</a></p>' }), { intel: intelWith({ 'outlet-madeup.shop': 12 }) });
    assert.equal(sign(plain, 'new-storefront'), undefined, 'no sale wording');
    const unknown = await judge(mail({ body }), { intel: intelWith({}) });
    assert.equal(sign(unknown, 'new-storefront'), undefined, 'age not known');
    const ordinary = await judge(mail({ body: '<p>Store closing, 80% off today only.</p><p><a href="https://news-madeup.example/story">Read</a></p>' }), { intel: intelWith({ 'news-madeup.example': 12 }) });
    assert.equal(sign(ordinary, 'new-storefront'), undefined, 'neither a shop ending nor a shop page');
});

test('Tranco: the top domains in rank order, once a day, the last good list kept on a failure', async () => {
    assert.deepEqual(domainsOf('1,alpha-madeup.example\n2,BETA-madeup.example.\n3,not a domain\n4,alpha-madeup.example\n'), ['alpha-madeup.example', 'beta-madeup.example']);
    const store = new MemoryStore();
    const list = Array.from({ length: 60000 }, (_, i) => `${i + 1},site${i}-madeup.example`).join('\n');
    const asked = [];
    let fail = false;
    const http = { request: async (url) => { asked.push(url); if (fail) return { ok: false, status: 503 }; return url === ID_URL ? { ok: true, text: async () => 'AB12C\n' } : { ok: true, text: async () => list }; } };
    let t = 1e12;
    const tr = createTranco({ http, store, now: () => t, log: { error() {} } });
    const out = await tr.step();
    assert.deepEqual(out, { id: 'AB12C', domains: 60000 });
    assert.equal(asked[1], 'https://tranco-list.eu/download/AB12C/100000');
    const lookup = await tr.lookupFn();
    assert.equal(lookup('site0-madeup.example'), 1);
    assert.equal(lookup('site41-madeup.example.'), 42);
    assert.equal(lookup('absent-madeup.example'), null);
    assert.equal(await tr.step(), null, 'not again the same day');
    t += 21 * 60 * 60 * 1000; fail = true;
    assert.match((await tr.step()).error, /503/);
    assert.equal(zlib.gunzipSync((await store.getBlob('tranco')).bytes).toString().split('\n').length, 60000, 'the last good list kept');
    assert.equal((await tr.status()).domains, 60000);
});
