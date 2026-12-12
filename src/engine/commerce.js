'use strict';
// (0.6.237) Three shopping and delivery scams, each a small sign (0.5) that adds to the others rather than deciding alone:
//   1. A new storefront: a link to a shop whose domain was registered in the last NEW_SHOP_DAYS days (the registry date the
//      network checks looked up), on a shop-like ending (.shop, .store, .top, .online…) or a page shaped like a shop
//      (/products/, /collections/, /cart), with sale or urgency wording (70% off, closing down, today only). Drop-shipping and
//      fake shops live a few weeks; a shop whose domain is among the TRANCO_TOP most visited sites (the Tranco list,
//      src/intel/tranco.js) never counts, however new.
//   2. A delivery that isn't the carrier's: delivery wording (a package held, a failed delivery, a redelivery) naming a
//      carrier or a large store (UPS, USPS, FedEx, DHL, Amazon, Walmart), from a sender that isn't that company, with links
//      that don't go to it, asking for a fee or a card, or offering a package or gift you didn't order (brushing).
//   3. A tracking number that can't be real: a UPS (1Z…) or USPS (22 digits, or the international 2 letters, 9 digits, US)
//      number whose check digit is wrong, in an email that names that carrier. Every real number has the right one; made-up
//      ones usually don't. Only those two carriers' published checks are used (FedEx's many formats are not checked).
// Never from inside the organization or through a relay (a forwarded copy): those are other checks' business. Nothing is
// looked up here: the ages come from the network checks (network.js siteDays), the Tranco list from memory.

const NEW_SHOP_DAYS = 90;
// Endings used mostly by short-lived shops (and cheap enough to throw away).
const SHOP_TLDS = new Set(['shop', 'store', 'top', 'online', 'site', 'xyz', 'buzz', 'sale', 'boutique', 'deals', 'cyou', 'icu', 'bond', 'shopping', 'bargains', 'fashion', 'clothing', 'shoes']);
const SHOP_PATH_RE = /\/(?:products?|collections?|cart|checkout|shop)(?:\/|\?|$)/i;
const SALE_RE = /\b(?:[5-9]\d\s?%\s?off|up to [5-9]\d\s?%|clearance|closing[- ]down|store closing|closing sale|going out of business|liquidation|flash sale|today only|last (?:day|chance)|limited[- ]time (?:offer|deal|sale)|only \d{1,3} (?:left|remaining)|while (?:stocks?|supplies) last|ends (?:tonight|today|in \d+ hours))\b/i;

const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/\.+$/, ''); } catch (e) { return ''; } };
const tldOf = (h) => String(h || '').split('.').pop();

// judged: the email's links (analyze.judgeLinks), with siteDays from the network checks. tranco: (domain) → rank or null.
function storefrontSigns(E, o = {}) {
    if (o.inside || o.relay) return [];
    const text = `${o.subject || ''}\n${String(o.bodyText || '').slice(0, 30000)}`;
    const sale = SALE_RE.exec(text);
    if (!sale) return [];
    const org = (o.orgDomains || []).map(d => String(d).toLowerCase());
    const popular = (reg) => { try { return !!(o.tranco && o.tranco(reg)); } catch (e) { return false; } };
    for (const j of o.judged || []) {
        if (j.hidden || j.quoted) continue;
        const u = j.finalUrl || j.url, h = hostOf(u);
        if (!h) continue;
        const reg = E.registrableDomain(h) || h;
        if (org.some(d => reg === d || reg.endsWith('.' + d)) || E.PROTECTED_DOMAINS.has(reg)) continue;
        if (typeof j.siteDays !== 'number' || j.siteDays >= NEW_SHOP_DAYS) continue;
        const shopTld = SHOP_TLDS.has(tldOf(reg)), shopPath = SHOP_PATH_RE.test(u);
        if (!shopTld && !shopPath) continue;
        if (popular(reg)) continue;
        const looks = shopTld ? `a .${tldOf(reg)} address` : 'a shop page';
        return [{ weight: 0.5, kind: 'new-storefront', text: `It links to a shop, ${reg} (${looks}), registered only ${j.siteDays} day${j.siteDays === 1 ? '' : 's'} ago and not among the most visited sites, with sale wording ("${sale[0]}"). Drop-shipping and fake shops are usually a few weeks old.` }];
    }
    return [];
}

// The carriers and stores whose names delivery scams use, and their own domains.
const CARRIERS = [
    { name: 'UPS', re: /\bUPS\b/, domains: ['ups.com'] },
    { name: 'USPS', re: /\bUSPS\b|\b(?:US|U\.S\.|United States) Postal Service\b|\bpost office\b/i, domains: ['usps.com', 'usps.gov'] },
    { name: 'FedEx', re: /\bfed\s?ex\b/i, domains: ['fedex.com'] },
    { name: 'DHL', re: /\bDHL\b/, domains: ['dhl.com', 'dhl.de'] },
    { name: 'Amazon', re: /\bamazon\b/i, domains: ['amazon.com', 'amazon.ca', 'amazon.co.uk', 'amazonses.com'] },
    { name: 'Walmart', re: /\bwalmart\b/i, domains: ['walmart.com'] }
];
const DELIVERY_RE = /\b(?:package|parcel|shipment|delivery|order)\b[^.\n]{0,80}\b(?:on hold|held|could ?n[o']t be delivered|unable to (?:be )?deliver|failed|undeliver|re-?deliver|returned to sender|awaiting|pending|address (?:is )?(?:incomplete|incorrect|invalid|missing)|customs)|\b(?:failed|missed|unsuccessful) (?:delivery|delivery attempt)\b|\bre-?delivery\b|\bupdate (?:your )?(?:delivery|shipping) (?:address|details|information)\b/i;
const FEE_RE = /\b(?:(?:re-?delivery|shipping|customs|handling|small|storage|import) (?:fee|charge|duty|cost)s?|pay (?:a|the) (?:fee|charge|small)|pay (?:the )?(?:shipping|delivery|customs|postage)|(?:credit|debit|bank) card|card (?:details|information|number))\b/i;
const BRUSH_RE = /\b(?:package|parcel|gift|item|order) (?:that )?you (?:did ?n[o']t|did not|never) (?:order|purchase|buy)|\bunclaimed (?:package|parcel|gift|reward)|\bclaim (?:your|the) (?:free )?(?:package|parcel|gift|reward|prize)\b|\b(?:mystery|free) (?:box|package|gift)\b/i;

function deliveryScamSigns(E, o = {}) {
    if (o.inside || o.relay) return [];
    const text = `${o.subject || ''}\n${String(o.bodyText || '').slice(0, 30000)}`;
    const brushing = BRUSH_RE.exec(text);
    if (!DELIVERY_RE.test(text) && !brushing) return [];
    const ask = brushing || FEE_RE.exec(text);
    if (!ask) return [];
    const regOf = (h) => (h ? E.registrableDomain(h) || h : '');
    const senderReg = regOf(String(o.senderAddress || '').toLowerCase().split('@')[1] || '');
    const linkRegs = [...new Set((o.urls || []).map(u => regOf(hostOf(u))).filter(Boolean))];
    const of = (c, reg) => !!reg && c.domains.some(d => reg === d || reg.endsWith('.' + d));
    const named = CARRIERS.filter(c => c.re.test(text));
    if (!named.length) return [];
    // Any named company that is the sender's own, or that the links go to: its own mail (or a store's order mail with a
    // carrier's tracking link), not this sign.
    if (named.some(c => of(c, senderReg) || linkRegs.some(r => of(c, r)))) return [];
    // Somewhere to act: a link elsewhere, or (brushing) a reply asked for.
    if (!linkRegs.length && !brushing) return [];
    const c = named[0];
    const what = brushing ? `offers a package or gift you didn't order ("${brushing[0]}")` : `asks for a fee or a card ("${ask[0]}")`;
    return [{ weight: 0.5, kind: 'delivery-mismatch', text: `It is about a delivery in ${c.name}'s name, but it isn't from ${c.name} and its links don't go to ${c.name}'s site, and it ${what}. Carriers don't ask for redelivery fees by email; packages you didn't order are a known scam (brushing).` }];
}

// Check digits. UPS 1Z: the 15 characters after 1Z (letters as (code - 63) mod 10), odd positions once and even ones
// twice, the 18th character is (10 - sum mod 10) mod 10. USPS (22 digits): weights 3 and 1 from the right, the same
// formula. International (S10, UPU): 8 digits weighted 8 6 4 2 3 5 9 7, 11 - sum mod 11 (10 → 0, 11 → 5).
function upsValid(t) {
    const s = String(t).toUpperCase();
    if (!/^1Z[0-9A-Z]{15}\d$/.test(s)) return null;
    let sum = 0;
    for (let i = 0; i < 15; i++) { const c = s[2 + i]; const v = /\d/.test(c) ? Number(c) : (c.charCodeAt(0) - 63) % 10; sum += i % 2 === 1 ? v * 2 : v; }
    return (10 - (sum % 10)) % 10 === Number(s[17]);
}
function mod10Valid(n) {
    const d = String(n);
    if (!/^\d{2,}$/.test(d)) return null;
    let sum = 0;
    for (let i = 0; i < d.length - 1; i++) sum += Number(d[i]) * ((d.length - 2 - i) % 2 === 0 ? 3 : 1);
    return (10 - (sum % 10)) % 10 === Number(d[d.length - 1]);
}
function s10Valid(t) {
    const m = /^[A-Z]{2}(\d{8})(\d)[A-Z]{2}$/.exec(String(t).toUpperCase());
    if (!m) return null;
    const w = [8, 6, 4, 2, 3, 5, 9, 7];
    const r = 11 - ([...m[1]].reduce((a, c, i) => a + Number(c) * w[i], 0) % 11);
    return (r === 10 ? 0 : r === 11 ? 5 : r) === Number(m[2]);
}
const UPS_RE = /\b1Z[ ]?(?:[0-9A-Z][ ]?){15}\d\b/gi;
const USPS_RE = /\b9[2-5]\d{2}(?:[ ]?\d{4}){4}[ ]?\d{2}\b/g;
const S10_RE = /\b[A-Z]{2}[ ]?\d{3}[ ]?\d{3}[ ]?\d{3}[ ]?US\b/g;

function trackingNumberSigns(o = {}) {
    if (o.inside || o.relay) return [];
    const text = `${o.subject || ''}\n${String(o.bodyText || '').slice(0, 30000)}`;
    const ups = CARRIERS[0].re.test(text), usps = CARRIERS[1].re.test(text);
    if (!ups && !usps) return [];
    const bad = [];
    const check = (re, valid, carrier) => { for (const m of text.match(re) || []) { const t = m.replace(/ /g, ''); if (valid(t) === false) bad.push({ t, carrier }); } };
    if (ups) check(UPS_RE, upsValid, 'UPS');
    if (usps) { check(USPS_RE, mod10Valid, 'USPS'); check(S10_RE, s10Valid, 'USPS'); }
    if (!bad.length) return [];
    const b = bad[0];
    return [{ weight: 0.5, kind: 'tracking-number-invalid', text: `It gives a ${b.carrier} tracking number (${b.t}) whose check digit is wrong: no real ${b.carrier} number looks like that, so it was made up.` }];
}

module.exports = { storefrontSigns, deliveryScamSigns, trackingNumberSigns, upsValid, mod10Valid, s10Valid, NEW_SHOP_DAYS, SHOP_TLDS, CARRIERS };
