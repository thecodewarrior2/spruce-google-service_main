'use strict';
// (0.6.111) The "call this number" (callback) scam, beyond the engine's first checks (vendor/spruce/shared.js: a number in
// the subject, "call if you didn't make this purchase" in the text, a security-software bill from a free mail account).
// The scam bills you for something you never bought (a renewal, an order, a crypto purchase) under a well-known company's
// name and gives a phone number to "cancel" or "dispute" it; on the phone, the caller is talked into paying or installing
// remote-access software. It has no link to block, so link checks never see it. What this adds:
//   1. a bill under any of the companies the scam usually borrows (not only security software), with an amount and a
//      number to call, from a personal email account: 5;
//   2. the same from a company's address that isn't the billing company's, saying to call if you didn't make the purchase
//      or to cancel: 3 (5 when Gmail couldn't confirm the sender); never from a company the engine knows (a bank's fraud
//      alert names the shop you paid);
//   3. an invoice or money request sent through a real payment service (PayPal, Venmo, Square…) whose note gives a number
//      to call about a charge you didn't make: those services' own messages never ask that, attackers type it into the
//      note: 5 (0.6.182: not a verified receipt, "Sam paid you", whose footer gives the service's own number);
//   4. the scam's text in an attached document or picture, the email itself all but empty: 3;
// and phone numbers written to slip past filters (the letter O for a zero, invisible characters, odd dashes) are read as
// numbers. Outside senders only, never a platform's notification for a person (a share). Every pattern is a judgment
// about text: nothing is looked up, and no number is ever called.

// The companies the scam usually bills under, the words that make the company the biller ("your Norton renewal",
// "PayPal invoice", "order from Amazon"), and their own domains.
const BRANDS = [
    { name: 'PayPal', re: 'pay ?pal', domains: ['paypal.com'] },
    { name: 'Venmo', re: 'venmo', domains: ['venmo.com'] },
    { name: 'Cash App', re: 'cash ?app', domains: ['cash.app', 'square.com', 'squareup.com'] },
    { name: 'Coinbase', re: 'coinbase', domains: ['coinbase.com'] },
    { name: 'Binance', re: 'binance', domains: ['binance.com', 'binance.us'] },
    { name: 'Amazon', re: 'amazon(?: prime)?', domains: ['amazon.com', 'amazon.ca', 'amazon.co.uk'] },
    { name: 'Apple', re: 'apple(?: ?care| ?id| music| one| pay)?|i ?cloud(?:\\+)?', domains: ['apple.com', 'icloud.com'] },
    { name: 'Microsoft', re: 'microsoft(?: 365| office)?|office 365|windows defender|xbox', domains: ['microsoft.com', 'office.com', 'xbox.com'] },
    { name: 'Geek Squad', re: 'geek ?squad|best ?buy', domains: ['bestbuy.com', 'geeksquad.com'] },
    { name: 'Norton', re: 'norton(?: 360)?|lifelock', domains: ['norton.com', 'nortonlifelock.com', 'gen.digital'] },
    { name: 'McAfee', re: 'mc ?afee', domains: ['mcafee.com'] },
    { name: 'Walmart', re: 'walmart', domains: ['walmart.com'] },
    { name: 'eBay', re: 'ebay', domains: ['ebay.com'] },
    { name: 'Netflix', re: 'netflix', domains: ['netflix.com'] },
    { name: 'Avast', re: 'avast|avg antivirus', domains: ['avast.com', 'avg.com'] },
    { name: 'Kaspersky', re: 'kaspersky', domains: ['kaspersky.com'] },
    { name: 'Malwarebytes', re: 'malwarebytes', domains: ['malwarebytes.com'] },
    { name: 'Bitdefender', re: 'bitdefender', domains: ['bitdefender.com'] },
    { name: 'Webroot', re: 'webroot', domains: ['webroot.com'] }
];
const BILL_WORDS = '(?:invoice|receipt|renewal|renewed|auto[- ]?renew\\w*|subscription|membership|order|purchase|billing|bill|payment|charge|plan|protection|transaction|statement)';
for (const b of BRANDS) {
    b.mention = new RegExp(`\\b(?:${b.re})\\b`, 'i');
    // The company is the biller: "<Brand> … invoice" within a few words, or "invoice/order … from/for/by <Brand>".
    b.biller = new RegExp(`\\b(?:${b.re})\\b(?:[^\\n.]{0,30}?)\\b${BILL_WORDS}\\b|\\b${BILL_WORDS}\\b[^\\n.]{0,20}?\\b(?:from|for|by|with|via)\\s+(?:your\\s+)?(?:${b.re})\\b`, 'i');
}
// Payment services whose invoices and money requests carry a note the requester writes.
const PAY_SERVICES = new Map([['paypal.com', 'PayPal'], ['venmo.com', 'Venmo'], ['squareup.com', 'Square'], ['square.com', 'Square'], ['cash.app', 'Cash App'],
    ['intuit.com', 'QuickBooks'], ['stripe.com', 'Stripe'], ['freshbooks.com', 'FreshBooks'], ['waveapps.com', 'Wave'], ['zohoinvoice.com', 'Zoho Invoice']]);

// A North American phone number (as the engine's SCAM_PHONE_RE), toll-free ones included.
// (0.6.220) Also written without separators (+18005550199, a toll-free 8005550199), with the parentheses and no separator
// ((800)5550199), and with spaced dashes (800 - 555 - 0199). Long dashes are made plain before (plainNumbers).
const PHONE_RE = /(?:(?:\+?1[\s.-]?)?\(\d{3}\)\s?[.-]?\s?\d{3}\s?[\s.-]?\s?\d{4}|(?:\+?1[\s.-]?)?\b\d{3}\s?[\s.-]\s?\d{3}\s?[\s.-]\s?\d{4}|\+1\d{10}|\b1?8(?:00|33|44|55|66|77|88)\d{7})\b/;
const MONEY_RE = /(?:[$€£]|\bUSD ?)\s?\d{1,3}(?:,\d{3})*(?:\.\d{2})?\b|\b\d{1,3}(?:,\d{3})*\.\d{2}\s?(?:USD|dollars)\b/i;
// The scam's own wording: call if it wasn't you, to cancel or dispute, or a "helpline".
const NOT_YOU_RE = /\b(not (made|authori[sz]ed|placed|requested|initiated) by you|did(n'?t| not) (make|authori[sz]e|place|request|order|initiate)|unauthori[sz]ed (purchase|charge|transaction|payment|order)|(appears?|looks?|seems?) (unfamiliar|unrecogni[sz]ed|suspicious)|(do(n'?t| not)|did(n'?t| not)) recogni[sz]e|wasn'?t you|not you\b|if this (was|wasn'?t) (you|a mistake)|to (cancel|stop|dispute|reverse|refund)( (this|the|your))? (order|purchase|charge|payment|subscription|renewal|transaction)|cancel(l?ation)? (request|department|desk|line)|toll[- ]free|help ?line|billing (department|desk|team|support)|refund (department|desk|team))\b/i;
const CALL_RE = /\b(call|dial|phone|contact|reach)\b/i;

// (0.6.182) A receipt, not a request: the payment service telling you money moved ("Sam paid you $20.00", "You sent",
// "You received a payment", "Your receipt from"). Its own footer says "if you don't recognize this payment, contact
// <service> support at <its number>", which the checks above read as the scam's wording. The scam needs you to pay, so
// it comes as an invoice or a money request ("requests $", "amount due", "pay now"): those wordings keep the signs.
const RECEIPT_RE = /\b(paid you|sent you|you completed|you (just )?(paid|sent|received)|you'?ve (got|received) (money|a payment)|payment (received|sent|completed)|money (was |has been )?(sent|received|credited|deposited)|transfer(red)? to your (bank|account|balance)|(your )?receipt (from|for))\b/i;
const REQUEST_RE = /\b(requests?|requested|requesting|invoices?|amount due|payment due|balance due|due (date|on|by|upon)|pay (now|invoice|this|the invoice)|view and pay|review and pay)\b/i;
// "You completed Sam's request", "paid your request": a request that is already paid is a receipt.
const PAID_REQUEST_RE = /\b(completed|paid|fulfilled)\b[^.\n]{0,40}\brequest\b|\brequest\b[^.\n]{0,20}\b(was|has been) (paid|completed)\b/gi;
// A receipt for a few cents with the scam's text is how a note is slipped into a "sent you" message: not exempt.
const amountsOf = (t) => (t.match(/[$€£]\s?\d{1,3}(?:,\d{3})*(?:\.\d{2})?\b/g) || []).map(a => Number(a.replace(/[^\d.]/g, '')));
// A verified (DMARC pass) receipt from a payment service: the "call if you don't recognize it" text is its own footer.
function payServiceReceipt(E, o = {}) {
    if (!o.verified || o.inside || o.relay) return false;
    const domain = String(o.senderAddress || '').toLowerCase().split('@')[1] || '';
    if (!domain || !PAY_SERVICES.has(regOf(E, domain))) return false;
    const t = plainNumbers(`${o.subject || ''}\n${String(o.bodyText || '').slice(0, 20000)}`);
    if (!RECEIPT_RE.test(t) || REQUEST_RE.test(t.replace(PAID_REQUEST_RE, ' '))) return false;
    const amounts = amountsOf(t);
    return !amounts.some(a => a < 1);
}

// The text with numbers written to slip past filters made plain: invisible characters dropped, the letter O beside digits
// read as a zero, odd dashes and dots as a dash, digits from other alphabets as ASCII (NFKC).
function plainNumbers(text) {
    return String(text || '').normalize('NFKC')
        .replace(/[​-‍⁠﻿­]/g, '')
        .replace(/[‐-―−•·∙⋅・]/g, '-')
        .replace(/(?<=\d[\s.-]?)[Oo]|[Oo](?=[\s.-]?\d)/g, '0');
}

const regOf = (E, d) => { try { return E.registrableDomain(d) || d; } catch (e) { return d; } };
const knownCompany = (E, reg) => {
    try { return !!((E.PROTECTED_DOMAINS && E.PROTECTED_DOMAINS.has(reg)) || (E.brandOfDomain && E.brandOfDomain(reg)) || (E.companyNameOf && E.companyNameOf(reg))); } catch (e) { return false; }
};

// The signs, at most one of 1-3, and 4. o: { subject, bodyText, attachmentText, pictureText, senderAddress, verified,
// inside, relay }.
function callbackSigns(E, o = {}) {
    if (o.inside || o.relay) return [];
    const sender = String(o.senderAddress || '').toLowerCase();
    const domain = sender.split('@')[1] || '';
    if (!domain) return [];
    const reg = regOf(E, domain);
    const own = plainNumbers(`${o.subject || ''}\n${String(o.bodyText || '').slice(0, 20000)}`);
    const files = plainNumbers(`${String(o.attachmentText || '').slice(0, 4000)}\n${String(o.pictureText || '').slice(0, 4000)}`).trim();
    const all = files ? `${own}\n${files}` : own;
    if (!PHONE_RE.test(all)) return [];
    const out = [];
    const biller = BRANDS.find(b => b.biller.test(all));
    const isBrand = (b) => b.domains.some(d => reg === d || domain === d || domain.endsWith(`.${d}`));
    const personal = (() => { try { return E.isPersonalMailDomain(domain); } catch (e) { return false; } })();
    const amount = MONEY_RE.test(all), notYou = NOT_YOU_RE.test(all);
    const pay = PAY_SERVICES.get(reg);
    const receipt = !!pay && payServiceReceipt(E, o);
    if (biller && !isBrand(biller) && amount && personal) {
        // (vendor/spruce freeMailBillSigns already says it for the security-software companies)
        let already = false;
        try { already = (E.freeMailBillSigns(o.subject, `${o.bodyText || ''}\n${files}`, sender, E.isPersonalMailDomain) || []).length > 0; } catch (e) { already = false; }
        if (!already) out.push({ weight: 5, kind: 'callback-bill-free-mail', text: `A bill for ${biller.name} with an amount and a phone number to call, sent from a personal email account (${domain}): ${biller.name} doesn't bill from personal accounts. This is the "call this number" scam: don't call it.` });
    } else if (pay && !receipt && amount && notYou && CALL_RE.test(all)) {
        out.push({ weight: 5, kind: 'callback-pay-note', text: `An invoice or money request sent through ${pay} that gives a phone number to call about a charge you didn't make or to cancel it: ${pay}'s own messages never ask that; scammers type it into the note of a real ${pay} invoice. This is the "call this number" scam: don't call it, and don't pay it.` });
    } else if (biller && !isBrand(biller) && amount && notYou && !personal && !pay && !knownCompany(E, reg)) {
        out.push({ weight: o.verified ? 3 : 5, kind: 'callback-bill-other', text: `A bill for ${biller.name} with a phone number to call if you didn't make the purchase or to cancel it, sent from ${domain}, which isn't ${biller.name}'s${o.verified ? '' : ' (and Gmail couldn\'t confirm the sender)'}. This is the "call this number" scam: contact ${biller.name} through its own website or app instead.` });
    }
    // 4. The scam's text only in an attached document or picture: the email itself is all but empty.
    if (files && String(o.bodyText || '').replace(/\s+/g, '').length < 200 && PHONE_RE.test(files) && MONEY_RE.test(files) && (NOT_YOU_RE.test(files) || BRANDS.some(b => b.biller.test(files) && !isBrand(b)))) {
        out.push({ weight: 3, kind: 'callback-in-file', text: 'The email says almost nothing; an attached document or picture carries a bill with a phone number to call, as the "call this number" scam does to keep its words away from filters.' });
    }
    return out;
}

module.exports = { callbackSigns, payServiceReceipt, plainNumbers, BRANDS, PAY_SERVICES };
