'use strict';
// 0.6.292: Health → Performance names, for each threat list, the domains it matched (the sender's, a link's site, the
// server that delivered it) with how reviewers answered them; the retraining export names the list of a sender-list sign.
// Every domain and list entry here is made up.
const test = require('node:test');
const assert = require('node:assert');
const P = require('../src/dashboard/performance');
const T = require('../src/training');

const TF = 'ThreatFox domains (abuse.ch)';

test('Performance: each list\'s matched domains, false alarms first', () => {
    const records = [
        { sender: { address: 'billing@hacked-shop.example' }, falseAlarm: true,
            signals: [{ kind: 'sender-domain-listed', weight: 5, text: `The sender's domain hacked-shop.example is listed as phishing by ${TF}.` }] },
        { sender: { address: 'notices@quillfern-madeup.example' }, falseAlarm: false,
            signals: [{ kind: 'dangerous-links', weight: 5, text: `Its only link is flagged as dangerous (listed as phishing by ${TF}). The link: "Pay now", which goes to www.pay-madeup.example.` }] },
        { sender: { address: 'news@vendor-madeup.example' }, falseAlarm: true,
            signals: [{ kind: 'dangerous-links', weight: 5, text: `2 of its 5 links are flagged as dangerous (listed as phishing by ${TF} (mid-madeup.example, a site the link passes through on the way)). The links: "x", which goes to land.example; other.example.` }] },
        { sender: { address: 'a@b-madeup.example' },
            signals: [{ kind: 'dangerous-links', weight: 5, text: `All 2 of its links are flagged as dangerous (listed as phishing by ${TF}). The links: one-madeup.example; "Click", which goes to two-madeup.example, and 3 more.` }] },
        { sender: { address: 'a@c-madeup.example' },
            signals: [{ kind: 'route-server-listed', weight: 0, text: `The server that delivered it to Gmail (mail.relay-madeup.example, 203.0.113.7) is on ${TF}. Not counted yet: being measured.` }] },
        { sender: { address: 'a@d-madeup.example' }, signals: [{ kind: 'other-sign', weight: 2, text: `Something else about ${TF}.` }] },
        { sender: { address: 'a@e-madeup.example' }, signals: [{ kind: 'outside-org', weight: 1, text: 'It comes from outside your organization.' }] }
    ];
    const v = P.performanceView({ stats: [], days: ['2026-12-22'], records, listNames: [TF] });
    const l = v.lists[0];
    assert.deepEqual([l.emails, l.phishing, l.falseAlarms, l.unanswered], [6, 1, 2, 3]);
    assert.deepEqual(l.domains.map(d => [d.domain, d.where, d.emails, d.phishing, d.falseAlarms, d.unanswered]), [
        ['hacked-shop.example', 'sender', 1, 0, 1, 0],
        ['mid-madeup.example', 'link', 1, 0, 1, 0],
        ['', 'other', 1, 0, 0, 1],
        ['mail.relay-madeup.example', 'server', 1, 0, 0, 1],
        ['one-madeup.example', 'link', 1, 0, 0, 1],
        ['pay-madeup.example', 'link', 1, 1, 0, 0],
        ['two-madeup.example', 'link', 1, 0, 0, 1]
    ]);
    // Only domains: never an address's local part.
    assert.ok(!JSON.stringify(v.lists).includes('billing'));
});

test('Performance: at most LIST_DOMAINS_MAX domains a list, the rest counted', () => {
    const records = Array.from({ length: P.LIST_DOMAINS_MAX + 5 }, (_, i) => ({ sender: { address: `x@site${i}-madeup.example` },
        signals: [{ kind: 'sender-domain-listed', weight: 5, text: `The sender's domain site${i}-madeup.example is listed as phishing by ${TF}.` }] }));
    const l = P.performanceView({ stats: [], days: ['2026-12-22'], records, listNames: [TF] }).lists[0];
    assert.equal(l.domains.length, P.LIST_DOMAINS_MAX);
    assert.equal(l.domainsMore, 5);
});

test('Retraining export: a sender-list sign names its list, never its text', () => {
    const cases = [
        [{ kind: 'sender-domain-listed', weight: 5, text: `The sender's domain shop-madeup.example is listed as phishing by ${TF}.` }, TF],
        [{ kind: 'sender-domain-reported', weight: 2, text: 'The sender\'s domain shop-madeup.example was reported as phishing or malware by TweetFeed (researchers\' reports) (community reports).' }, 'TweetFeed (researchers\' reports)'],
        [{ kind: 'sender-domain-listed', weight: 5, text: 'The sender\'s domain shop-madeup.example is on Spamhaus\'s Domain Blocklist (phish).' }, 'Spamhaus'],
        [{ kind: 'sender-domain-blocked', weight: 5, text: 'The sender\'s domain shop-madeup.example is blocked by Cloudflare Security as malware or phishing.' }, 'Cloudflare Security'],
        [{ kind: 'scam-sender-list', weight: 5, text: 'The sender\'s address is on a list of known scam senders (Sefinek scam-sender list).' }, 'Sefinek scam-sender list'],
        [{ kind: 'dangerous-links', weight: 5, text: `Its only link is flagged as dangerous (listed as phishing by ${TF}).` }, null]
    ];
    for (const [s, list] of cases) assert.equal(T.listOf(s), list, s.text);
    const signs = T.signsOf([cases[0][0], { kind: 'outside-org', weight: 1, text: 'x' }]);
    assert.deepEqual(signs, [{ kind: 'sender-domain-listed', weight: 5, list: TF }, { kind: 'outside-org', weight: 1 }]);
    // Kept on the arrival's signs, and found for an arrival kept before 0.6.292 from the record's own sign.
    assert.deepEqual(T.arrivalOf({ arrival: { signs, judgedBy: '0.6.292' }, signals: [] }).signs[0], { kind: 'sender-domain-listed', weight: 5, list: TF });
    assert.deepEqual(T.arrivalOf({ arrival: { signs: [{ kind: 'sender-domain-listed', weight: 5 }], judgedBy: '0.6.290' }, signals: [cases[0][0]] }).signs[0],
        { kind: 'sender-domain-listed', weight: 5, list: TF });
    // Nothing but a list's name: text that doesn't look like one is left out.
    assert.equal(T.listOf({ kind: 'sender-domain-listed', text: 'The sender\'s domain x.example is listed as phishing by <script>alert(1)</script>.' }), null);
});
