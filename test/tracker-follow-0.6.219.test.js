'use strict';
// 0.6.219: a link whose text shows another site but which goes through the click tracker of the mail service that sent the
// email was only softened to a warning, "where it leads isn't known until it's clicked". A hijacked mailing account's lure
// went out that way. With Follow links on all links, at most two such links an email are followed, and the link is judged by
// where it ends. Every sender, address and site here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { createFollower } = require('../src/intel/follow');
const spruce = require('../src/engine/spruce');

const ORG = 'maple-schools.example', USER = `sam.testwood@${ORG}`;
const E = spruce.load();
const TRACK = (n) => `https://link.mail.beehiiv.com/v2/c/8fc57a42b025b2bb544dbdbdd47c18a0e2f4829e1f61c342ee37686df9c2a4e0063e3b314${n}`;
const AUTH = 'Authentication-Results: mx.google.com; dkim=pass header.i=@mail.beehiiv.com header.s=s1; spf=pass; dmarc=pass (p=NONE) header.from=mail.techleaders-podcast.example';
const newsletter = (links) => Buffer.from(['From: "Tech Leaders Podcast" <podcast@mail.techleaders-podcast.example>', `To: ${USER}`,
    'Subject: New episode: zero trust in K-12', 'Message-ID: <b219@mail.beehiiv.com>', AUTH, 'Content-Type: text/html; charset=utf-8', '',
    `<p>This week's episode is out.</p>${links.map(([href, text]) => `<p><a href="${href}">${text}</a></p>`).join('')}`].join('\r\n'));
const intel = ({ listed = [] } = {}) => ({
    threats: { enabled: { safeBrowsing: false }, checkHosts: async (hosts) => new Map(hosts.map(h => [h, { verdict: 'clean', by: 'Cloudflare Security' }])), checkUrls: async () => new Map() },
    feeds: { urlHit: async (u) => (listed.some(l => u.includes(l)) ? 'OpenPhish community feed' : null), addressHit: async () => null, domainHit: async () => null },
    rdap: { ageDays: async (d) => (d === 'beehiiv.com' ? 2200 : 3000) }
});
// The follower as the pipeline binds it (linkFollower): a mode and the organization's domains.
const followerOf = (mode, answers, asked = []) => {
    const f = createFollower({ engine: E, request: async (url, method) => { asked.push(`${method} ${url}`); return answers[url] || { status: 404 }; }, log: { warn() {} } });
    const opts = { mode, orgDomains: [ORG] };
    return { mode, PER_EMAIL: f.PER_EMAIL, eligible: (u, t, x) => f.eligible(u, t, Object.assign({}, opts, x)), follow: (u, t, x) => f.follow(u, t, Object.assign({}, opts, x)) };
};
const judge = async (raw, follow, i = intel()) => analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], intel: i, ...(follow ? { follow } : {}) });

test('all links: a tracker link that ends on the site its text shows is not flagged at all', async () => {
    const asked = [];
    const r = await judge(newsletter([[TRACK(1), 'open.spotify.com']]), followerOf('all', { [TRACK(1)]: { status: 302, location: 'https://open.spotify.com/episode/madeup1' } }, asked));
    assert.ok(asked.some(a => a.startsWith('HEAD https://link.mail.beehiiv.com/')), 'the tracker was asked');
    assert.ok(!r.links.some(l => /beehiiv/.test(l.url) && l.severity), 'not flagged');
    assert.ok(!r.signals.some(s => s.kind === 'mailer-link' || s.kind === 'dangerous-links'));
    const info = r.signals.find(s => s.kind === 'links-followed').text;
    assert.match(info, /link\.mail\.beehiiv\.com → open\.spotify\.com/);
    assert.match(info, /click tracker whose text shows another site was followed too \(0\.6\.219\)/);
});

test('all links: a tracker link that ends somewhere else is dangerous, not softened', async () => {
    const answers = { [TRACK(2)]: { status: 302, location: 'https://account-check-portal.example/login' } };
    const r = await judge(newsletter([[TRACK(2), 'open.spotify.com']]), followerOf('all', answers));
    const link = r.links.find(l => /beehiiv/.test(l.url));
    assert.equal(link.severity, 'danger');
    assert.match(link.reason, /goes to account-check-portal\.example/);
    assert.ok(!r.signals.some(s => s.kind === 'mailer-link'), 'no longer "where it leads isn\'t known"');
    // On a phishing list: dangerous by the list.
    const listed = await judge(newsletter([[TRACK(3), 'open.spotify.com']]), followerOf('all', { [TRACK(3)]: { status: 302, location: 'https://lure-site.example/p' } }), intel({ listed: ['lure-site.example'] }));
    assert.match(listed.links.find(l => /beehiiv/.test(l.url)).reason, /listed as phishing by OpenPhish/);
});

test('short links only, or no answer: the tracker is never asked and the link is softened as before', async () => {
    const asked = [];
    const r = await judge(newsletter([[TRACK(4), 'open.spotify.com']]), followerOf('short', {}, asked));
    assert.deepEqual(asked, []);
    assert.equal(r.links.find(l => /beehiiv/.test(l.url)).severity, 'caution');
    assert.ok(r.signals.some(s => s.kind === 'mailer-link'));
    const quiet = await judge(newsletter([[TRACK(5), 'open.spotify.com']]), followerOf('all', {}));   // 404: no redirect
    assert.equal(quiet.links.find(l => /beehiiv/.test(l.url)).severity, 'caution', 'nothing learned: judged as before');
});

test('all links: at most two tracker links an email are followed (each is a click counted)', async () => {
    const asked = [];
    const answers = {};
    for (const n of [6, 7, 8]) answers[TRACK(n)] = { status: 302, location: `https://open.spotify.com/episode/madeup${n}` };
    await judge(newsletter([[TRACK(6), 'open.spotify.com'], [TRACK(7), 'open.spotify.com'], [TRACK(8), 'open.spotify.com']]), followerOf('all', answers, asked));
    assert.equal(asked.filter(a => a.startsWith('HEAD https://link.mail.beehiiv.com/')).length, 2);
    // A known mailing service's tracker link without another site's text (an ordinary "Listen now") is still never followed.
    const plain = [], SG = 'https://u1234.ct.sendgrid.net/ls/click?upn=madeupMADEUP123';
    await judge(newsletter([[SG, 'Listen now']]), followerOf('all', { [SG]: { status: 302, location: 'https://open.spotify.com/x' } }, plain));
    assert.ok(!plain.some(a => a.includes('sendgrid')), plain.join());
});
