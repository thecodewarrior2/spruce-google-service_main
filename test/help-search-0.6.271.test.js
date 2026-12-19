'use strict';
// (0.6.271) Search in Help and Settings: the Help docs split at their headings and searched by every word
// (src/help-search.js, GET /api/help/search), the dashboard's headings given the same anchors, and the search box
// above the Help and Settings menus, which opens a page at the heading or the folded row found.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const http = require('http');
const path = require('path');
const vm = require('vm');
const hs = require('../src/help-search');
const { createApp, moderatorMay } = require('../src/server');
const { loadConfig } = require('../src/config');
const { buildDemo } = require('../src/demo/seed');
const { Service } = require('../src/pipeline');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const js = read('public/app.js');
const css = read('public/app.css').replace(/\/\*[\s\S]*?\*\//g, '');

const DOC = `Some words before any heading.

## Getting started
Install it with the **installer**, then open the [dashboard](DASHBOARD.md).

### The brake
When too much moves in an hour, moving stops. \`BRAKE_PER_HOUR\` sets it.

### The brake
A second heading with the same words.

\`\`\`
## not a heading, inside code
\`\`\`

## Mailboxes
| Setting | What |
|---|---|
| WATCH_SCOPE | Whose mail is checked: the pilot or the whole domain |
`;

test('0.6.271: a doc is split at its headings, with anchors, the headings above each, and code left alone', () => {
    const s = hs.sectionsOf('Made-up guide', DOC);
    assert.deepStrictEqual(s.map(x => [x.heading, x.slug, x.path]), [
        ['Made-up guide', null, []], ['Getting started', 'getting-started', []], ['The brake', 'the-brake', ['Getting started']],
        ['The brake', 'the-brake-2', ['Getting started']], ['Mailboxes', 'mailboxes', []]]);
    assert.match(s[3].text, /## not a heading, inside code/);
    assert.equal(hs.headingSlug('Spam & Phishing: **the** `x-spruce` [header](A.md)'), 'spam-phishing-the-x-spruce-header');
    assert.equal(hs.headingSlug('***'), 'section');
});

test('0.6.271: a section matches only with every word; a word in the heading counts more; the line shown is plain text', () => {
    const docs = [{ id: 'guide', title: 'Made-up guide', markdown: DOC }];
    const brake = hs.searchDocs(docs, 'brake');
    assert.deepStrictEqual(brake.map(r => r.slug).slice(0, 2), ['the-brake', 'the-brake-2']);
    assert.match(brake[0].snippet, /moving stops/);
    assert.deepStrictEqual(hs.searchDocs(docs, 'brake hour').map(r => r.slug), ['the-brake']);
    assert.deepStrictEqual(hs.searchDocs(docs, 'brake installer'), [], 'no section has both');
    const scope = hs.searchDocs(docs, 'watch_scope');
    assert.equal(scope[0].heading, 'Mailboxes');
    assert.equal(scope[0].snippet, 'WATCH_SCOPE · Whose mail is checked: the pilot or the whole domain', 'a table row, without its bars');
    assert.equal(hs.searchDocs(docs, 'installer dashboard')[0].snippet, 'Install it with the installer, then open the dashboard.', 'no Markdown');
    assert.deepStrictEqual(hs.searchDocs(docs, ''), []);
    assert.deepStrictEqual(hs.searchDocs(docs, '  ?! '), []);
    assert.deepStrictEqual(hs.queryWords('Settings.env SETTINGS.ENV x-spruce a b c d e f g h i'), ['settings.env', 'x-spruce', 'a', 'b', 'c', 'd', 'e', 'f']);
});

test('0.6.271: the dashboard gives every Help heading the anchor the service names (the same code, every doc)', () => {
    const block = js.slice(js.indexOf('// BEGIN heading-slug'), js.indexOf('// END heading-slug'));
    assert.ok(block.length > 100);
    const ctx = {};
    vm.runInNewContext(`${block}; this.mdPlain = mdPlain; this.headingSlug = headingSlug;`, ctx);
    let n = 0;
    for (const f of fs.readdirSync(path.join(__dirname, '..', 'docs')).filter(x => x.endsWith('.md'))) {
        for (const line of read(`docs/${f}`).split('\n')) {
            const hd = /^(#{1,4})\s+(.*)$/.exec(line);
            if (!hd) continue;
            assert.equal(ctx.headingSlug(hd[2]), hs.headingSlug(hd[2]), `${f}: ${hd[2]}`);
            assert.equal(ctx.mdPlain(hd[2]), hs.plain(hd[2]));
            n++;
        }
    }
    assert.ok(n > 300, `${n} headings compared`);
    // the renderer numbers a repeated heading as the service does
    assert.match(js, /const base = headingSlug\(hd\[2\]\), n = \(slugs\.get\(base\) \|\| 0\) \+ 1;/);
    assert.match(js, /id: `h-\$\{n > 1 \? `\$\{base\}-\$\{n\}` : base\}`/);
});

test('0.6.271: GET /api/help/search searches every Help doc, or those named; moderators may use it', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const srv = http.createServer(createApp({ cfg, store, service: new Service({ cfg, store, gmail: { labelId: async (u, n) => `L_${n}`, modify: async () => ({}) } }) }));
    await new Promise(r => srv.listen(0, r));
    const get = (p) => new Promise((resolve, reject) => http.get({ port: srv.address().port, path: p }, (res) => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(d) })); }).on('error', reject));
    try {
        const all = await get('/api/help/search?q=brake');
        assert.equal(all.status, 200);
        assert.ok(all.body.results.length > 3 && all.body.results.length <= 25);
        assert.ok(new Set(all.body.results.map(r => r.doc)).size > 2, 'from several docs');
        for (const r of all.body.results) {
            assert.ok(/brake/i.test(`${r.heading} ${r.snippet}`) || r.snippet.length, r.heading);
            assert.equal(typeof r.docTitle, 'string');
            assert.ok(Array.isArray(r.path));
        }
        const some = await get('/api/help/search?q=lumu&doc=dashboard,settings');
        assert.ok(some.body.results.length);
        assert.ok(some.body.results.every(r => ['dashboard', 'settings'].includes(r.doc)));
        assert.ok(some.body.results.some(r => r.doc === 'dashboard' && r.heading === 'Lumu' && r.path[0] === 'Settings'));
        assert.deepStrictEqual((await get('/api/help/search?q=')).body.results, []);
        assert.deepStrictEqual((await get('/api/help/search?q=brake&doc=../package.json')).body.results, [], 'only Help docs');
        assert.ok((await get(`/api/help/search?q=${'brake%20'.repeat(200)}`)).body.q.length <= 200);
    } finally { srv.close(); }
    assert.equal(moderatorMay('GET /api/help/search'), true);
    assert.equal(moderatorMay('GET /api/settings'), false);
});

test('0.6.271: Help and Settings have a search box above their menu; a result opens the page at what it found', () => {
    const side = js.slice(js.indexOf('function withSideMenu'), js.indexOf('function setDrawer'));
    assert.match(side, /section === 'help' \|\| section === 'settings' \? sideSearchBox\(section\) : null/);
    const box = js.slice(js.indexOf('function sideSearchBox'), js.indexOf('function showTarget'));
    assert.match(box, /role: 'search'/);
    assert.match(box, /h\('label', \{ class: 'sr-only', for: id, text: label \}\)/, 'the box has a name');
    assert.match(box, /role: 'status'/, 'how many were found is read out');
    assert.match(box, /e\.key === 'Escape'/);
    assert.match(box, /e\.key === 'ArrowDown'/);
    assert.match(box, /setTimeout\(async \(\) => \{/, 'it waits for the typing to pause');
    // the page opened at a folded row (opened) or a heading
    assert.match(js, /if \(params\.get\('part'\)\) joinedOpen\.add\(params\.get\('part'\)\);/);
    assert.match(js, /else showTarget\(new URLSearchParams\(query \|\| ''\)\);/);
    assert.match(js, /document\.getElementById\(`part-\$\{part\}`\)\) \|\| \(head && document\.getElementById\(`h-\$\{head\}`\)\)/);
    assert.match(css, /\.md-h, \.join-row, \.join-part \{ scroll-margin-top: 84px; \}/);
    assert.match(css, /prefers-reduced-motion: reduce\) \{ \.sidebar \{ transition: none; \} \.found-here \{ animation: none;/);
});

test('0.6.271: Settings search knows every Settings page, every Policy group, and each guide section\'s page', () => {
    const idx = js.slice(js.indexOf('function settingsIndex'), js.indexOf('function matchIndex'));
    assert.match(idx, /for \(const \[group, pages\] of SECTIONS\.settings\.groups\)/);
    assert.match(idx, /for \(const \[id, label, keys\] of POLICY_GROUPS\)/);
    assert.match(idx, /#\/settings\?part=pol-\$\{id\}/);
    assert.match(idx, /for \(const \[key, label, line\] of FEEDS\)/);
    // every "###" of the dashboard guide's Settings chapter opens its page
    const guide = read('docs/DASHBOARD.md');
    const chapter = guide.slice(guide.indexOf('\n## Settings\n'), guide.indexOf('\n## ', guide.indexOf('\n## Settings\n') + 5));
    const pages = js.slice(js.indexOf('const GUIDE_PAGES = {'), js.indexOf('function settingsIndex'));
    const heads = [...chapter.matchAll(/^### (.*)$/gm)].map(m => m[1]);
    assert.ok(heads.length >= 10);
    for (const head of heads) {
        const m = new RegExp(`'${head.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}': '([a-z]+)`).exec(pages);
        assert.ok(m, `${head} has a page`);
        assert.ok(new RegExp(`\\b${m[1]}: `).test(js.slice(js.indexOf('const ROUTES0 = {'))), `${m[1]} is a page`);
    }
});
