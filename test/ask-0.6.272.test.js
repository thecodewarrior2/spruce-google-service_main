'use strict';
// (0.6.272) Ask the docs: Gemini on Vertex AI answers from the docs' best sections, off by default, under the cost
// limits the admins set; the AI models' docs and the changelog in Help.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const http = require('http');
const path = require('path');
const A = require('../src/ask');
const hs = require('../src/help-search');
const { createApp, moderatorMay } = require('../src/server');
const { loadConfig } = require('../src/config');
const { MemoryStore } = require('../src/store/memory');
const { buildDemo } = require('../src/demo/seed');
const { Service } = require('../src/pipeline');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const gmail = { labelId: async (u, n) => `L_${n}`, modify: async () => ({}) };
const DOCS = [{ id: 'guide', title: 'Made-up guide', markdown: `Intro.

## The brake
When too many emails are moved within an hour, moving stops until an admin resumes it on Today.

## Enforce mode
Switch from monitor to enforce mode in Settings → Policy → Mode, with the project ID.

## Weekly summary
An email to the admins each Monday.
` }];
const docs = () => DOCS.map(d => ({ id: d.id, title: d.title, sections: hs.sectionsOf(d.title, d.markdown) }));

test('0.6.272: a question ranks sections by its meaningful words; common words are left out', () => {
    const r = hs.rankSections(docs(), 'How do I turn on enforce mode?');
    assert.equal(r[0].heading, 'Enforce mode');
    assert.equal(hs.rankSections(docs(), 'Why did the brake stop moving mail?')[0].heading, 'The brake');
    assert.deepStrictEqual(hs.rankSections(docs(), 'how do I do it?'), [], 'nothing but common words');
    const weighted = hs.rankSections([{ id: 'a', title: 'A', sections: hs.sectionsOf('A', '## Brake\nbrake'), weight: 0.5 }, { id: 'b', title: 'B', sections: hs.sectionsOf('B', '## Brake\nbrake') }], 'brake');
    assert.deepStrictEqual(weighted.map(x => x.doc), ['b', 'a'], 'a lighter doc ranks lower');
    const long = Array.from({ length: 50 }, (_, i) => (i === 30 ? 'The brake stops moving.' : `Paragraph ${i} about something else entirely.`)).join('\n\n');
    assert.equal(hs.excerpt(long, 'brake', 200), 'The brake stops moving.');
});

test('0.6.272: settings: off by default; limits checked; a bad value changes nothing', () => {
    const d = A.settingsOf(null);
    assert.equal(d.on, false);
    assert.equal(d.monthlyLimit, 5);
    assert.equal(d.dailyLimit, 0);
    assert.deepStrictEqual(A.changed(null, { on: true, monthlyLimit: '12.5', dailyLimit: '' }).settings.monthlyLimit, 12.5);
    assert.match(A.changed(null, { monthlyLimit: 0 }).error, /Monthly limit/);
    assert.match(A.changed(null, { monthlyLimit: 5000 }).error, /Monthly limit/);
    assert.match(A.changed(null, { monthlyLimit: 5, dailyLimit: 9 }).error, /daily limit can't be more/);
    assert.match(A.changed(null, { model: 'gemini 2.5; drop' }).error, /Model/);
    assert.match(A.changed(null, { location: '../x' }).error, /Location/);
    assert.match(A.changed(null, { inputPrice: -1 }).error, /Input price/);
});

test('0.6.272: usage resets each UTC day and month; a question that could pass a limit is refused', () => {
    const t = Date.UTC(2026, 11, 19, 12);
    const u = A.usageNow({ day: '2026-12-18', month: '2026-12', dayQuestions: 4, dayCost: 0.5, monthQuestions: 9, monthCost: 1 }, t);
    assert.deepStrictEqual([u.dayQuestions, u.dayCost, u.monthQuestions, u.monthCost], [0, 0, 9, 1]);
    const v = A.usageNow({ day: '2026-11-30', month: '2026-11', monthCost: 4.9 }, t);
    assert.equal(v.monthCost, 0);
    const s = A.settingsOf({ on: true, monthlyLimit: 1, dailyLimit: 0.1 });
    assert.equal(A.limitReached(s, { monthCost: 0.5, dayCost: 0 }, 0.01), null);
    assert.match(A.limitReached(s, { monthCost: 0.995, dayCost: 0 }, 0.01), /This month's limit/);
    assert.match(A.limitReached(s, { monthCost: 0.2, dayCost: 0.095 }, 0.01), /Today's limit/);
    assert.ok(Math.abs(A.costOf(A.settingsOf(null), 1e6, 1e6) - 2.8) < 1e-9);
    assert.ok(A.worstCost(A.settingsOf(null), 35000) < 0.01, 'a question costs well under a cent at most');
});

test('0.6.272: a question sends only the question, the last turns and doc sections; the answer cites them; usage is counted', async () => {
    const store = new MemoryStore();
    const sent = [];
    const generate = async (x) => { sent.push(x); return { candidates: [{ content: { parts: [{ text: 'Use Settings → Policy → Mode [1].' }] } }], usageMetadata: { promptTokenCount: 4000, candidatesTokenCount: 100, thoughtsTokenCount: 50 } }; };
    const ask = A.createAsk({ cfg: { project: 'madeup-proj' }, store, docs, generate, now: () => Date.UTC(2026, 11, 19) });
    assert.equal((await ask.ask({ question: 'enforce mode?' })).status, 409, 'off by default');
    assert.equal(sent.length, 0);
    await ask.change({ on: true, monthlyLimit: 2 }, 'admin@maple-schools.example');
    const out = await ask.ask({ question: '  How do I switch to enforce mode?  ', history: [{ role: 'user', text: 'Hello' }, { role: 'model', text: 'Hi.' }, { role: 'system', text: 'x' }] });
    assert.equal(out.answer, 'Use Settings → Policy → Mode [1].');
    assert.deepStrictEqual(out.sources.map(x => [x.n, x.heading, x.slug]), [[1, 'Enforce mode', 'enforce-mode']], 'only the cited sections');
    assert.equal(sent[0].project, 'madeup-proj');
    assert.equal(sent[0].model, 'gemini-3.5-flash-lite');
    assert.equal(sent[0].location, 'global');
    const body = sent[0].body;
    assert.match(body.systemInstruction.parts[0].text, /Answer only from the numbered documentation sections/);
    assert.equal(body.contents.length, 4, 'three earlier turns and the question');
    assert.deepStrictEqual(body.contents.map(c => c.role), ['user', 'model', 'user', 'user']);
    assert.match(body.contents[3].parts[0].text, /\[1\] Made-up guide → Enforce mode\nSwitch from monitor/);
    assert.match(body.contents[3].parts[0].text, /Question: How do I switch to enforce mode\?$/);
    assert.equal(body.generationConfig.maxOutputTokens, A.MAX_OUTPUT_TOKENS);
    const u = await ask.usage();
    assert.equal(u.monthQuestions, 1);
    assert.ok(Math.abs(u.monthCost - (4000 * 0.3 + 150 * 2.5) / 1e6) < 1e-12);
    assert.equal(u.monthIn, 4000);
    assert.equal(u.monthOut, 150);
    const kept = JSON.stringify(await store.getState('askUsage')) + JSON.stringify(await store.getState('askDocs'));
    assert.doesNotMatch(kept, /enforce mode|Settings → Policy/, 'nothing of the question or answer is kept');
    const ev = (await store.listEvents(0)).map(e => e.text).join(' | ');
    assert.match(ev, /admin@maple-schools\.example turned on Ask the docs/);
    assert.match(ev, /cost limits: \$2\.00 a month, no daily limit/);
});

test('0.6.272: at the limit nothing is sent; Google\'s refusals say what to do', async () => {
    const store = new MemoryStore();
    let calls = 0;
    const generate = async () => { calls++; const e = new Error('Permission denied'); e.status = 403; throw e; };
    const ask = A.createAsk({ cfg: { project: 'madeup-proj' }, store, docs, generate, now: () => Date.UTC(2026, 11, 19) });
    await ask.change({ on: true, monthlyLimit: 1 }, 'a@maple-schools.example');
    const e403 = await ask.ask({ question: 'What does the brake do?' });
    assert.equal(e403.status, 502);
    assert.match(e403.error, /deploy\/install\.sh.*Vertex AI User/);
    await store.setState('askUsage', { day: '2026-12-19', month: '2026-12', monthCost: 0.999 });
    const limited = await ask.ask({ question: 'What does the brake do?' });
    assert.equal(limited.status, 429);
    assert.match(limited.error, /This month's limit for Ask the docs \(\$1\.00\) is reached/);
    assert.equal(calls, 1, 'not sent at the limit');
    assert.equal((await ask.usage()).refused, 1);
    const g404 = A.createAsk({ cfg: { project: 'p' }, store: new MemoryStore(), docs, generate: async () => { const e = new Error('not found'); e.status = 404; throw e; } });
    await g404.change({ on: true }, 'a');
    assert.match((await g404.ask({ question: 'brake?' })).error, /no model gemini-3\.5-flash-lite at global .*retired it.*successor/);
});

test('0.6.272: the Vertex AI call: the model\'s generateContent, as the service, in the location set', async () => {
    const urls = [];
    const gen = A.createVertex({ googleAuth: { getClient: async () => ({ getAccessToken: async () => ({ token: 'tok' }) }) },
        fetch: async (url, o) => { urls.push([url, o.headers.authorization]); return { ok: true, status: 200, text: async () => '{"candidates":[]}' }; } });
    await gen({ project: 'madeup-proj', location: 'global', model: 'gemini-3.5-flash-lite', body: {} });
    await gen({ project: 'madeup-proj', location: 'us-central1', model: 'gemini-3.5-flash-lite', body: {} });
    assert.deepStrictEqual(urls, [
        ['https://aiplatform.googleapis.com/v1/projects/madeup-proj/locations/global/publishers/google/models/gemini-3.5-flash-lite:generateContent', 'Bearer tok'],
        ['https://us-central1-aiplatform.googleapis.com/v1/projects/madeup-proj/locations/us-central1/publishers/google/models/gemini-3.5-flash-lite:generateContent', 'Bearer tok']]);
});

test('0.6.272: the routes: moderators may ask, only admins change it (with the project ID); demo mode calls no AI', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const srv = http.createServer(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
    await new Promise(r => srv.listen(0, r));
    const call = (method, p, body) => new Promise((resolve, reject) => {
        const req = http.request({ port: srv.address().port, path: p, method, headers: { 'x-requested-with': 'spruce-dashboard', 'content-type': 'application/json' } }, (res) => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(d) })); });
        req.on('error', reject); if (body) req.write(JSON.stringify(body)); req.end();
    });
    try {
        assert.equal((await call('GET', '/api/ask/state')).body.on, false);
        assert.equal((await call('POST', '/api/ask/settings', { on: true, projectId: 'wrong' })).status, 403);
        assert.equal((await call('POST', '/api/ask/settings', { on: true, monthlyLimit: 3, projectId: 'demo-project' })).body.settings.on, true);
        const a = await call('POST', '/api/ask', { question: 'How do I switch to enforce mode?' });
        assert.equal(a.status, 200);
        assert.equal(a.body.demo, true);
        assert.ok(a.body.sources.length && a.body.sources.every(x => x.doc && x.heading));
        const page = (await call('GET', '/api/ask')).body;
        assert.equal(page.usage.monthQuestions, 1);
        assert.equal(page.settings.monthlyLimit, 3);
    } finally { srv.close(); }
    assert.equal(moderatorMay('POST /api/ask'), true);
    assert.equal(moderatorMay('GET /api/ask/state'), true);
    assert.equal(moderatorMay('GET /api/ask'), false);
    assert.equal(moderatorMay('POST /api/ask/settings'), false);
});

test('0.6.272: Help shows the AI models\' docs and the changelog; the model\'s docs come pinned with the model', async () => {
    const vendor = JSON.parse(read('vendor/spruce/VENDOR.json'));
    for (const f of ['vendor/spruce/models/TINYPHISHLLM-README.md', 'vendor/spruce/models/TINYPHISHLLM-CHANGELOG.md']) assert.match(vendor.modelSource.files[f].sha256, /^[0-9a-f]{64}$/, f);
    assert.match(read('tools/sync-model.js'), /\['README\.md', 'vendor\/spruce\/models\/TINYPHISHLLM-README\.md'\]/);
    assert.match(read('Dockerfile'), /^COPY CHANGELOG\.md \.\/CHANGELOG\.md$/m);
    assert.match(read('.dockerignore'), /^!CHANGELOG\.md$/m);
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const srv = http.createServer(createApp({ cfg, store: new MemoryStore(), service: new Service({ cfg, store: new MemoryStore(), gmail }) }));
    await new Promise(r => srv.listen(0, r));
    const get = (p) => new Promise((resolve, reject) => http.get({ port: srv.address().port, path: p }, (res) => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(d) })); }).on('error', reject));
    try {
        for (const [id, re] of [['model', /ELECTRA-small/], ['changelog', /## 0\.6\.272/], ['modelchanges', /## /], ['modelrepo', /phish-tiny/], ['scaling', /## /], ['retraining', /## /], ['adultmodel', /picture/]]) {
            const d = await get(`/api/help?doc=${id}`);
            assert.equal(d.status, 200, id);
            assert.match(d.body.markdown, re, id);
        }
        assert.equal((await get('/api/help?doc=readme')).status, 404, 'Ask-only docs are not Help pages');
        assert.equal((await get('/api/help?doc=__proto__')).status, 404);
    } finally { srv.close(); }
    const js = read('public/app.js');
    assert.match(js, /\['The AI models', \[\['helpmodel', 'phish-tiny'\]/);
    assert.match(js, /\['askdocs', 'Ask the docs \(Gemini\)'\]/);
});

test('0.6.272: the panel in the menu: asks when on, searches when off; Settings page with the limits; install.sh sets it up', () => {
    const js = read('public/app.js'), css = read('public/app.css'), html = read('public/index.html');
    assert.match(html, /<section class="ask-panel" id="askPanel" aria-labelledby="askTitle" hidden><\/section>\n\s*<div class="mode-card"/);
    const panel = js.slice(js.indexOf('const askState'), js.indexOf('async function initAsk'));
    assert.match(panel, /api\('\/api\/ask', \{ method: 'POST', body: \{ question: q, history \} \}\)/);
    assert.match(panel, /api\(`\/api\/help\/search\?q=\$\{encodeURIComponent\(q\)\}`\)/);
    assert.match(panel, /role: 'log', 'aria-live': 'polite'/);
    assert.match(panel, /Don\\'t paste emails here/);
    assert.match(panel, /markdown\(t\.text\)/, 'the answer is rendered as text (never HTML)');
    assert.match(panel, /if \(!askState\.on\) \{ panel\.hidden = true;/, '(0.6.276) off, the panel isn\'t shown');
    assert.match(js, /initAsk\(\);/);
    const page = js.slice(js.indexOf('async function askDocsPage'), js.indexOf('async function setupPage'));
    assert.match(page, /confirmForm\('Save', '\/api\/ask\/settings'/);
    assert.match(page, /monthlyLimit: monthly\.value\.trim\(\), dailyLimit: daily\.value\.trim\(\)/);
    assert.match(css, /\.ask-panel \{ flex: 1 0 auto; min-height: 210px;/, 'never squeezed below its content: the menu scrolls instead');
    // (0.6.277) a hidden panel doesn't take the mode card's margin away: the card and the footer stay in the bottom corner
    assert.match(css, /\.ask-panel:not\(\[hidden\]\) \+ \.mode-card \{ margin-top: 0; \}/);
    assert.doesNotMatch(css, /\.ask-panel \+ \.mode-card/);
    assert.match(css, /\.mode-card\[hidden\] \+ \.side-foot \{ margin-top: auto; \}/);
    const install = read('deploy/install.sh');
    assert.match(install, /gcloud services enable aiplatform\.googleapis\.com --quiet/);
    assert.match(install, /--role=roles\/aiplatform\.user --condition=None/);
    assert.equal(JSON.parse(read('package.json')).installLevel, 15);
});
