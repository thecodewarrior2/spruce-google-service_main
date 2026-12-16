'use strict';
// 0.6.250: Health → Performance's Download JSON: the period asked for (7, 14 or 35 days), and what the numbers were taken
// with (version, checks level, mode, AI models), numbers only. Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { createApp } = require('../src/server');
const PKG = require('../package.json');

const ORG = 'maple-schools.example';

test('GET /api/performance: the period asked for, and what its numbers were taken with; never an address or subject', async () => {
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: ORG });
    const store = new MemoryStore();
    const service = new Service({ cfg, store, gmail: { labelId: async () => 'L', modify: async () => ({}) }, log: { error() {}, warn() {} } });
    for (let i = 0; i < 3; i++) {
        await store.saveRecord({ key: `pe${i}`, user: `kim.madeup@${ORG}`, messageId: `pem${i}`, processedAt: Date.now() - (i * 3 + 1) * 3600 * 1000,
            sender: { address: `desk${i}@unlisted-${i}.example`, domain: `unlisted-${i}.example` }, subject: `Parcel notice ${i}`, status: 'flagged', score: 6,
            action: 'would-move', state: 'inbox', ver: { app: PKG.version, checks: PKG.checksLevel, model: i ? 'phish-tiny-0.32.0' : 'phish-tiny-0.31.0' } });
    }
    const app = createApp({ cfg, store, service });
    const srv = http.createServer(app);
    await new Promise(r => srv.listen(0, r));
    const get = async (p) => (await fetch(`http://127.0.0.1:${srv.address().port}${p}`)).json();
    try {
        const d = await get('/api/performance?days=7');
        assert.equal(d.about.version, PKG.version);
        assert.equal(d.about.checksLevel, PKG.checksLevel);
        assert.equal(d.about.mode, 'monitor');
        assert.equal(d.about.days, 7);
        assert.equal(d.latency.days.length, 7);
        assert.deepEqual(d.about.models, { 'phish-tiny-0.31.0': 1, 'phish-tiny-0.32.0': 2 });
        // The file is the answer without who asked (app.js withoutWho: admin, role, demo).
        const { admin, role, demo, ...file } = d;
        assert.ok(admin && role);
        assert.doesNotMatch(JSON.stringify(file), /@|unlisted-|Parcel notice/, 'numbers only');
        assert.equal((await get('/api/performance?days=35')).about.days, 35);
        assert.equal((await get('/api/performance?days=500')).about.days, 35, 'at most 35');
    } finally { await new Promise(r => srv.close(r)); }
});

test('the page: a Days choice of 7, 14 or 35 and a Download JSON of its numbers', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const page = src.slice(src.indexOf('async function performancePage'), src.indexOf('// 1. Delays', src.indexOf('async function performancePage')));
    assert.match(page, /\[7, 14, 35\]\.includes\(asked\) \? asked : 14/);
    assert.match(page, /api\(`\/api\/performance\?days=\$\{days\}`\)/);
    assert.match(page, /saveJson\(`spruce-performance-\$\{days\}d-/);
    assert.match(src, /const withoutWho = \(x\) => \{[^\n]*delete o\.admin; delete o\.role; delete o\.demo;/, 'the download leaves out who asked');
});
