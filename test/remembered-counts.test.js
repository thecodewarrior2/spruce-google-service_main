'use strict';
// 0.6.216: the dashboard shows how many looked-up answers each service has remembered (the shared cache):
// a "Remembered now" column on About → Looked up, a MalwareBazaar row under abuse.ch's Status, and Remembered
// rows on Spamhaus's and OTX's. Made-up data only.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { MemoryStore } = require('../src/store/memory');
const { loadConfig } = require('../src/config');
const { createApp } = require('../src/server');
const { buildDemo } = require('../src/demo/seed');
const { Service } = require('../src/pipeline');

test('countCached: live entries whose key starts with the prefix, never expired ones', async () => {
    const s = new MemoryStore();
    await s.setCached('sh', 'a1', { x: 1 }, 3600 * 1000);
    await s.setCached('sh', 'a2', { x: 1 }, 3600 * 1000);
    await s.setCached('sh', 'b1', { x: 1 }, -1);                 // already expired
    await s.setCached('hash', 'mb|f1', { x: 1 }, 3600 * 1000);
    await s.setCached('hash', 'otx|f1', { x: 1 }, 3600 * 1000);
    assert.equal(await s.countCached('sh|'), 2);
    assert.equal(await s.countCached('hash|mb|'), 1);
    assert.equal(await s.countCached('hash|otx|'), 1);
    assert.equal(await s.countCached('cf|'), 0);
});

test('the settings API says how many answers each lookup service remembers', async () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: 'pat.madeup@maple-schools.example', DEMO: '1' });
    const { store, intel } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail: {}, intel });
    const srv = http.createServer(createApp({ cfg, store, service }));
    await new Promise(r => srv.listen(0, r));
    try {
        const st = await (await fetch(`http://127.0.0.1:${srv.address().port}/api/settings`)).json();
        const rem = st.optional && st.optional.remembered;
        assert.ok(rem, 'optional.remembered is in the settings answer');
        assert.deepEqual(Object.keys(rem).sort(), ['cloudflare', 'malwareBazaar', 'otx', 'safeBrowsing', 'spamhaus']);
        assert.equal(rem.cloudflare, 63, 'the demo seeds Cloudflare answers');
        assert.equal(rem.spamhaus, 0);
        assert.equal(rem.malwareBazaar, 0);
    } finally { srv.close(); }
});
