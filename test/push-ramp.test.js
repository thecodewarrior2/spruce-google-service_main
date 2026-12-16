'use strict';
// 0.6.154: the worker's startup ramp. A new instance takes a few Gmail notifications at once, more each minute; over its
// limit, a notification is answered "later" at once and Pub/Sub delivers it again. Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { loadConfig, pushRamp } = require('../src/config');
const { createApp } = require('../src/server');

test('PUSH_RAMP: the default, a list of its own, off', () => {
    assert.deepEqual(pushRamp(undefined), [4, 8, 16, 16, 32]);
    assert.deepEqual(pushRamp('2, 6,32'), [2, 6, 32]);
    assert.equal(pushRamp('off'), null);
    assert.deepEqual(pushRamp('nonsense'), [4, 8, 16, 16, 32], 'nothing usable: the default');
    assert.deepEqual(loadConfig({ DEMO: '1' }).pushRamp, [4, 8, 16, 16, 32]);
});

test('a new instance takes 4 notifications at once, then more each minute; over it (no wait: rampWaitMs 0), "later" at once without reading it', async () => {
    let t = Date.now();
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: 'maple-schools.example', PUSH_RAMP: '4,8,32' });
    const waiting = [];
    let handled = 0, refused = 0;
    const service = { handleNotification: () => new Promise(r => waiting.push(() => { handled++; r({}); })) };
    const app = createApp({ cfg, store: {}, service, now: () => t, onRampRefused: () => refused++, rampWaitMs: 0 });
    const srv = http.createServer(app);
    await new Promise(r => srv.listen(0, r));
    const note = { message: { data: Buffer.from(JSON.stringify({ emailAddress: 'pat.madeup@maple-schools.example', historyId: '1' })).toString('base64') } };
    const push = () => fetch(`http://127.0.0.1:${srv.address().port}/pubsub/push`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(note) });
    // (until the expected ones have reached the service, however loaded the computer is; then a moment for any extra)
    const settle = async (n) => { for (let i = 0; i < 400 && waiting.length < n; i++) await new Promise(r => setTimeout(r, 10)); await new Promise(r => setTimeout(r, 30)); };
    try {
        const first = [push(), push(), push(), push()];
        await settle(4);
        assert.equal(waiting.length, 4, 'four taken');
        const fifth = await push();
        assert.equal(fifth.status, 503);
        assert.equal((await fifth.json()).ramp, true);
        assert.equal(refused, 1);
        assert.equal(waiting.length, 4, 'the fifth was never read');
        // A minute on: 8 at once.
        t += 61000;
        const more = [push(), push(), push(), push()];
        await settle(8);
        assert.equal(waiting.length, 8);
        assert.equal((await push()).status, 503);
        assert.deepEqual(app.pushStats(), { inFlight: 8, refused: 2, waited: 0, waiting: 0, limit: 8 });
        // Done ones free their places.
        for (const go of waiting.splice(0)) go();
        for (const r of await Promise.all([...first, ...more])) assert.equal(r.status, 204);
        assert.equal(handled, 8);
        // Two minutes on and after: the last step.
        t += 120000;
        assert.equal(app.pushStats().limit, 32);
    } finally { for (const go of waiting.splice(0)) go(); srv.closeAllConnections(); await new Promise(r => srv.close(r)); }
});

test('PUSH_RAMP=off: no limit but Cloud Run\'s', () => {
    const cfg = loadConfig({ DEMO: '1', PUSH_RAMP: 'off' });
    const app = createApp({ cfg, store: {}, service: {} });
    assert.equal(app.pushStats().limit, Infinity);
});
