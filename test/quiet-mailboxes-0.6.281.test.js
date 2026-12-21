'use strict';
// (0.6.281) A watched mailbox with no Gmail notification for 3 days has its sync position read forward, before Gmail
// forgets its list of changes (about a week) and the mailbox "falls behind". Made-up mailboxes (maple-schools.example).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { GoogleApiError } = require('../src/gmail/client');

const DAY = 24 * 60 * 60 * 1000;
const QUIET = 'quiet.madeup@maple-schools.example', BUSY = 'busy.fakewell@maple-schools.example', LOST = 'lost.testwood@maple-schools.example';
const PHISH = fs.readFileSync(path.join(__dirname, 'fixtures', 'phish-storage.eml'));

async function setup() {
    const store = new MemoryStore();
    const reads = [];
    const history = { [QUIET]: { ids: [], historyId: '300' }, [BUSY]: { ids: [], historyId: '900' } };
    const gmail = {
        addedSince: async (user, from) => { reads.push(user); if (user === LOST) throw new GoogleApiError(404, 'too old', 'history'); return history[user]; },
        profile: async () => ({ historyId: '999' }),
        raw: async (user, id) => ({ id, threadId: `t${id}`, labelIds: ['INBOX', 'UNREAD'], historyId: null, internalDate: Date.now(), raw: PHISH }),
        labelId: async (u, name) => `L_${name}`, modify: async () => ({})
    };
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: [QUIET, BUSY, LOST].join(','), FIRST_SEEN_LEARNING_DAYS: '0' });
    const svc = new Service({ cfg, store, gmail, log: { error() {} } });
    await store.setState('installedAt', Date.now() - 30 * DAY);
    const now = Date.now();
    await store.putUser(QUIET, { watched: true, historyId: '100', lastNotification: now - 4 * DAY });
    await store.putUser(BUSY, { watched: true, historyId: '800', lastNotification: now - DAY });
    await store.putUser(LOST, { watched: true, historyId: '5', lastNotification: now - 9 * DAY });
    return { store, svc, reads, history };
}

test('a quiet mailbox\'s position is read forward; a busy one is left alone; one already forgotten waits for its next email', async () => {
    const { store, svc, reads } = await setup();
    const out = await svc.refreshQuietMailboxes();
    assert.deepEqual([out.quiet, out.refreshed, out.caught, out.failed, out.left], [2, 1, 0, 1, 0]);
    assert.deepEqual(reads.sort(), [LOST, QUIET].sort(), 'the busy mailbox isn\'t read');
    const q = await store.getUser(QUIET);
    assert.equal(q.historyId, '300');
    assert.ok(q.historyRefreshedAt > 0);
    assert.ok(Date.now() - q.lastNotification > 3 * DAY, 'when Gmail last notified is left as it was');
    assert.equal((await store.getUser(LOST)).historyId, '5', 'a forgotten list: the next notification catches up as before');
    assert.ok(!(await store.listEvents()).some(e => e.kind === 'gap'), 'no gap from the refresh itself');
    // Read again only after the pass's time (about a day).
    assert.equal(await svc.refreshQuietMailboxes(), null);
});

test('Inbox mail that arrived without a notification is checked', async () => {
    const { store, svc, history } = await setup();
    history[QUIET] = { ids: ['m1'], historyId: '310' };
    const out = await svc.refreshQuietMailboxes();
    assert.equal(out.caught, 1);
    assert.ok(await store.getRecord(`${QUIET}|m1`), 'judged as a notification would have it judged');
    assert.equal((await store.getUser(QUIET)).historyId, '310');
});
