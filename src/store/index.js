'use strict';
const { MemoryStore } = require('./memory');

function createStore(cfg) {
    if (cfg.store === 'memory') return new MemoryStore();
    if (cfg.store === 'firestore') {
        // (0.6.194) Its reads are counted by source, for Health → Resources → Firestore reads (src/read-count.js).
        const readCount = require('../read-count');
        readCount.patchFirestore(require('@google-cloud/firestore'));
        const { FirestoreStore } = require('./firestore');
        return readCount.wrapStore(new FirestoreStore(cfg));
    }
    throw new Error(`Unknown STORE "${cfg.store}" (memory or firestore).`);
}

module.exports = { createStore };
