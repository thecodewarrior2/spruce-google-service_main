'use strict';
// (0.6.249) The dashboard's saved copy of its record cache (src/dashboard/cache.js): one compressed file in a private
// Cloud Storage bucket of the project (deploy/install.sh: DASHBOARD_CACHE_BUCKET, public access prevented, no soft delete,
// files deleted 7 days after they were written). A dashboard instance that starts reads this one file instead of a
// month of records from Firestore, then only the records changed since it was written. It holds what the cache holds
// (the slim copies of the records: no email bodies) and nothing else; deploy/clear-data.sh deletes it with the records.
// Only the services' account may read or write it (the bucket's own permission, on this bucket only).
const { GoogleAuth } = require('google-auth-library');

const OBJECT = 'dashboard-cache.json.gz';

function createSavedCache({ bucket, object = OBJECT, fetch: f = fetch, googleAuth = null }) {
    let auth = googleAuth;
    const token = async () => {
        auth = auth || new GoogleAuth({ scopes: ['https://www.googleapis.com/auth/devstorage.read_write'] });
        const t = await (await auth.getClient()).getAccessToken();
        return t.token || t;
    };
    const fail = async (res, what) => {
        const text = await res.text().catch(() => '');
        let why = text;
        try { why = (JSON.parse(text).error || {}).message || text; } catch (e) { /* not JSON */ }
        return Object.assign(new Error(`Cloud Storage answered HTTP ${res.status} to ${what}: ${String(why).slice(0, 200)}`), { httpStatus: res.status });
    };
    const b = encodeURIComponent(bucket), o = encodeURIComponent(object);
    return {
        where: `gs://${bucket}/${object}`,
        // The file's bytes, or null when there is none.
        async load() {
            const res = await f(`https://storage.googleapis.com/storage/v1/b/${b}/o/${o}?alt=media`, { headers: { authorization: `Bearer ${await token()}` } });
            if (res.status === 404) return null;
            if (!res.ok) throw await fail(res, 'a read');
            return Buffer.from(await res.arrayBuffer());
        },
        // The file replaced by these bytes.
        async save(buf) {
            const res = await f(`https://storage.googleapis.com/upload/storage/v1/b/${b}/o?uploadType=media&name=${o}`, {
                method: 'POST', headers: { authorization: `Bearer ${await token()}`, 'content-type': 'application/octet-stream' }, body: buf });
            if (!res.ok) throw await fail(res, 'a write');
        },
        async remove() {
            const res = await f(`https://storage.googleapis.com/storage/v1/b/${b}/o/${o}`, { method: 'DELETE', headers: { authorization: `Bearer ${await token()}` } });
            if (!res.ok && res.status !== 404) throw await fail(res, 'a deletion');
        }
    };
}

// For tests: the file in memory.
function memorySavedCache() {
    let bytes = null;
    return { where: 'memory', saves: 0, async load() { return bytes; }, async save(buf) { bytes = Buffer.from(buf); this.saves++; }, async remove() { bytes = null; } };
}

module.exports = { createSavedCache, memorySavedCache, OBJECT };
