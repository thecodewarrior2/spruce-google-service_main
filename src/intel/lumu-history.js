'use strict';
// (0.6.170) Lumu's history: every domain and server address the district's Lumu incidents have named, kept for good.
//
// Lumu's Defender API answers with the incidents open now; one an admin closes in Lumu disappears from the next answer, and
// before 0.6.170 its domain stopped counting here ten minutes later. A domain Lumu once caught the district's network
// contacting is still dangerous in an email after the incident is closed, so every entry is kept here until an admin removes
// it (Settings → Lumu → History). Nothing is removed on its own: not when its incident closes, not when an admin mutes it in
// Lumu, not after any time.
//
// A removed entry is kept as removed (with who and when) and doesn't come back from the incidents it was removed with; a NEW
// incident naming it (one it wasn't removed with) brings it back, and that is noted in Activity. An admin can also put a
// removed entry back.
//
// Kept in the store (state LUMU_HISTORY, in parts when large): { v: 1, entries: { [value]: entry }, backfill?: {...} }, an
// entry { k: 'd' (domain) | 'i' (server address), first, last (when an incident named it: ms), open (named by an open
// incident at the last fetch), inc: [incident ids, the latest MAX_INCIDENTS], types: [adversary types],
// removed?: { at, by, inc: [incident ids it was removed with] } }. Nothing about any email.
const LUMU_HISTORY = 'lumuHistory';
const MAX_INCIDENTS = 10;
const MAX_ENTRIES = 50000;

function createLumuHistory({ store, now = () => Date.now(), log = console }) {
    const read = async () => {
        const h = await store.getState(LUMU_HISTORY).catch((e) => { log.error && log.error('Lumu history:', e); throw e; });
        return h && h.entries ? h : { v: 1, entries: {} };
    };
    const write = (h) => store.setState(LUMU_HISTORY, h);

    // One fetch's indicators ([{ value, kind: 'domain' | 'ip', id, types, open }]) into the history. full: this was every open
    // incident (an entry it doesn't name is no longer open). Returns { added: [values], back: [values] }.
    async function merge(indicators, { full = true } = {}) {
        const h = await read();
        const t = now(), seen = new Set(), added = [], back = [];
        for (const x of indicators || []) {
            const value = String(x.value || '').toLowerCase();
            if (!value) continue;
            let e = h.entries[value];
            if (!e) {
                if (Object.keys(h.entries).length >= MAX_ENTRIES) continue;
                e = h.entries[value] = { k: x.kind === 'ip' ? 'i' : 'd', first: t, last: t, open: false, inc: [], types: [] };
                added.push(value);
            }
            e.last = Math.max(e.last || 0, t);
            if (x.open !== false) { e.open = true; seen.add(value); }
            if (x.id && !e.inc.includes(x.id)) e.inc = [...e.inc, x.id].slice(-MAX_INCIDENTS);
            for (const ty of x.types || []) if (!e.types.includes(ty)) e.types.push(ty);
            // Removed: back only with an incident it wasn't removed with.
            if (e.removed && x.id && !(e.removed.inc || []).includes(x.id)) { delete e.removed; back.push(value); }
        }
        if (full) for (const [v, e] of Object.entries(h.entries)) if (e.open && !seen.has(v)) e.open = false;
        await write(h);
        if (back.length) await store.addEvent({ kind: 'lists', text: `Lumu named ${back.length === 1 ? 'an entry' : `${back.length} entries`} an admin had removed from its history in a new incident: ${back.slice(0, 5).join(', ')}${back.length > 5 ? ` and ${back.length - 5} more` : ''}. ${back.length === 1 ? 'It counts' : 'They count'} again (Settings → Lumu → History).` }).catch(() => {});
        return { added, back };
    }
    // The entries that count (every one not removed): { domains, ips }.
    async function lists() {
        const h = await read();
        const domains = [], ips = [];
        for (const [v, e] of Object.entries(h.entries)) if (!e.removed) (e.k === 'i' ? ips : domains).push(v);
        return { domains, ips };
    }
    // For Settings → Lumu: every entry, newest first.
    async function entries() {
        const h = await read();
        return { entries: Object.entries(h.entries).map(([value, e]) => ({ value, kind: e.k === 'i' ? 'ip' : 'domain', first: e.first, last: e.last, open: !!e.open,
            incidents: (e.inc || []).length, types: e.types || [], removed: e.removed ? { at: e.removed.at, by: e.removed.by } : null }))
            .sort((a, b) => (b.last - a.last) || a.value.localeCompare(b.value)), backfill: h.backfill || null };
    }
    // An admin removes an entry (it stops counting at once), or puts a removed one back. null: no such entry.
    async function remove(value, by) {
        const h = await read();
        const e = h.entries[String(value || '').toLowerCase()];
        if (!e) return null;
        if (e.removed) return { already: true };
        e.removed = { at: now(), by: String(by || ''), inc: [...(e.inc || [])] };
        await write(h);
        return { removed: true, kind: e.k === 'i' ? 'ip' : 'domain' };
    }
    async function restore(value) {
        const h = await read();
        const e = h.entries[String(value || '').toLowerCase()];
        if (!e) return null;
        if (!e.removed) return { already: true };
        delete e.removed;
        await write(h);
        return { restored: true, kind: e.k === 'i' ? 'ip' : 'domain' };
    }
    // The one-time look back at incidents already closed (lumu.js backfill): its state.
    async function backfillState() { return (await read()).backfill || null; }
    async function setBackfill(b) { const h = await read(); h.backfill = b; await write(h); }
    return { merge, lists, entries, remove, restore, backfillState, setBackfill };
}

module.exports = { createLumuHistory, LUMU_HISTORY, MAX_INCIDENTS, MAX_ENTRIES };
