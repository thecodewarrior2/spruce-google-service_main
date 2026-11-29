'use strict';
// (0.6.48) The domains public records proved a company's (src/intel/ownership.js), kept for every instance: the link
// checks' company index (vendor/spruce/shared.js learnCompanyDomains) instead of a hand-kept list. In the shared store
// (state provenDomains: domain → { name, state, at }), each entry for KEEP_MS after it was last proven (the ownership
// answers themselves are refreshed after 50 days); read at start and every RELOAD_MS, so what one instance proves the
// others use too. At most MAX entries, the oldest dropped.
// (0.6.107) The index is one shared state, which a few thousand domains took past Firestore's limits for one document
// (1 MiB, 20,000 index entries): every write failed from then on. A large state is now kept compressed in parts
// (src/store/state-parts.js), so MAX only bounds each instance's memory.
const KEEP_MS = 60 * 24 * 60 * 60 * 1000, RELOAD_MS = 30 * 60 * 1000, WRITE_AFTER_MS = 5000, MAX = 5000;
// (0.6.106) Entries learned since 0.6.106 carry v: 2. An older one counts only when what proved it is known and isn't the
// domain's name servers: those were proof until 0.6.105 (they are the registrant's to write), so a domain could have been
// taught as a brand's by its own DNS records. The ownership answers are asked again (src/intel/ownership.js CACHE).
const INDEX_VERSION = 2;
const stillProven = (v) => !!v && (Number(v.v) >= INDEX_VERSION || (!!v.how && !/name servers?/i.test(String(v.how))));

function createCompanyIndex({ store, engine: E, now = () => Date.now(), log = console }) {
    let pending = new Map(), timer = null;
    const fresh = (all) => Object.entries(all || {}).filter(([, v]) => v && v.name && stillProven(v) && now() - (Number(v.at) || 0) < KEEP_MS);
    async function load() {
        const all = (await store.getState('provenDomains').catch(() => null)) || {};
        // (0.6.49) And the domains an admin confirmed from a registry's own page, unless the 30-day check suspended one.
        const confirmed = (await store.getState('confirmedDomains').catch(() => null)) || {};
        const watch = (await store.getState('allowWatch').catch(() => null)) || {};
        const suspended = (d) => !!(watch.domains && watch.domains[d] && watch.domains[d].review && watch.domains[d].review.suspended);
        const list = fresh(all).map(([domain, v]) => ({ domain, name: v.name, state: v.state }))
            .concat(Object.entries(confirmed).filter(([d, v]) => v && v.name && !suspended(d)).map(([domain, v]) => ({ domain, name: v.name, state: 'owned' })));
        E.learnCompanyDomains(list.concat([...pending.entries()].map(([domain, v]) => ({ domain, name: v.name, state: v.state }))), true);
        return list.length;
    }
    async function write() {
        timer = null;
        const add = pending;
        pending = new Map();
        try {
            const all = Object.fromEntries(fresh((await store.getState('provenDomains')) || {}));
            for (const [d, v] of add) if (!all[d] || all[d].state !== 'owned' || v.state === 'owned') all[d] = v;
            const keys = Object.keys(all).sort((a, b) => (all[b].at || 0) - (all[a].at || 0));
            for (const k of keys.slice(MAX)) delete all[k];
            await store.setState('provenDomains', all);
        } catch (e) { log.error('proven domains:', e); for (const [d, v] of add) if (!pending.has(d)) pending.set(d, v); }
    }
    // A domain proven (or likely) the company's: in the index now, in the store shortly (one write for many).
    function learn(domain, name, state, how = '') {
        E.learnCompanyDomains([{ domain, name, state }]);
        const had = pending.get(domain);
        if (!had || had.state !== 'owned' || state === 'owned') pending.set(domain, { name, state, at: now(), how: String(how || '').slice(0, 300), v: INDEX_VERSION });
        if (!timer) { timer = setTimeout(() => { write(); }, WRITE_AFTER_MS); if (timer.unref) timer.unref(); }
    }
    function start() {
        load().catch(e => log.error('proven domains:', e));
        const t = setInterval(() => load().catch(() => {}), RELOAD_MS);
        if (t.unref) t.unref();
    }
    return { learn, load, write, start };
}

module.exports = { createCompanyIndex, stillProven, MAX };
