'use strict';
// (0.6.243) Health → Performance: what is working and how well, from the day's counters (store stats) and the emails'
// records. Nothing about any email is counted: only numbers, the lookups' names and the threat lists' names.
//   1. How long after Gmail received an email its check finished (lat_0 … lat_9: the day's emails in time bands).
//   2. Gmail's slow or busy answers and the checks that failed (gmailTrouble_*, checkFailed, checkGaveUp).
//   3. Copies of district-wide email (0.6.241): bodies reused (copyBodyReused) and headers read for nothing (copyHeadersWasted).
//   4. Each threat list's matches in the records, and how reviewers answered them; (0.6.292) and, for each list, the domains it
//      matched (the sender's domain, or a link's site), with the same counts: which entries cause its false alarms. A domain
//      is a sender organization's or a website's, never an address or a person's name.
//   5. Answers reused rather than worked out again: each lookup's answers from memory, the shared store, or fresh
//      (reuse_<lookup>_<memory|store|fresh>).

// Upper edges of the time bands, in seconds; the last band is everything slower.
const LAT_EDGES = [5, 15, 30, 60, 120, 300, 600, 1800, 3600];
const latBand = (ms) => { const s = ms / 1000; const i = LAT_EDGES.findIndex(e => s < e); return i < 0 ? LAT_EDGES.length : i; };
const bandWords = (i) => (i < LAT_EDGES.length ? `under ${secs(LAT_EDGES[i])}` : `over ${secs(LAT_EDGES[LAT_EDGES.length - 1])}`);
// (0.6.253) The hour of the day (00-23) in the organization's time zone, for the counters by hour (lh_HH …).
const hourFmts = new Map();
function hourIn(ms, timeZone) {
    const z = timeZone || 'UTC';
    if (z === 'UTC' || z === 'Etc/UTC') return new Date(ms).toISOString().slice(11, 13);
    if (!hourFmts.has(z)) { let f = null; try { f = new Intl.DateTimeFormat('en-US', { timeZone: z, hour: '2-digit', hourCycle: 'h23' }); } catch (e) { /* unknown: UTC */ } hourFmts.set(z, f); }
    const f = hourFmts.get(z);
    if (!f) return new Date(ms).toISOString().slice(11, 13);
    const h = (f.formatToParts(new Date(ms)).find(x => x.type === 'hour') || {}).value;
    return String(Number(h) % 24).padStart(2, '0');
}
// (0.6.253) The counters by hour of the day: emails timed (lh_), those over 2 minutes (lh2_) and over 5 (lh5_), worker
// instances that started (ws_), and Gmail notifications a starting instance held a moment (pw_) or answered "later" (pr_).
const HOUR_FIELDS = { emails: 'lh_', over2min: 'lh2_', over5min: 'lh5_', starts: 'ws_', held: 'pw_', refused: 'pr_' };
const HOURS = Array.from({ length: 24 }, (_, i) => String(i).padStart(2, '0'));
// (0.6.292) The domains a list matched on one record: the sender's domain when a sender sign names the list, and the sites
// the dangerous-links sign names (the site a link passes through, when the list matched that one), or a kept link's site
// whose reason names it. Only domains: an
// address's local part is never kept. A sign that names the list without being about the sender or a link counts as "other".
const LIST_DOMAINS_MAX = 40;
const SENDER_SIGN = /^(?:sender-|scam-sender|reply-to-|return-path-)/;
const hostOfUrl = (u) => { try { return new URL(String(u)).hostname.toLowerCase().replace(/^www\./, ''); } catch (e) { return ''; } };
function matchedDomains(r, name) {
    const out = new Map();
    const add = (domain, where) => { const d = String(domain || '').toLowerCase().replace(/\.+$/, ''); if (d && /^[a-z0-9.-]+\.[a-z0-9-]+$/.test(d)) out.set(`${where}|${d}`, { domain: d, where }); };
    const senderDomain = String((r.sender && r.sender.address) || r.senderAddress || '').toLowerCase().split('@')[1] || '';
    for (const s of r.signals || []) {
        const t = String((s && s.text) || '');
        if (!t.includes(name)) continue;
        if (SENDER_SIGN.test(String(s.kind || ''))) { add(senderDomain || (r.sender && r.sender.domain), 'sender'); continue; }
        // The server that delivered it to Gmail on a list ("(mail.example.org, 203.0.113.5) is on …"): its domain.
        if (/^route-/.test(String(s.kind || ''))) {
            const host = (/\(([a-z0-9.-]+\.[a-z0-9-]+), [0-9a-f.:]+\)/i.exec(t) || [])[1];
            if (host) { add(host, 'server'); continue; }
        }
        if (s.kind === 'dangerous-links') {
            // The sign names the site a link passes through when the list matched that one, and the worst links' sites
            // ("The links: "Pay now", which goes to pay.example; other.example."): the records keep no links of their own.
            const via = new RegExp(`${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} \\(([a-z0-9.-]+), a site the link passes through`, 'i').exec(t);
            if (via) { add(via[1], 'link'); continue; }
            const part = (/ The links?: (.*?)(?:, and \d+ more)?\.(?: Its site| Nothing|$)/.exec(t) || [])[1] || '';
            const hosts = part.split('; ').map(x => (/which goes to ([a-z0-9.-]+)$/i.exec(x.trim()) || /^([a-z0-9.-]+)(?: \(|$)/i.exec(x.trim()) || [])[1]).filter(Boolean);
            if (hosts.length) { for (const h of hosts) add(h.replace(/^www\./, ''), 'link'); continue; }
        }
        if (!(r.links || []).some(l => l && String(l.reason || '').includes(name))) out.set('other|', { domain: '', where: 'other' });
    }
    for (const l of r.links || []) {
        if (!l || !String(l.reason || '').includes(name)) continue;
        // "listed as phishing by <list> (<site>, a site the link passes through on the way)": that site, else where it leads.
        const reason = String(l.reason || ''), at = reason.indexOf(`${name} (`);
        const via = at >= 0 ? (/^\(([a-z0-9.-]+), a site the link passes through/i.exec(reason.slice(at + name.length + 1)) || [])[1] : '';
        add(via || hostOfUrl(l.finalUrl || l.url), 'link');
    }
    return [...out.values()];
}
function secs(s) { return s < 60 ? `${s} s` : s < 3600 ? `${s / 60} min` : `${s / 3600} h`; }

// The lookups whose answers can be reused: the timing step's name → [field id, words].
const LOOKUPS = {
    'AI model': ['ai', 'AI model (the same text scored before)'],
    'Link following': ['follow', 'Link following (where a link leads)'],
    'Site check (Cloudflare)': ['cloudflare', 'Cloudflare site check'],
    'Safe Browsing': ['safeBrowsing', 'Google Safe Browsing'],
    'Spamhaus': ['spamhaus', 'Spamhaus'],
    'Domain age (RDAP)': ['rdap', 'Domain age (RDAP)'],
    'Gmail: access token for the mailbox': ['gmailToken', 'Gmail access tokens'],
    'Known-malware lookup (attachments)': ['fileHash', 'Attachments\' fingerprints (MalwareBazaar, OTX)']
};
const FROM = { memory: 'memory', store: 'store', network: 'fresh', fresh: 'fresh' };
// The counter for one lookup answer, or null for a step that isn't counted.
function reuseField(step, from) { const l = LOOKUPS[step], f = FROM[from]; return l && f ? `reuse_${l[0]}_${f}` : null; }

// (0.6.245) Whether the AI was given the sender's history (src/context-facts.js historyRecordOf), and why not.
const HISTORY = { given_service: 'Given: the service\'s own history', given_gmail: 'Given: from the reader\'s mailbox (Gmail)',
    missing_inside: 'Not given: mail from your own people', missing_unverified: 'Not given: Gmail didn\'t confirm the sender',
    'missing_no-sender': 'Not given: no sender tracked (a relay or notification)', missing_learning: 'Not given: first seen in the learning period',
    missing_unknown: 'Not given: other' };
const TROUBLE = { hang: 'Gmail didn\'t start answering in time', download: 'A download stalled', busy: 'Gmail was busy (429/5xx)' };

// The band a share p of the emails falls under: its words, or null with no emails.
function percentile(bands, p) {
    const n = bands.reduce((a, b) => a + b, 0);
    if (!n) return null;
    let acc = 0;
    for (let i = 0; i < bands.length; i++) { acc += bands[i]; if (acc >= p * n) return bandWords(i); }
    return bandWords(bands.length - 1);
}

// The page's figures. stats: the day rows ({ day, field: n }); days: the days asked for, oldest first; records: the emails'
// records of those days; listNames: the threat lists' names (feeds.status()).
function performanceView({ stats = [], days = [], records = [], listNames = [], copyBodies = true }) {
    const by = new Map(days.map(d => [d, {}]));
    for (const r of stats) { const t = by.get(r.day); if (!t) continue; for (const [k, v] of Object.entries(r)) if (k !== 'day' && typeof v === 'number') t[k] = (t[k] || 0) + v; }
    const sum = (f) => [...by.values()].reduce((a, t) => a + (t[f] || 0), 0);
    const bandsOf = (t) => Array.from({ length: LAT_EDGES.length + 1 }, (_, i) => t[`lat_${i}`] || 0);
    // 1. Delays
    const all = Array.from({ length: LAT_EDGES.length + 1 }, (_, i) => sum(`lat_${i}`));
    const latency = {
        emails: all.reduce((a, b) => a + b, 0), median: percentile(all, 0.5), p95: percentile(all, 0.95),
        bands: all.map((n, i) => ({ band: bandWords(i), n })),
        days: days.map(d => { const b = bandsOf(by.get(d)); return { day: d, emails: b.reduce((x, y) => x + y, 0), median: percentile(b, 0.5), p95: percentile(b, 0.95), slow: b.slice(LAT_EDGES.indexOf(300) + 1).reduce((x, y) => x + y, 0) }; })
    };
    // (0.6.253) By hour of the day (the organization's time zone): all the days together, and each day's hours with anything.
    const hourRow = (t, hh) => Object.assign({ hour: hh }, ...Object.entries(HOUR_FIELDS).map(([k, f]) => ({ [k]: t[`${f}${hh}`] || 0 })));
    const any = (x) => Object.keys(HOUR_FIELDS).some(k => x[k]);
    const allDays = {};
    for (const t of by.values()) for (const [k, v] of Object.entries(t)) if (/^(lh|lh2|lh5|ws|pw|pr)_\d\d$/.test(k)) allDays[k] = (allDays[k] || 0) + v;
    latency.hours = HOURS.map(hh => hourRow(allDays, hh));
    latency.dayHours = days.map(d => ({ day: d, hours: HOURS.map(hh => hourRow(by.get(d), hh)).filter(any) })).filter(x => x.hours.length);
    // 2. Trouble
    const troubleDays = days.map(d => { const t = by.get(d); return Object.assign({ day: d, failed: t.checkFailed || 0, gaveUp: t.checkGaveUp || 0 }, ...Object.keys(TROUBLE).map(k => ({ [k]: t[`gmailTrouble_${k}`] || 0 }))); });
    const trouble = { kinds: Object.entries(TROUBLE).map(([k, words]) => ({ kind: k, words, n: sum(`gmailTrouble_${k}`) })), failed: sum('checkFailed'), gaveUp: sum('checkGaveUp'), days: troubleDays };
    // 3. Copies
    // (0.6.252) kept: bodies kept for their copies (copyBodyKept).
    const copies = { on: copyBodies, reused: sum('copyBodyReused'), wasted: sum('copyHeadersWasted'), kept: sum('copyBodyKept'),
        days: days.map(d => ({ day: d, reused: by.get(d).copyBodyReused || 0, wasted: by.get(d).copyHeadersWasted || 0, kept: by.get(d).copyBodyKept || 0 })) };
    // 4. Threat lists: a record matched a list when its signs or links name it ("listed as phishing by <list>").
    const names = [...new Set(listNames.filter(Boolean))];
    const lists = names.map(name => ({ name, emails: 0, phishing: 0, falseAlarms: 0, unanswered: 0 }));
    const doms = new Map(lists.map(l => [l.name, new Map()]));
    for (const r of records) {
        const text = [].concat((r.signals || []).map(s => s && s.text), (r.links || []).map(l => l && l.reason)).filter(Boolean).join('\n');
        if (!text) continue;
        const outcome = r.falseAlarm === false ? 'phishing' : r.falseAlarm === true ? 'falseAlarms' : 'unanswered';
        for (const l of lists) {
            if (!text.includes(l.name)) continue;
            l.emails++;
            l[outcome]++;
            // (0.6.292) Where the list matched: each domain counted once per email.
            const m = doms.get(l.name);
            for (const w of matchedDomains(r, l.name)) {
                const k = `${w.where}|${w.domain}`;
                const e = m.get(k) || { domain: w.domain, where: w.where, emails: 0, phishing: 0, falseAlarms: 0, unanswered: 0 };
                e.emails++; e[outcome]++;
                m.set(k, e);
            }
        }
    }
    for (const l of lists) {
        const all = [...doms.get(l.name).values()].sort((a, b) => b.falseAlarms - a.falseAlarms || b.emails - a.emails || a.domain.localeCompare(b.domain));
        l.domains = all.slice(0, LIST_DOMAINS_MAX);
        if (all.length > LIST_DOMAINS_MAX) l.domainsMore = all.length - LIST_DOMAINS_MAX;
    }
    lists.sort((a, b) => b.emails - a.emails || a.name.localeCompare(b.name));
    // 5. Reuse
    const reuse = Object.values(LOOKUPS).map(([id, words]) => {
        const memory = sum(`reuse_${id}_memory`), store = sum(`reuse_${id}_store`), fresh = sum(`reuse_${id}_fresh`), total = memory + store + fresh;
        return { id, words, memory, store, fresh, total, reused: total ? (memory + store) / total : null };
    });
    // 6. Sender history (0.6.245)
    const histRows = Object.entries(HISTORY).map(([k, words]) => ({ kind: k, words, n: sum(`hist_${k}`) }));
    const histN = histRows.reduce((a, r) => a + r.n, 0), histGiven = histRows.filter(r => r.kind.startsWith('given_')).reduce((a, r) => a + r.n, 0);
    const history = { emails: histN, given: histGiven, rows: histRows,
        days: days.map(d => { const t = by.get(d); const n = Object.keys(HISTORY).reduce((a, k) => a + (t[`hist_${k}`] || 0), 0); return { day: d, emails: n, given: (t.hist_given_service || 0) + (t.hist_given_gmail || 0) }; }) };
    return { days, latency, trouble, copies, lists, reuse, history, recordsRead: records.length };
}

module.exports = { matchedDomains, LIST_DOMAINS_MAX, LAT_EDGES, latBand, hourIn, HOUR_FIELDS, bandWords, percentile, reuseField, LOOKUPS, TROUBLE, HISTORY, performanceView };
