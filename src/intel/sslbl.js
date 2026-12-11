'use strict';
// (0.6.224) abuse.ch's SSL Blacklist (SSLBL, https://sslbl.abuse.ch/): the TLS certificates botnet control servers use, and
// the addresses of servers seen with one in the past 30 days. Downloaded with the other threat lists, once a day for the
// whole district (src/intel/feeds.js; SSLBL makes its files every 5 minutes and asks not to be asked more often), and
// matched locally: nothing about any email is sent anywhere.
//   - sslblacklist.csv: "Listing date (UTC)","SHA1 Fingerprint","Listing reason" → kind 'cert', matched against the
//     certificate a link's server showed when Follow links connected to it (src/intel/follow.js);
//   - (0.6.231: no longer downloaded) sslipblacklist.csv, the servers' addresses: abuse.ch retired it on 2025-01-03 (its files
//     still exist, each saying so, with no entries), so its download "failed" every day for having none. The code that matched
//     a server address against it (src/engine/route.js, network.js) stays, and matches nothing.
// SSLBL's data is CC0 for any use (abuse.ch terms of use, 3.4), and needs no key; like all abuse.ch data it may not train
// an AI model, so what it finds is left out of the retraining export (the lists' names say abuse.ch: src/training.js).
// On with the phishing lists (PHISHING_LISTS); SSLBL_LISTS=off in deploy/settings.env turns it off. Its two lists show in
// Settings → Threat feeds with the others.
const CERTS = 'https://sslbl.abuse.ch/blacklist/sslblacklist.csv';

// A CSV's data lines (no # comments), as one value a line: the column `col` (0-based) of each.
function column(text, col) {
    const out = [];
    for (const line of String(text).split('\n')) {
        if (!line || line.startsWith('#')) continue;
        const v = line.split(',')[col];
        if (v) out.push(v.trim().replace(/^"|"$/g, ''));
    }
    return out.join('\n');
}

function sslblFeeds({ cfg, http }) {
    const enabled = () => cfg.sslblLists !== false;
    const base = { license: 'CC0 (abuse.ch terms of use, 3.4; no AI training)', confidence: 'list', enabled, home: 'https://sslbl.abuse.ch/', minEntries: 1 };
    return [
        Object.assign({ id: 'sslblcerts', name: 'SSL Blacklist certificates (abuse.ch)', kind: 'cert',
            fetchWith: () => http.request(CERTS, {}, 60000), unpack: async (res) => column(await res.text(), 1) }, base)
    ];
}
// Whether a list's name is one of SSLBL's: its finds count as a botnet control server.
const isSslbl = (name) => /^SSL Blacklist/.test(String(name || ''));

module.exports = { sslblFeeds, column, isSslbl, CERTS };
