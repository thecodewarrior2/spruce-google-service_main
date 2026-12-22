// The dashboard's numbers, from the records and daily counters. Plain functions with no Node or browser
// specifics: the server's API uses them, and so does the clickable mockup (tools/build-mockup.js), so
// the mockup shows exactly what the real dashboard would.
(function (root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.SpruceAggregate = factory();
})(typeof self !== 'undefined' ? self : this, function () {
    'use strict';
    const DAY = 24 * 60 * 60 * 1000;
    // A user took back from Spam an email the rule checks flagged (a score of 5 or more) or, since 0.6.222, one the AI alone moved
    // as phishing, and no admin has looked yet: an alert, Today's "Waiting for you", the weekly summary.
    const rescueToCheck = (r) => r.state === 'released' && !!r.releasedByUser && !r.markedBy && (r.trigger === 'ai' || r.score >= 5);
    // Why an email was checked again (a record's recheck), as src/recheck.js foundWords says it (0.5.51: also a
    // look-alike found or marked a threat, and an update that changed the checks).
    const recheckReason = (rc) => {
        if (rc.source === 'lists') return `${rc.list || 'A phishing list'} listed ${rc.site || 'one of its sites'}`;
        if (rc.source === 'lookalike') return rc.list === 'marked' ? `An admin marked ${rc.site || 'a look-alike'} a threat` : `The look-alike watch found ${rc.site || 'a domain'} imitating your domain`;
        if (rc.source === 'update') return `Version ${rc.version || 'a new version'} changed how email is checked`;
        return 'A second look after it arrived';
    };
    // Days are the organization's (0.5.27): the calendar day in its time zone (Settings → Policy, TIME_ZONE),
    // not UTC's. In New York an email at 10 PM on the 12th is the 12th's, not the 13th's.
    const fmts = new Map();
    function dayIn(ms, timeZone) {
        const z = timeZone || 'UTC';
        if (z === 'UTC' || z === 'Etc/UTC') return new Date(ms).toISOString().slice(0, 10);
        if (!fmts.has(z)) { let f = null; try { f = new Intl.DateTimeFormat('en-US', { timeZone: z, year: 'numeric', month: '2-digit', day: '2-digit' }); } catch (e) { /* unknown: UTC */ } fmts.set(z, f); }
        const f = fmts.get(z);
        if (!f) return new Date(ms).toISOString().slice(0, 10);
        const p = Object.fromEntries(f.formatToParts(new Date(ms)).map(x => [x.type, x.value]));
        return `${p.year}-${p.month}-${p.day}`;
    }
    let zone = 'UTC';
    // The time zone the dashboard's days are in (the server sets it from the configuration at each request).
    function setTimeZone(timeZone) { zone = timeZone || 'UTC'; }
    const dayOf = (ms) => dayIn(ms, zone);
    // The calendar day k days after day ('YYYY-MM-DD'): calendar arithmetic, the same in any time zone (a day
    // isn't always 24 hours where clocks change).
    function addDays(day, k) { const [y, m, d] = String(day).split('-').map(Number); return new Date(Date.UTC(y, m - 1, d + k)).toISOString().slice(0, 10); }
    const days = (now, n) => { const today = dayOf(now); return Array.from({ length: n }, (_, i) => addDays(today, i - (n - 1))); };
    const isMove = (r) => r.action === 'move';
    const TRIGGERS = { rules: 'Rules', ai: 'AI score', 'rules+ai': 'Rules + AI', admin: 'An admin (campaign)', spam: 'Spam (padded list mail)' };
    // (0.6.52) Promotional mail (action 'promo'): recorded for Review → Promotional only, never moved or suspicious; left out
    // of the counts, trends, campaigns, users and model health below, which are about what the checks found.
    const isPromo = (r) => r.action === 'promo';
    // (0.6.158) Adult content or sextortion (src/adult.js; the record's adult): its own count and filter.
    const isAdult = (r) => r.adult === 'adult' || r.adult === 'sextortion';

    // What a signal is about, for "top reasons" (the extension's sign texts, grouped).
    function signalCategory(s) {
        const k = s.kind || '', t = String(s.text || '');
        if (k === 'dangerous-links' || /links? (is|are) flagged as dangerous/.test(t)) return 'Dangerous links';
        if (/^landing-/.test(k)) return 'Landing page';   // (0.6.161) src/intel/landing.js, measured at weight 0
        if (k === 'bimi-vmc' || k === 'sender-no-mx') return 'Sender\'s mail records';   // (0.6.162) src/intel/mailrecords.js, measured at weight 0
        if (k === 'scam-sender-list' || k === 'sender-domain-blocked' || k === 'sender-domain-listed') return 'Sender on a threat list';
        if (k === 'lumu-header') return 'In your Lumu incidents (headers)';   // (0.6.170) src/engine/header-intel.js
        if (k === 'young-sender-domain' || k === 'young-link-domain' || k === 'young-lookalike-sender') return 'Brand-new site or domain';
        if (k === 'sender-domain-missing') return 'Made-up sender domain';
        if (/DMARC|sender's verification|signature/.test(t)) return 'Failed sender check';
        if (k === 'hidden-filler' || /unrelated text far below/.test(t)) return 'Hidden filler text';
        if (k === 'high-risk-request') return 'Asks for password, codes, money';
        if (k === 'safety-claim' || k === 'ai-directed') return 'Claims to be safe / talks to AI';
        if (/your own mailbox name|your own email address/.test(t)) return 'Sender named after recipient';
        if (/sender's name says|look-alike|imitat|mixes letters/.test(t)) return 'Brand or look-alike sender';
        if (k === 'spam-flag' || k === 'local-tool' || k === 'placeholders' || k === 'broken-to' || k === 'forged-received' || k === 'forged-message-id' || k === 'duplicate-headers' || k === 'google-added-message-id' || k === 'markup') return 'Forged or spam headers';
        if (/call|phone number/.test(t)) return 'Call-this-number scam';
        if (k === 'inside-name-mismatch') return 'A colleague\'s name on another account';   // (0.6.94)
        if (k === 'outside-org' || k === 'first-time') return 'New outside sender';
        return 'Other signs';
    }

    // Today's numbers for the last n days: from the records (moved, would move, suspicious, released…) and the
    // daily counters (checked, errors: whole days, from the day after the period's start). usersAffected: people
    // with an email moved or "would move".
    function summary(records, stats, now, n) {
        const since = now - n * DAY;
        const rs = records.filter(r => r.processedAt >= since);
        const from = dayOf(since + DAY);
        const st = stats.filter(s => s.day >= from);
        const sum = (f) => st.reduce((a, s) => a + (s[f] || 0), 0);
        const moved = rs.filter(isMove);
        const released = moved.filter(r => r.state === 'released');
        const userReleased = released.filter(r => r.releasedByUser);
        const users = new Set(rs.filter(r => r.action !== 'flag' && !isPromo(r)).map(r => r.user));
        const camps = new Set(moved.map(r => r.campaign));
        return {
            days: n, scanned: sum('scanned'), moved: moved.length, wouldMove: rs.filter(r => r.action === 'would-move').length,
            flagged: rs.filter(r => r.action === 'flag').length, promotional: rs.filter(isPromo).length, adult: rs.filter(isAdult).length, released: released.length, userReleased: userReleased.length,
            falseAlarms: rs.filter(r => r.falseAlarm === true).length, usersAffected: users.size, campaigns: camps.size,
            releaseRate: moved.length ? released.length / moved.length : 0, errors: sum('errors'),
            byTrigger: Object.fromEntries(Object.keys(TRIGGERS).map(k => [k, rs.filter(r => (r.action === 'move' || r.action === 'would-move') && r.trigger === k).length])),
            // (0.5.45) what would move them, apart: monitor mode's answer to "how much do rules + AI add?"
            wouldMoveBy: Object.fromEntries(Object.keys(TRIGGERS).map(k => [k, rs.filter(r => r.action === 'would-move' && (r.trigger || 'rules') === k).length])),
            movedBy: Object.fromEntries(Object.keys(TRIGGERS).map(k => [k, moved.filter(r => (r.trigger || 'rules') === k).length]))
        };
    }

    function trend(records, stats, now, n) {
        const ds = days(now, n);
        // Each day: moved by trigger (rules, ai, rules+ai), would move (monitor mode, or held) by trigger
        // ('wm:rules'…), and both together by trigger ('by:rules'…: the chart's columns, 0.5.45).
        const blank = (d) => Object.assign({ day: d, scanned: 0, wouldMove: 0, flagged: 0, released: 0 },
            ...Object.keys(TRIGGERS).map(t => ({ [t]: 0, [`wm:${t}`]: 0, [`by:${t}`]: 0 })));
        const byDay = Object.fromEntries(ds.map(d => [d, blank(d)]));
        for (const s of stats) if (byDay[s.day]) byDay[s.day].scanned = s.scanned || 0;
        for (const r of records) {
            const d = byDay[dayOf(r.processedAt)];
            if (!d || isPromo(r)) continue;
            const t = TRIGGERS[r.trigger] ? r.trigger : 'rules';
            if (isMove(r)) { d[t]++; d[`by:${t}`]++; }
            else if (r.action === 'would-move') { d.wouldMove++; d[`wm:${t}`]++; d[`by:${t}`]++; }
            else d.flagged++;
            if (r.state === 'released' && r.releasedAt && byDay[dayOf(r.releasedAt)]) byDay[dayOf(r.releasedAt)].released++;
        }
        return ds.map(d => byDay[d]);
    }

    // Why emails were moved or "would move" in the last n days: each email counted once per reason, most first.
    function topReasons(records, now, n) {
        const since = now - n * DAY;
        const counts = {};
        for (const r of records) {
            if (r.processedAt < since || (r.action !== 'move' && r.action !== 'would-move')) continue;
            const cats = new Set((r.signals || []).filter(s => s.weight >= 2).map(signalCategory));
            if (r.ai && r.ai.probability >= 0.65) cats.add('AI: reads like phishing');   // (the default suspicious line, policy.js AI_SUSPICIOUS)
            for (const c of cats) counts[c] = (counts[c] || 0) + 1;
        }
        return Object.entries(counts).map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count);
    }

    // Mail → Campaigns: the last n days' records by campaign (the same email to many people), the most
    // recipients first, each with its most common reason.
    function campaigns(records, now, n) {
        const since = now - n * DAY;
        const m = new Map();
        for (const r of records) {
            if (r.processedAt < since || isPromo(r)) continue;
            let c = m.get(r.campaign);
            if (!c) { c = { campaign: r.campaign, label: r.campaignLabel, senderDomain: r.sender.domain, subject: r.subject, recipients: new Set(), messages: 0, moved: 0, wouldMove: 0, released: 0, firstAt: r.processedAt, lastAt: r.processedAt, maxAi: 0, reasons: {} }; m.set(r.campaign, c); }
            c.recipients.add(r.user); c.messages++;
            if (isMove(r)) c.moved++; else if (r.action === 'would-move') c.wouldMove++;
            if (r.state === 'released') c.released++;
            c.firstAt = Math.min(c.firstAt, r.processedAt); c.lastAt = Math.max(c.lastAt, r.processedAt);
            if (r.ai && r.ai.probability > c.maxAi) c.maxAi = r.ai.probability;
            for (const s of r.signals || []) if (s.weight >= 2) { const k = signalCategory(s); c.reasons[k] = (c.reasons[k] || 0) + 1; }
        }
        return [...m.values()].map(c => Object.assign(c, { recipients: c.recipients.size, topReason: (Object.entries(c.reasons).sort((a, b) => b[1] - a[1])[0] || ['AI score'])[0] }))
            .map(({ reasons, ...rest }) => rest)
            .sort((a, b) => b.recipients - a.recipients || b.lastAt - a.lastAt);
    }

    // Mail → Users: each recipient's moved, "would move" and suspicious emails in the last n days.
    function users(records, now, n) {
        const since = now - n * DAY;
        const m = new Map();
        for (const r of records) {
            if (r.processedAt < since || isPromo(r)) continue;
            let u = m.get(r.user);
            if (!u) { u = { user: r.user, moved: 0, wouldMove: 0, flagged: 0, released: 0, last: 0 }; m.set(r.user, u); }
            if (isMove(r)) u.moved++; else if (r.action === 'would-move') u.wouldMove++; else u.flagged++;
            if (r.state === 'released') u.released++;
            u.last = Math.max(u.last, r.processedAt);
        }
        return [...m.values()].sort((a, b) => (b.moved + b.wouldMove) - (a.moved + a.wouldMove) || b.last - a.last);
    }

    // Mail → Messages' filters (and the CSV's): exact user, campaign, action and state; words in the recipient,
    // sender, subject or message ids.
    // (0.6.83) Also by what an admin or a moderator answered (Review, Mail, an email's page): Phishing, Spam or Mark safe; not
    // an answer a remembered answer or a dismissed campaign gave by itself.
    const ANSWERED = {
        'answered-phishing': (r) => !!r.markedBy && r.falseAlarm === false && !r.spam && !r.unclear,
        'answered-spam': (r) => !!r.markedBy && r.falseAlarm === false && !!r.spam,
        'answered-safe': (r) => !!r.markedBy && r.falseAlarm === true && !r.autoAnswered
    };
    // (0.6.158) And by category: adult content (sextortion included), or sextortion alone.
    const CATEGORY = { adult: isAdult, sextortion: (r) => r.adult === 'sextortion' };
    function filterRecords(records, q = {}) {
        const text = String(q.q || '').toLowerCase();
        const byAction = ANSWERED[q.action] || CATEGORY[q.action] || ((r) => r.action === q.action);
        return records.filter(r => (!q.user || r.user === q.user) && (!q.campaign || r.campaign === q.campaign)
            && (!q.action || byAction(r)) && (!q.state || r.state === q.state)
            && (!q.since || r.processedAt >= q.since)
            && (!text || `${r.user} ${r.sender.address} ${r.sender.name} ${r.subject} ${r.rfc822MessageId || ''} ${r.messageId || ''}`.toLowerCase().includes(text)));
    }

    // Re-checked mail (0.5.35): emails found to be phishing (or suspicious) after they were delivered, one
    // group per campaign (the same email to many people), newest re-check first. Each group lists every copy
    // the records have: the re-checked ones, and those moved or recorded on arrival.
    const RECHECK_BAD = ['moved', 'would-move', 'held', 'not-in-inbox'];
    // (0.6.17) Marked as seen: all of them at once (seenAt) or one campaign (seen.campaigns[campaign]). A group
    // is seen when none of its re-checks is newer than that; something new found brings it back.
    const seenUntil = (seen, campaign) => Math.max(Number(seen && seen.at) || 0, Number(seen && seen.campaigns && seen.campaigns[campaign]) || 0);
    // (0.6.43) An email answered in any way (Phishing, Spam, Not phishing, Not sure, or moved back by an admin) counts as
    // seen, from when it was answered. A listing seen for SEEN_CLEAR_DAYS leaves the page altogether, "marked as seen"
    // included, until something new is found in it.
    const SEEN_CLEAR_DAYS = 7;
    const answeredAt = (r) => (r.markedBy || (r.state === 'released' && r.releasedBy && !r.releasedByUser)
        ? Number((r.undo && r.undo.at) || r.releasedAt || r.updatedAt || r.processedAt) || 0 : 0);
    function rechecked(records, now, n, seen = {}) {
        const since = now - n * DAY;
        const hit = records.filter(r => r.recheck && r.recheck.at >= since);
        const keys = new Set(hit.map(r => r.campaign));
        const groups = new Map();
        for (const r of records) {
            if (!keys.has(r.campaign)) continue;
            const g = groups.get(r.campaign) || { campaign: r.campaign, label: r.campaignLabel, subject: r.subject, sender: r.sender, copies: [], reasons: new Set(), lastRecheck: 0, firstReceived: Infinity };
            const rc = r.recheck || null, cl = rc && rc.clicks;
            g.copies.push({ key: r.key, user: r.user, receivedAt: r.receivedAt || r.processedAt, rechecked: !!rc, recheckAt: rc ? rc.at : null,
                outcome: rc ? rc.outcome : null, where: rc ? rc.where : null, action: r.action, state: r.state, before: rc ? rc.before : null,
                opened: cl && cl.opened ? true : rc ? !!rc.opened : null, openedAt: cl && cl.openedAt ? cl.openedAt : null,
                clicked: cl ? !!cl.clicked : null, clickedAt: cl && cl.clickedAt ? cl.clickedAt : null, clicksCheckedAt: cl ? cl.checkedAt : null,
                movedAt: rc && rc.movedAt ? rc.movedAt : r.state === 'moved' ? (r.heldMovedAt || r.processedAt) : null, released: r.state === 'released' });
            g.answered = Math.max(g.answered || 0, answeredAt(r));
            if (rc) {
                g.reasons.add(recheckReason(rc));
                g.lastRecheck = Math.max(g.lastRecheck, rc.at);
            }
            g.firstReceived = Math.min(g.firstReceived, r.receivedAt || r.processedAt);
            groups.set(r.campaign, g);
        }
        return [...groups.values()].map(g => {
            const re = g.copies.filter(c => c.rechecked);
            const count = (f) => g.copies.filter(f).length;
            const marked = seenUntil(seen, g.campaign), seenAt = Math.max(marked, g.answered || 0);
            const isSeen = g.lastRecheck <= seenAt;
            return { campaign: g.campaign, label: g.label, subject: g.subject, sender: g.sender, reasons: [...g.reasons], lastRecheck: g.lastRecheck, firstReceived: g.firstReceived,
                seen: isSeen, seenAt: isSeen ? seenAt : null, seenBy: isSeen ? (g.lastRecheck <= marked ? 'marked' : 'answered') : null,
                phishing: re.some(c => RECHECK_BAD.includes(c.outcome)), people: new Set(g.copies.map(c => c.user)).size, rechecked: re.length,
                moved: count(c => c.movedAt), opened: count(c => c.opened), clicked: count(c => c.clicked), clicksChecked: count(c => c.clicksCheckedAt),
                copies: g.copies.sort((a, b) => (b.clicked === true) - (a.clicked === true) || (b.opened === true) - (a.opened === true) || String(a.user).localeCompare(String(b.user))) };
        }).filter(g => !g.seen || now - g.seenAt < SEEN_CLEAR_DAYS * DAY).sort((a, b) => b.lastRecheck - a.lastRecheck);
    }
    // Today's and Messages' banner: phishing found by a re-check since an admin last marked them seen
    // (at most 7 days back), all at once or (0.6.17) that campaign.
    function recheckAlert(records, now, seenAt = 0, campaigns = {}) {
        const from = Math.max(now - 7 * DAY, Number(seenAt) || 0);
        // (0.6.43) A campaign with an email answered after its re-check is seen too.
        const answered = {};
        for (const r of records) { const at = answeredAt(r); if (at && r.campaign) answered[r.campaign] = Math.max(answered[r.campaign] || 0, at); }
        const rs = records.filter(r => r.recheck && r.recheck.at > from && r.recheck.at > Math.max(Number(campaigns[r.campaign]) || 0, answered[r.campaign] || 0) && RECHECK_BAD.includes(r.recheck.outcome));
        if (!rs.length) return null;
        return { emails: rs.length, campaigns: new Set(rs.map(r => r.campaign)).size, people: new Set(rs.map(r => r.user)).size,
            moved: rs.filter(r => r.recheck.outcome === 'moved').length, opened: rs.filter(r => r.recheck.opened || (r.recheck.clicks && r.recheck.clicks.opened)).length,
            clicked: rs.filter(r => r.recheck.clicks && r.recheck.clicks.clicked).length, latest: rs.reduce((m, r) => Math.max(m, r.recheck.at), 0) };   // (0.6.181: not a spread of every record)
    }

    // How the AI and the rules are doing: scores of recorded emails, and how often each kind of move
    // was undone (released) — the false-alarm rate that should decide the AI threshold.
    // opts: the settings in force (orgDomains, aiSuspicious, aiThreshold), for "rules and AI together".
    function modelHealth(records, now, n, opts = {}) {
        const since = now - n * DAY;
        const rs = records.filter(r => r.processedAt >= since && !isPromo(r) && r.ai && typeof r.ai.probability === 'number');
        const buckets = Array.from({ length: 10 }, (_, i) => ({ from: i * 10, to: i * 10 + 10, count: 0, released: 0, falseAlarms: 0 }));
        for (const r of rs) {
            const b = buckets[Math.min(9, Math.floor(r.ai.probability * 10))];
            b.count++; if (r.state === 'released') b.released++; if (r.falseAlarm === true) b.falseAlarms++;
        }
        const byTrigger = Object.keys(TRIGGERS).map(k => {
            const mv = records.filter(r => r.processedAt >= since && isMove(r) && r.trigger === k);
            const rel = mv.filter(r => r.state === 'released').length;
            const byUser = mv.filter(r => r.state === 'released' && r.releasedByUser).length;
            return { trigger: k, label: TRIGGERS[k], moved: mv.length, released: rel, byUser, rate: mv.length ? rel / mv.length : 0 };
        });
        const reviewed = records.filter(r => r.processedAt >= since && r.falseAlarm !== null && r.falseAlarm !== undefined);
        const userReleased = records.filter(r => r.processedAt >= since && r.releasedByUser).length;
        // Which models scored the period's emails, most first (after an upgrade, the old and the new); model:
        // the newest email's (the page shows the model in use, from the server).
        const counts = new Map();
        for (const r of rs) { const m = r.ai.model || 'unknown'; counts.set(m, (counts.get(m) || 0) + 1); }
        const models = [...counts].map(([model, count]) => ({ model, count })).sort((a, b) => b.count - a.count || a.model.localeCompare(b.model));
        // Rules and AI together (measured only; nothing is moved for it): emails from outside senders that
        // both scored in between, a rules score from 3 to under 5 and an AI score from the suspicious line to
        // under the move threshold, so neither alone moves them. What admins marked them says whether moving
        // such emails would be worth trying. Inside senders are left out (the AI never moves those): from the
        // record's own verdict, or, for records from before 0.5.7, any address in your domains.
        const own = (d) => (opts.orgDomains || []).some(o => d === o || d.endsWith(`.${o}`));
        const isInside = (r) => (typeof r.inside === 'boolean' ? r.inside : own(String((r.sender && r.sender.domain) || '').toLowerCase()));
        const lo = typeof opts.aiSuspicious === 'number' ? opts.aiSuspicious : 0.65, hi = typeof opts.aiThreshold === 'number' ? opts.aiThreshold : 0.9;
        const zone = rs.filter(r => !isInside(r) && typeof r.score === 'number' && r.score >= 3 && r.score < 5 && r.ai.probability >= lo && r.ai.probability < hi);
        const together = { count: zone.length, phishing: zone.filter(r => r.falseAlarm === false).length, falseAlarms: zone.filter(r => r.falseAlarm === true).length,
                           unreviewed: zone.filter(r => r.falseAlarm !== true && r.falseAlarm !== false).length, ai: [lo, hi], rules: [3, 5] };
        // (0.6.282) confirmed: answered Phishing only; a Spam answer (falseAlarm false too, spam true) is counted apart. Before, the
        // AI model card's "(N phishing)" counted every Spam answer as phishing.
        return { buckets, byTrigger, userReleased, reviewed: reviewed.length, confirmed: reviewed.filter(r => r.falseAlarm === false && !r.spam).length, spam: reviewed.filter(r => r.falseAlarm === false && r.spam).length, falseAlarms: reviewed.filter(r => r.falseAlarm === true).length,
                 model: (rs[0] && rs[0].ai.model) || '', models, together, signs: signsOnReviewed(reviewed.filter(r => !isPromo(r))) };
    }

    // (0.6.143) Which of the rules' signs and link findings are on the emails admins answered: on how many false alarms
    // and on how many confirmed phishing (and spam). A sign mostly on false alarms is one to look at: the rules, not the
    // AI, raised those. Counts only: kinds and groups, never an email's text.
    const LINK_FINDINGS = [
        [/click tracker of .*the mail service that sent this email/, 'Link through the sending mail service\'s click tracker'],
        [/^link text shows /, 'Link text shows another site'],
        [/raw IP address/, 'Link to a raw IP address'],
        [/listed|blocklist|reported as phishing|Safe Browsing|unsafe/i, 'Link on a threat list'],
        [/shortener|shortened/i, 'Shortened link'],
        [/./, 'Other link finding']
    ];
    function signsOnReviewed(reviewed) {
        const rows = new Map();
        const add = (key, label, group, r) => {
            const x = rows.get(key) || { key, label, group, falseAlarms: 0, phishing: 0, spam: 0 };
            if (r.falseAlarm === true) x.falseAlarms++; else if (r.spam) x.spam++; else x.phishing++;
            rows.set(key, x);
        };
        for (const r of reviewed) {
            const seen = new Set();
            for (const sg of r.signals || []) {
                // (0.6.145) and the signs being measured before they count (weight 0 for now: src/engine/route.js)
                if (!(sg && (sg.weight > 0 || /^(route-|landing-|bimi-vmc$|sender-no-mx$|sender-colleague-name$|hidden-filler$|correspondent-lookalike-link$|dkim-unsigned-header$)/.test(String(sg.kind || ''))))) continue;
                const k = sg.kind || `other:${signalCategory(sg)}`;
                if (seen.has(k)) continue;
                seen.add(k);
                add(`sign:${k}`, sg.kind ? `${sg.kind.replace(/-/g, ' ')}${sg.weight > 0 ? '' : ' (measured, not counted yet)'}` : signalCategory(sg), signalCategory(sg), r);
            }
            for (const l of r.links || []) {
                if (!l || !l.severity) continue;
                const label = (LINK_FINDINGS.find(([re]) => re.test(String(l.reason || ''))) || [])[1];
                const k = `link:${l.severity}:${label}`;
                if (seen.has(k)) continue;
                seen.add(k);
                add(k, `${label} (${l.severity === 'danger' ? 'dangerous' : 'caution'})`, 'Links', r);
            }
        }
        const fa = reviewed.filter(r => r.falseAlarm === true).length;
        return { falseAlarms: fa, phishing: reviewed.filter(r => r.falseAlarm === false && !r.spam).length, spam: reviewed.filter(r => r.falseAlarm === false && r.spam).length,
                 rows: [...rows.values()].sort((a, b) => b.falseAlarms - a.falseAlarms || a.phishing - b.phishing || a.label.localeCompare(b.label)).slice(0, 25) };
    }

    // (0.6.137) Health → Statistics: every recorded number side by side, grouped by what judged the email (the checks level
    // and the AI model when it arrived), by model, by checks level, by week or by day, to compare a change with the one
    // before it on real mail. records: the period's records; stats: its daily counters (the per-version counters,
    // 'vs__<cohort>' scanned and 'va_<action>__<cohort>', are kept with the days and outlive the records); cohorts: the
    // per-version registry ({ key: { checks, model, app: [versions], first, last } }). opts: { group, aiSuspicious,
    // aiThreshold }. Returns { group, groups: [{ key, label, first, last, metrics }], metrics: [{ id, label, section, kind }] }.
    // Nothing in it is personal: counts, rates and medians only.
    const STAT_METRICS = [
        ['Volume', 'checked', 'Emails checked', 'count'],
        ['Volume', 'recorded', 'Recorded (anything found)', 'count'],
        ['Volume', 'moved', 'Moved to Spam', 'count'],
        ['Volume', 'wouldMove', 'Would move (monitor mode or held)', 'count'],
        ['Volume', 'suspicious', 'Suspicious, not moved', 'count'],
        ['Volume', 'promotional', 'Promotional', 'count'],
        ['Volume', 'adult', 'Adult content (sextortion included)', 'count'],
        ['Volume', 'sextortion', 'Sextortion', 'count'],
        ['Volume', 'actedPer1000', 'Moved or would move, per 1,000 checked', 'rate1000'],
        ['Volume', 'suspiciousPer1000', 'Suspicious, per 1,000 checked', 'rate1000'],
        ['What moved it', 'byRules', 'Rules', 'count'],
        ['What moved it', 'byAi', 'AI score', 'count'],
        ['What moved it', 'byBoth', 'Rules + AI', 'count'],
        ['What moved it', 'bySpam', 'Spam', 'count'],
        ['What moved it', 'byAdmin', 'An admin (campaign)', 'count'],
        ['Answers', 'confirmed', 'Answered phishing', 'count'],
        ['Answers', 'confirmedSpam', 'Answered spam', 'count'],
        ['Answers', 'falseAlarms', 'False alarms (answered safe or moved back)', 'count'],
        ['Answers', 'userReleased', 'Moved back by their reader', 'count'],
        ['Answers', 'adminReleased', 'Moved back by an admin', 'count'],
        // (0.6.137) How much was reviewed, by whom and how fast: what the answered-only accuracy rests on.
        ['Review', 'toReview', 'Moved, would move or suspicious (to answer)', 'count'],
        ['Review', 'unanswered', 'Not answered', 'count'],
        ['Review', 'reviewShare', 'Answered (of those to answer)', 'share'],
        ['Review', 'answeredAdmin', 'Answered by an admin or moderator', 'count'],
        ['Review', 'answeredReader', 'Answered by their reader (moved back, no admin answer)', 'count'],
        ['Review', 'answeredAuto', 'Answered by a remembered answer or another copy', 'count'],
        // (0.6.159) Of those, settled by a near-copy answer (src/near-copy.js).
        ['Review', 'answeredNear', 'Of those, answered like a near-copy', 'count'],
        ['Review', 'setAside', 'Set aside as unclear', 'count'],
        ['Review', 'answerChanged', 'Answer changed later', 'count'],
        ['Review', 'hoursToAnswer', 'Hours from arrival to an answer (median)', 'number'],
        ['Accuracy, answered only', 'precision', 'Right when it acted (phishing or spam ÷ answered)', 'share'],
        ['Accuracy, answered only', 'precisionAi', 'Right when the AI alone moved it', 'share'],
        ['Accuracy, answered only', 'precisionRules', 'Right when the rules moved it', 'share'],
        ['Accuracy, answered only', 'precisionSuspicious', 'Right when only suspicious', 'share'],
        // (0.6.137) As decided: an email nobody answered counts as the service decided it (right), so every email counts.
        ['Accuracy, as decided', 'precisionDecided', 'Right when it acted (all but the false alarms)', 'share'],
        ['Accuracy, as decided', 'precisionAiDecided', 'Right when the AI alone moved it', 'share'],
        ['Accuracy, as decided', 'precisionRulesDecided', 'Right when the rules moved it', 'share'],
        ['Accuracy, as decided', 'precisionSuspiciousDecided', 'Right when only suspicious', 'share'],
        ['Accuracy, as decided', 'falseAlarmPer1000', 'False alarms per 1,000 checked', 'rate1000'],
        ['Missed', 'caughtLater', 'Let through, caught later by a re-check', 'count'],
        ['Missed', 'caughtLaterLists', '…by a phishing list adding it', 'count'],
        ['Missed', 'caughtLaterUpdate', '…by an update to the checks', 'count'],
        ['Missed', 'caughtLaterOther', '…by a look-alike or a later look', 'count'],
        ['Missed', 'userReported', 'Reported by its reader (Gmail Report phishing), not moved', 'count'],
        ['Missed', 'openedBeforeCaught', 'Opened before it was caught later', 'count'],
        ['Missed', 'hoursToCatch', 'Hours from arrival to a later catch (median)', 'number'],
        ['Missed', 'catchRate', 'Caught on arrival (of all phishing known)', 'share'],
        ['AI', 'aiScored', 'Recorded emails the AI scored', 'count'],
        ['AI', 'aiPhishMedian', 'AI score of answered phishing (median)', 'share'],
        ['AI', 'aiSafeMedian', 'AI score of false alarms (median)', 'share'],
        ['AI', 'aiCatchShare', 'Answered phishing the AI alone would move', 'share'],
        ['AI', 'aiFalseShare', 'False alarms the AI alone would move', 'share'],
        ['AI', 'aiMissedLater', 'Caught later, the AI under the suspicious line (or not scored) on arrival', 'count'],
        ['Rules', 'rulesCatchShare', 'Answered phishing the rules flagged (5+)', 'share'],
        ['Rules', 'inBetween', 'In between on both (rules 3–4, AI suspicious)', 'count'],
        ['Rules', 'strongShare', 'Moved with strong evidence (confirmed from outside)', 'share']
    ].map(([section, id, label, kind]) => ({ section, id, label, kind }));
    const median = (xs) => { const a = xs.filter(x => typeof x === 'number' && isFinite(x)).sort((p, q) => p - q); if (!a.length) return null; const m = a.length >> 1; return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2; };
    const ratio = (a, b) => (b ? a / b : null);
    // What a record was when it arrived: a re-check rewrites the record, and keeps arrival (its action, score and AI then).
    const arrivalOfRecord = (r) => {
        const a = r.arrival || null;
        return { action: a ? (a.action || 'none') : r.action, ver: a ? (a.ver || null) : (r.ver || null),
                 ai: a ? (a.ai && typeof a.ai.probability === 'number' ? a.ai : null) : (r.ai && typeof r.ai.probability === 'number' ? r.ai : null),
                 score: a && typeof a.score === 'number' ? a.score : (a ? null : r.score), status: a ? a.status : r.status };
    };
    const cohortKey = (v) => (v && typeof v.checks === 'number' && v.model ? `c${v.checks}_${String(v.model).replace(/[^A-Za-z0-9]+/g, '_')}` : '');
    const cohortLabel = (v) => `checks level ${v.checks}, ${v.model}`;
    function weekOf(day) { const d = new Date(`${day}T00:00:00Z`); const wd = (d.getUTCDay() + 6) % 7; return addDays(day, -wd); }
    function statistics(records, stats, cohorts, now, n, opts = {}) {
        const group = ['cohort', 'model', 'checks', 'week', 'day'].includes(opts.group) ? opts.group : 'cohort';
        const lo = typeof opts.aiSuspicious === 'number' ? opts.aiSuspicious : 0.65, hi = typeof opts.aiThreshold === 'number' ? opts.aiThreshold : 0.9;
        const since = now - n * DAY;
        const reg = cohorts || {};
        // An email let through on arrival and recorded only later (a re-check, a reader's report) has no stamp of its own
        // arrival: the version that ran then, from the registry's first and last emails.
        const spans = Object.values(reg).filter(c => c && c.first).sort((p, q) => q.first - p.first);
        const verAt = (t) => { const c = spans.find(x => x.first <= t && t <= (x.last || Infinity) + DAY) || spans.find(x => x.first <= t); return c ? { checks: c.checks, model: c.model } : null; };
        const arrivalOf = (r) => { const a = arrivalOfRecord(r); if (!a.ver && r.arrival) a.ver = verAt(r.arrival.at || r.receivedAt || r.processedAt); return a; };
        const keyOf = (r) => {
            const a = arrivalOf(r);
            if (group === 'day') return dayOf(r.receivedAt || r.processedAt);
            if (group === 'week') return weekOf(dayOf(r.receivedAt || r.processedAt));
            if (group === 'model') return (a.ver && a.ver.model) || (a.ai && a.ai.model) || (r.ai && r.ai.model) || 'not scored';
            if (group === 'checks') return a.ver && typeof a.ver.checks === 'number' ? `checks level ${a.ver.checks}` : 'not recorded (before 0.6.137)';
            return a.ver ? cohortKey(a.ver) || 'unknown' : 'unknown';
        };
        const groups = new Map();
        const g = (k) => { if (!groups.has(k)) groups.set(k, { key: k, recs: [], checked: null, first: null, last: null }); return groups.get(k); };
        for (const r of records) {
            if ((r.processedAt || 0) < since) continue;
            const x = g(keyOf(r));
            x.recs.push(r);
            const t = r.receivedAt || r.processedAt;
            x.first = x.first === null ? t : Math.min(x.first, t); x.last = x.last === null ? t : Math.max(x.last, t);
        }
        // Emails checked: the day's counter, or for a version the per-version counter (kept since 0.6.137).
        const fromDay = dayOf(since);
        for (const s of stats || []) {
            if (s.day < fromDay) continue;
            if (group === 'day' || group === 'week') { const x = g(group === 'day' ? s.day : weekOf(s.day)); x.checked = (x.checked || 0) + (s.scanned || 0); continue; }
            for (const [f, v] of Object.entries(s)) {
                const m = /^vs__(.+)$/.exec(f);
                if (!m || typeof v !== 'number') continue;
                const c = reg[m[1]];
                const k = group === 'cohort' ? m[1] : group === 'model' ? (c && c.model) || '' : (c && typeof c.checks === 'number' ? `checks level ${c.checks}` : '');
                if (!k) continue;
                const x = g(k); x.checked = (x.checked || 0) + v;
            }
        }
        const out = [];
        for (const x of groups.values()) {
            const rs = x.recs.filter(r => r.action !== 'promo');
            const arr = rs.map(r => [r, arrivalOf(r)]);
            const acted = arr.filter(([, a]) => a.action === 'move' || a.action === 'would-move');
            const susp = arr.filter(([, a]) => a.action === 'flag');
            const trig = (k) => acted.filter(([r]) => (r.trigger || 'rules') === k).length;
            const phish = (r) => r.falseAlarm === false && !r.spam;
            const right = (r) => r.falseAlarm === false;
            const wrong = (r) => r.falseAlarm === true;
            const prec = (list) => { const ans = list.filter(([r]) => right(r) || wrong(r)); return ratio(ans.filter(([r]) => right(r)).length, ans.length); };
            const decided = (list) => ratio(list.filter(([r]) => !wrong(r)).length, list.length);
            const toAnswer = arr.filter(([, a]) => ['move', 'would-move', 'flag'].includes(a.action));
            const answered = toAnswer.filter(([r]) => right(r) || wrong(r));
            const auto = (r) => !!(r.autoAnswered || r.answeredFrom);
            const byReader = (r) => r.releasedByUser && !r.markedBy;
            const answerAt = (r) => (r.undo && r.undo.at) || (r.autoAnswered && r.autoAnswered.at) || r.releasedAt || null;
            // (0.6.181) Not an email an admin answered Safe: it was counted as missed phishing and as a false alarm at once.
            const later = rs.filter(r => r.falseAlarm !== true && r.recheck && ['moved', 'would-move', 'held'].includes(r.recheck.outcome) && r.arrival && (r.arrival.action === 'none' || r.arrival.action === 'flag'));
            const reported = rs.filter(r => r.falseAlarm !== true && r.userReported && arrivalOf(r).action !== 'move');
            const knownPhish = new Set([...rs.filter(phish), ...later, ...reported]);
            const caughtOnArrival = [...knownPhish].filter(r => { const a = arrivalOf(r).action; return a === 'move' || a === 'would-move'; }).length;
            const phishAi = rs.filter(phish).map(r => arrivalOf(r).ai).filter(Boolean);
            const safeAi = rs.filter(wrong).map(r => arrivalOf(r).ai).filter(Boolean);
            const moved = arr.filter(([, a]) => a.action === 'move');
            const inBetween = arr.filter(([r, a]) => !r.inside && !r.classroomInside && !r.shareInside && typeof a.score === 'number' && a.score >= 3 && a.score < 5 && a.ai && a.ai.probability >= lo && a.ai.probability < hi).length;
            const m = {
                checked: x.checked, recorded: x.recs.length,
                moved: moved.length, wouldMove: arr.filter(([, a]) => a.action === 'would-move').length, suspicious: susp.length,
                promotional: x.recs.length - rs.length, adult: x.recs.filter(isAdult).length, sextortion: x.recs.filter(r => r.adult === 'sextortion').length,
                byRules: trig('rules'), byAi: trig('ai'), byBoth: trig('rules+ai'), bySpam: trig('spam'), byAdmin: trig('admin'),
                confirmed: rs.filter(phish).length, confirmedSpam: rs.filter(r => r.falseAlarm === false && r.spam).length, falseAlarms: rs.filter(wrong).length,
                toReview: toAnswer.length, unanswered: toAnswer.length - answered.length, reviewShare: ratio(answered.length, toAnswer.length),
                answeredAdmin: answered.filter(([r]) => !auto(r) && !byReader(r)).length, answeredReader: answered.filter(([r]) => byReader(r)).length,
                answeredAuto: answered.filter(([r]) => auto(r)).length, answeredNear: answered.filter(([r]) => !!(r.autoAnswered && r.autoAnswered.kind === 'near')).length, setAside: toAnswer.filter(([r]) => r.unclear).length,
                answerChanged: answered.filter(([r]) => r.undo && (r.undo.falseAlarm === true || r.undo.falseAlarm === false)).length,
                hoursToAnswer: median(answered.map(([r]) => { const t = answerAt(r); return t ? (t - (r.receivedAt || r.processedAt)) / 3600000 : null; }).filter(x => x !== null && x >= 0)),
                userReleased: rs.filter(r => r.state === 'released' && r.releasedByUser).length, adminReleased: rs.filter(r => r.state === 'released' && !r.releasedByUser).length,
                precision: prec(arr.filter(([, a]) => ['move', 'would-move', 'flag'].includes(a.action))),
                precisionAi: prec(acted.filter(([r]) => r.trigger === 'ai')), precisionRules: prec(acted.filter(([r]) => r.trigger === 'rules' || r.trigger === 'rules+ai')),
                precisionSuspicious: prec(susp),
                precisionDecided: decided(toAnswer), precisionAiDecided: decided(acted.filter(([r]) => r.trigger === 'ai')),
                precisionRulesDecided: decided(acted.filter(([r]) => r.trigger === 'rules' || r.trigger === 'rules+ai')), precisionSuspiciousDecided: decided(susp),
                caughtLater: later.length, caughtLaterLists: later.filter(r => r.recheck.source === 'lists').length, caughtLaterUpdate: later.filter(r => r.recheck.source === 'update').length,
                caughtLaterOther: later.filter(r => r.recheck.source !== 'lists' && r.recheck.source !== 'update').length,
                userReported: reported.length, openedBeforeCaught: later.filter(r => r.recheck.opened === true).length,
                hoursToCatch: median(later.map(r => (r.recheck.at - (r.receivedAt || r.processedAt)) / 3600000).filter(h => h >= 0)),
                catchRate: ratio(caughtOnArrival, knownPhish.size),
                aiScored: arr.filter(([, a]) => a.ai).length,
                aiPhishMedian: median(phishAi.map(a => a.probability)), aiSafeMedian: median(safeAi.map(a => a.probability)),
                aiCatchShare: ratio(phishAi.filter(a => a.probability >= hi).length, phishAi.length), aiFalseShare: ratio(safeAi.filter(a => a.probability >= hi).length, safeAi.length),
                aiMissedLater: later.filter(r => { const a = arrivalOf(r).ai; return !a || a.probability < lo; }).length,
                rulesCatchShare: ratio(rs.filter(phish).filter(r => { const a = arrivalOf(r); return typeof a.score === 'number' && a.score >= 5; }).length, rs.filter(phish).length),
                inBetween, strongShare: ratio(moved.filter(([r]) => r.evidence === 'strong').length, moved.length)
            };
            m.actedPer1000 = x.checked ? ((m.moved + m.wouldMove) / x.checked) * 1000 : null;
            m.suspiciousPer1000 = x.checked ? (m.suspicious / x.checked) * 1000 : null;
            m.falseAlarmPer1000 = x.checked ? (m.falseAlarms / x.checked) * 1000 : null;
            const c = group === 'cohort' ? reg[x.key] : null;
            const label = group === 'cohort' ? (c ? cohortLabel(c) : x.key === 'unknown' ? 'not recorded (before 0.6.137)' : x.key)
                : group === 'week' ? `week of ${x.key}` : x.key;
            out.push({ key: x.key, label, first: x.first || (c && c.first) || null, last: x.last || (c && c.last) || null, versions: c && c.app ? c.app.slice(-6) : undefined, metrics: m });
        }
        const order = group === 'day' || group === 'week' ? (a, b) => (a.key < b.key ? -1 : 1) : (a, b) => (a.first || Infinity) - (b.first || Infinity) || (a.key < b.key ? -1 : 1);
        return { group, days: n, groups: out.sort(order), metrics: STAT_METRICS, lines: { aiSuspicious: lo, aiThreshold: hi } };
    }
    // The statistics as CSV: one row a metric, one column a group (as on the page), values as numbers.
    function statisticsCsv(st) {
        const head = ['section', 'metric', ...st.groups.map(g => g.label)];
        const val = (v, kind) => (v === null || v === undefined ? '' : kind === 'share' ? Math.round(v * 10000) / 10000 : kind === 'count' ? v : Math.round(v * 100) / 100);
        const rows = [['', 'first email', ...st.groups.map(g => (g.first ? new Date(g.first).toISOString() : ''))], ['', 'last email', ...st.groups.map(g => (g.last ? new Date(g.last).toISOString() : ''))],
            ...st.metrics.map(m => [m.section, m.label, ...st.groups.map(g => val(g.metrics[m.id], m.kind))])];
        return [head, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
    }

    // "Ready for Enforce?": what monitor mode has shown, as checks. ctx: { now, days, mode,
    // installedAt, brakeLimit, holdAfter, watched, lastNotification, quietHours, renew: { at, code } }.
    function readiness(records, ctx) {
        const since = ctx.now - ctx.days * DAY;
        const rs = records.filter(r => r.processedAt >= since && r.trigger !== 'admin');
        const would = rs.filter(r => r.action === 'would-move' || r.action === 'move');
        const reviewed = would.filter(r => r.markedBy && r.falseAlarm !== null && r.falseAlarm !== undefined);
        const falseAlarms = reviewed.filter(r => r.falseAlarm === true);
        const staffUnverified = rs.filter(r => r.ownAddressUnverified && r.falseAlarm !== false);
        // (the busiest clock hour, UTC, as the brake counts moves in an hour)
        const perHour = {};
        for (const r of would) { const h = new Date(r.processedAt).toISOString().slice(0, 13); perHour[h] = (perHour[h] || 0) + 1; }
        const peak = Math.max(0, ...Object.values(perHour));
        const weakByCampaign = {};
        for (const r of would) if (r.evidence !== 'strong') { const c = weakByCampaign[r.campaign] || (weakByCampaign[r.campaign] = { campaign: r.campaign, label: r.campaignLabel, count: 0 }); c.count++; }
        const overHold = Object.values(weakByCampaign).filter(c => c.count > ctx.holdAfter).sort((a, b) => b.count - a.count);
        const strong = would.filter(r => r.evidence === 'strong').length;
        const monitorDays = ctx.installedAt ? Math.floor((ctx.now - ctx.installedAt) / DAY) : 0;
        const rate = reviewed.length ? falseAlarms.length / reviewed.length : null;
        const quietFor = ctx.lastNotification ? ctx.now - ctx.lastNotification : null;
        const checks = [
            { id: 'time', ok: monitorDays >= 14, text: `${monitorDays} days since the install (two weeks or more is enough to see a range of mail).` },
            { id: 'reviewed', ok: would.length > 0 && reviewed.length >= Math.min(50, Math.ceil(would.length * 0.8)),
              text: would.length ? `${reviewed.length} of ${would.length} "would move" emails reviewed (Safe (false alarm) or Phishing). Review at least 80% of them, or 50.` : 'No email would have been moved yet: wait for more mail, or send the test email (docs/INSTALL.md, step 6).' },
            { id: 'falseAlarms', ok: rate !== null && rate <= 0.05, text: rate === null ? 'No reviewed emails yet, so no false-alarm rate.' : `Moves that were false alarms: ${falseAlarms.length} of the reviewed (${Math.round(rate * 1000) / 10}%). At most 5% is a good start; Health → Model health shows which kind of move they were.` },
            { id: 'staff', ok: staffUnverified.length === 0, text: staffUnverified.length ? `${staffUnverified.length} emails from a staff address didn't pass DMARC and weren't confirmed as phishing: check they are forged, not your own staff's mail.` : 'No staff address failed DMARC (or each one was confirmed as phishing).' },
            { id: 'brake', ok: peak < ctx.brakeLimit, text: `At most ${peak} emails would have been moved in one hour; the brake stops at ${ctx.brakeLimit}.` },
            { id: 'notifications', ok: quietFor !== null && quietFor < ctx.quietHours * 3600 * 1000, text: quietFor === null ? 'No notification from Gmail yet.' : `Gmail's last notification: ${Math.round(quietFor / 60000)} minutes ago, for ${ctx.watched} watched mailboxes.` },
            { id: 'renew', ok: !!(ctx.renew && ctx.renew.at && !ctx.renew.code), text: ctx.renew && ctx.renew.at ? (ctx.renew.code ? 'The last re-read of the group didn\'t reach the service (Settings → Mailboxes).' : 'The last re-read of the group reached the service.') : 'The group hasn\'t been re-read from the dashboard\'s job yet.' }
        ];
        return { mode: ctx.mode, days: ctx.days, monitorDays, wouldMove: would.length, reviewed: reviewed.length, falseAlarms: falseAlarms.length, falseAlarmRate: rate,
                 strongShare: would.length ? strong / would.length : null, staffUnverified: staffUnverified.length, peakHour: peak, brakeLimit: ctx.brakeLimit,
                 holdAfter: ctx.holdAfter, campaignsOverHold: overHold.slice(0, 5), checks, ready: checks.every(c => c.ok) };
    }

    // A spreadsheet cell: never read as a formula (=, +, -, @, tab or CR first: written as text), quoted when needed.
    const csvCell = (v) => {
        let t = v === null || v === undefined ? '' : String(v);
        if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`;
        // (0.6.105) Quoted also when it holds ";" or a tab: a spreadsheet set to ";" as its list separator (the default in
        // many countries) split an unquoted "Invoice;=1+1" into a second cell that started with "=" and ran as a formula.
        return /[",;\t\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
    };
    // Health → Activity as CSV, for audits (0.5.29): when (UTC), kind, alert, an admin's own action, mailbox, text.
    function activityCsv(events) {
        const cols = ['at_utc', 'kind', 'alert', 'admin_action', 'mailbox', 'text'];
        const rows = events.map(e => [e.at ? new Date(e.at).toISOString() : '', e.kind || '', e.alert && !isAdminAction(e) ? 'yes' : '', isAdminAction(e) ? 'yes' : '', e.user || '', e.text || ''].map(csvCell).join(','));
        return [cols.join(','), ...rows].join('\r\n') + '\r\n';
    }
    // Mail → Messages' records as CSV (Download CSV), for reports.
    function toCsv(records) {
        const cell = csvCell;
        const iso = (ms) => (ms ? new Date(ms).toISOString() : '');
        const cols = [['checked', r => iso(r.processedAt)], ['received', r => iso(r.receivedAt)], ['recipient', r => r.user], ['sender', r => r.sender && r.sender.address],
            ['sender_name', r => r.sender && r.sender.name], ['subject', r => r.subject], ['campaign', r => r.campaignLabel], ['status', r => r.status], ['score', r => r.score],
            ['ai', r => (r.ai && typeof r.ai.probability === 'number' ? Math.round(r.ai.probability * 1000) / 1000 : '')], ['action', r => r.action], ['trigger', r => r.trigger],
            ['evidence', r => r.evidence], ['where', r => r.state], ['released_by', r => r.releasedBy], ['false_alarm', r => (r.falseAlarm === null || r.falseAlarm === undefined ? '' : r.falseAlarm)],
            ['marked_by', r => r.markedBy], ['why', r => r.why], ['message_id', r => r.rfc822MessageId], ['gmail_id', r => r.messageId]];
        return [cols.map(c => c[0]).join(','), ...records.map(r => cols.map(c => cell(c[1](r))).join(','))].join('\r\n') + '\r\n';
    }

    // An admin's own action (0.5.28): an event marked admin (a policy change, a key saved or removed, a sign-in, a
    // wrong project ID, an export…), a settings change, or an update started.
    // Listed under "What admins did", never "Alerts": an alert is a problem the admins are emailed about.
    // (Before 0.5.28 these were also emailed and marked as alerts: told apart by their kind, and an update's by
    // its text.)
    function isAdminAction(e) {
        return !!e && (e.admin === true || e.kind === 'settings' || (e.kind === 'update' && !!e.alert && / started an update from /.test(String(e.text || ''))));
    }
    // Health → Activity's kinds: alerts (what needs looking at), what admins did, errors, and the watching of
    // mailboxes. An automatic alert of an admin-related kind (a large campaign, an update that failed) is an
    // alert, not something an admin did.
    const ADMIN_KINDS = ['release', 'trash', 'resume', 'campaign', 'watch-asked', 'mark', 'check', 'settings', 'digest', 'training', 'clear', 'update'];
    const ACTIVITY = { alert: (e) => !!e.alert && !isAdminAction(e), admin: (e) => isAdminAction(e) || (ADMIN_KINDS.includes(e.kind) && !e.alert),
        error: (e) => e.kind === 'error' || e.kind === 'gap', watch: (e) => ['watch', 'watch-asked', 'watch-takeover', 'mode'].includes(e.kind) };
    function activity(events, kind) { return ACTIVITY[kind] ? events.filter(ACTIVITY[kind]) : events; }

    // The review queue's items: the copies of one campaign (the same email to many people) are one item, decided
    // together; an email of no campaign is an item of its own. Each says what the list shows before it is opened
    // (0.6.0): the first copy's subject and sender, when the first arrived, the highest AI score and rules score,
    // and the first copy's three heaviest signs. At most REVIEW_GROUP_MAX keys, recipients and senders an item.
    const REVIEW_GROUP_MAX = 2000;
    function reviewGroups(list) {
        const out = [], byCampaign = new Map();
        for (const r of list) {
            let g = r.campaign ? byCampaign.get(r.campaign) : null;
            if (!g) {
                g = { campaign: r.campaign || null, label: r.campaignLabel || '', keys: [], users: new Set(), senders: new Set(), count: 0,
                    subject: r.subject || '', sender: r.sender ? { name: r.sender.name || '', address: r.sender.address || '' } : null, firstAt: r.receivedAt || r.processedAt || null,
                    ai: null, score: null, inside: !!r.inside, kind: verdictKind(r),
                    signs: (r.signals || []).filter(s => s.weight > 0).sort((a, b) => b.weight - a.weight).slice(0, 3).map(s => ({ text: s.text, weight: s.weight })),
                    clicked: [], opened: 0, clicksChecked: 0, clicksAt: null, checkedKeys: [] };
                if (r.campaign) byCampaign.set(r.campaign, g);
                out.push(g);
            }
            if (g.keys.length < REVIEW_GROUP_MAX) g.keys.push(r.key);
            g.count++;
            if (r.user && g.users.size < REVIEW_GROUP_MAX) g.users.add(r.user);
            // (0.6.44) The sender check over the copies: failed if any failed, passed if every one passed.
            const dm = (r.auth && r.auth.dmarc) || 'none';
            g.dmarc = !g.dmarc ? (dm === 'pass' || dm === 'fail' ? dm : 'none') : g.dmarc === 'fail' || dm === 'fail' ? 'fail' : g.dmarc === 'pass' && dm === 'pass' ? 'pass' : 'none';
            const from = r.sender && r.sender.address;
            if (from && g.senders.size < REVIEW_GROUP_MAX) g.senders.add(from);
            const ai = r.ai && typeof r.ai.probability === 'number' ? r.ai.probability : null;
            if (ai !== null && (g.ai === null || ai > g.ai)) g.ai = ai;
            if (typeof r.score === 'number' && (g.score === null || r.score > g.score)) g.score = r.score;
            const at = r.receivedAt || r.processedAt;
            if (at && (!g.firstAt || at < g.firstAt)) g.firstAt = at;
            // (0.6.286) Who clicked a link in it, and how many opened it (Gmail's logs: Link clicks), over the copies checked.
            const c = r.clicks || (r.recheck && r.recheck.clicks) || null;
            if (c && c.checkedAt) {
                g.clicksChecked++; g.checkedKeys.push(r.key);
                if (!g.clicksAt || c.checkedAt > g.clicksAt) g.clicksAt = c.checkedAt;
                if (c.opened) g.opened++;
                if (c.clicked && g.clicked.length < 50) g.clicked.push({ user: r.user || '', at: c.clickedAt || null, key: r.key });
            }
        }
        return out.map(g => ({ campaign: g.campaign, label: g.label, count: g.count, keys: g.keys, users: [...g.users], senders: [...g.senders],
            subject: g.subject, sender: g.sender, firstAt: g.firstAt, ai: g.ai, score: g.score, inside: g.inside, kind: g.kind, signs: g.signs, dmarc: g.dmarc || 'none',
            clicked: g.clicked.sort((a, b) => (a.at || 0) - (b.at || 0)), opened: g.opened, clicksChecked: g.clicksChecked, clicksAt: g.clicksAt, checkedKeys: g.checkedKeys }));
    }
    // (0.6.27) What the service took an email for, in one word for the dashboard: 'spam' (moved or to be moved as spam:
    // trigger 'spam', or an admin's "Spam" answer), 'phishing' (moved or to be moved on the rules, the AI or a list),
    // 'unknown' (left for review as suspicious: 0.6.260), or null (nothing found); (0.6.158) 'adult' or 'sextortion' first (src/adult.js).
    function verdictKind(r) {
        if (!r) return null;
        if (isAdult(r)) return r.adult;   // (0.6.158) 'adult' or 'sextortion': their own label
        if (r.spam || r.trigger === 'spam') return 'spam';
        if (isPromo(r)) return 'promotional';
        // (0.6.260) Suspicious (flag): 'unknown', as the dashboard's own kindOf (0.6.258); this one fed Review's list rows.
        return ['move', 'would-move'].includes(r.action) ? 'phishing' : r.action === 'flag' ? 'unknown' : null;
    }
    // (0.6.52) Review → Promotional: the waiting promotional emails, one item per company (the From address's organization),
    // most emails first: its keys (at most REVIEW_GROUP_MAX), recipients, sending addresses, a few subjects, the signs, and
    // when the first and the last came.
    function promoGroups(list) {
        const m = new Map();
        for (const r of list) {
            const c = r.promotional && r.promotional.company;
            if (!c) continue;
            let g = m.get(c);
            if (!g) { g = { company: c, keys: [], users: new Set(), senders: new Set(), subjects: [], emails: [], signs: new Set(), count: 0, dmarcPass: 0, spamMin: null, spamMax: null, phishMax: null, firstAt: null, lastAt: null }; m.set(c, g); }
            g.count++;
            if (g.keys.length < REVIEW_GROUP_MAX) g.keys.push(r.key);
            if (r.user && g.users.size < REVIEW_GROUP_MAX) g.users.add(r.user);
            if (r.sender && r.sender.address && g.senders.size < 50) g.senders.add(r.sender.address);
            if (r.subject && g.subjects.length < 3 && !g.subjects.includes(r.subject)) g.subjects.push(r.subject);
            // (0.6.55) What an admin weighs before answering: the sender check, the AI's answers, and a few of the emails
            // themselves (each opens on its own page).
            const q = r.ai && typeof r.ai.spam === 'number' ? r.ai.spam : null, p = r.ai && typeof r.ai.probability === 'number' ? r.ai.probability : null;
            if (r.auth && r.auth.dmarc === 'pass') g.dmarcPass++;
            if (q !== null) { g.spamMin = g.spamMin === null ? q : Math.min(g.spamMin, q); g.spamMax = g.spamMax === null ? q : Math.max(g.spamMax, q); }
            if (p !== null) g.phishMax = g.phishMax === null ? p : Math.max(g.phishMax, p);
            if (g.emails.length < 5 && !(r.subject && g.emails.some(e => e.subject === r.subject))) g.emails.push({ key: r.key, subject: r.subject || null, at: r.receivedAt || r.processedAt || null, spam: q, phishing: p, dmarc: (r.auth && r.auth.dmarc) || null });
            for (const x of r.promotional.signs || []) g.signs.add(x);
            const at = r.receivedAt || r.processedAt;
            if (at && (!g.firstAt || at < g.firstAt)) g.firstAt = at;
            if (at && (!g.lastAt || at > g.lastAt)) g.lastAt = at;
        }
        return [...m.values()].map(g => ({ company: g.company, count: g.count, keys: g.keys, users: [...g.users], senders: [...g.senders], subjects: g.subjects, emails: g.emails, signs: [...g.signs],
            dmarcPass: g.dmarcPass, spamMin: g.spamMin, spamMax: g.spamMax, phishMax: g.phishMax, firstAt: g.firstAt, lastAt: g.lastAt }))
            .sort((a, b) => b.count - a.count || (b.lastAt || 0) - (a.lastAt || 0));
    }

    // (0.6.265) Health → Answered by day: the answers given each day (by the day they were given, not the day the email came),
    // what they were (phishing, spam, safe, not sure) and who gave them (an admin or a moderator; answers given by themselves,
    // a remembered or near-copy answer, apart). From the records kept (RETENTION_DAYS): an answer stays counted on its day
    // while its email's record is kept; an answer changed later counts as its last answer, on the day it was changed.
    const ANSWER_KINDS = ['phishing', 'spam', 'safe', 'unclear'];
    function answerOfRecord(r) {
        if (r.markedBy) {
            const kind = r.unclear ? 'unclear' : r.falseAlarm === true ? 'safe' : r.falseAlarm === false ? (r.spam ? 'spam' : 'phishing') : null;
            if (!kind) return null;
            // markedAt: a campaign's answer (0.6.265); undo.at: every other answer; releasedAt: moved back by an admin.
            const at = Number((r.autoAnswered && r.autoAnswered.at) || Math.max(Number(r.markedAt) || 0, Number(r.undo && r.undo.at) || 0) || r.releasedAt || 0);
            return at ? { kind, at, by: r.autoAnswered ? null : String(r.markedBy) } : null;
        }
        if (r.state === 'released' && r.releasedBy && !r.releasedByUser && Number(r.releasedAt)) return { kind: 'safe', at: Number(r.releasedAt), by: String(r.releasedBy) };
        return null;
    }
    function answeredByDay(records, now, n) {
        const since = now - n * DAY, blank = () => ({ total: 0, phishing: 0, spam: 0, safe: 0, unclear: 0 });
        const days = new Map(), people = new Map(), auto = blank();
        for (let i = n - 1; i >= 0; i--) days.set(dayOf(now - i * DAY), Object.assign({ day: dayOf(now - i * DAY), auto: 0, people: {} }, blank()));
        for (const r of records) {
            const a = answerOfRecord(r);
            if (!a || a.at < since || a.at > now) continue;
            const day = days.get(dayOf(a.at));
            if (!day) continue;
            if (!a.by) { day.auto++; auto.total++; auto[a.kind]++; continue; }
            day.total++; day[a.kind]++;
            const dp = day.people[a.by] || (day.people[a.by] = blank()); dp.total++; dp[a.kind]++;
            const p = people.get(a.by) || Object.assign({ by: a.by, days: 0, first: a.at, last: a.at }, blank());
            p.total++; p[a.kind]++; p.first = Math.min(p.first, a.at); p.last = Math.max(p.last, a.at);
            people.set(a.by, p);
        }
        for (const p of people.values()) p.days = [...days.values()].filter(d => d.people[p.by]).length;
        const list = [...days.values()].reverse();
        const total = list.reduce((s, d) => s + d.total, 0), active = list.filter(d => d.total).length;
        return { days: list, people: [...people.values()].sort((x, y) => y.total - x.total || x.by.localeCompare(y.by)), auto, kinds: ANSWER_KINDS,
            total, activeDays: active, perActiveDay: active ? Math.round(total / active * 10) / 10 : 0 };
    }
    function answeredCsv(st) {
        const rows = [['day', 'who', 'total', 'phishing', 'spam', 'safe', 'not_sure']];
        for (const d of st.days) {
            rows.push([d.day, 'everyone', d.total, d.phishing, d.spam, d.safe, d.unclear]);
            for (const [by, c] of Object.entries(d.people).sort()) rows.push([d.day, by, c.total, c.phishing, c.spam, c.safe, c.unclear]);
            if (d.auto) rows.push([d.day, 'automatic (remembered or near-copy answers)', d.auto, '', '', '', '']);
        }
        return rows.map(r => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
    }
    // (0.6.268) Mail → Moved back: the emails readers took back themselves, so an admin can check them (a reader who rescued
    // real phishing may be about to click it). kind 'released': the service moved it, its reader moved it back to the Inbox;
    // 'placed': the checks flagged it and its reader put it in the Inbox themselves (out of Spam or another folder), so it was
    // never moved. risk: 'high' (the AI moved it as phishing, or the rules scored 5 or more), 'spam' (moved as spam), 'low'.
    // answer: what an admin or moderator answered since ('phishing', 'spam', 'safe', 'unclear'), or null: still to check.
    // show: 'open' (default: not answered yet) or 'all'. Newest first, the unanswered high-risk ones on top.
    function movedBack(records, { show = 'open' } = {}) {
        const answerOf = (r) => (r.unclear ? 'unclear' : r.markedBy ? (r.falseAlarm === true ? 'safe' : r.spam ? 'spam' : 'phishing') : null);
        const riskOf = (r) => ((r.trigger === 'ai' && !r.spam) || (Number(r.score) || 0) >= 5 ? 'high' : r.trigger === 'spam' ? 'spam' : 'low');
        const all = records.filter(r => (r.state === 'released' && r.releasedByUser) || (r.userPlaced && r.state !== 'moved'))
            .map(r => ({ r, kind: r.state === 'released' && r.releasedByUser ? 'released' : 'placed', risk: riskOf(r), answer: answerOf(r),
                at: Number(r.releasedAt) || Number(r.processedAt) || 0 }));
        const open = all.filter(x => !x.answer);
        const list = (show === 'all' ? all : open).sort((a, b) => ((!b.answer && b.risk === 'high') - (!a.answer && a.risk === 'high')) || b.at - a.at);
        return { total: all.length, open: open.length, openHigh: open.filter(x => x.risk === 'high').length, list };
    }
    return { movedBack, answeredByDay, answeredCsv, DAY, rescueToCheck, dayOf, dayIn, addDays, setTimeZone, TRIGGERS, signalCategory, summary, trend, topReasons, campaigns, users, filterRecords, modelHealth, readiness, toCsv, csvCell, activity, isAdminAction, activityCsv, rechecked, recheckAlert, recheckReason, promoGroups, reviewGroups, verdictKind, statistics, statisticsCsv, cohortKey, STAT_METRICS };
});
