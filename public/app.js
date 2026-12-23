// S.P.R.U.C.E Mail Protection Service: the admin dashboard page. Plain JavaScript, no libraries, no build step.
// Every value from an email (senders, subjects, reasons) is put on the page as TEXT (textContent,
// createTextNode), never as HTML: email content is written by attackers.
(function () {
    'use strict';
    const $ = (sel, root = document) => root.querySelector(sel);
    const SVG = 'http://www.w3.org/2000/svg';
    const view = () => $('#view');
    let days = 30;
    try { days = Number(localStorage.getItem('spruce.days')) || 30; } catch (e) { /* storage blocked */ }

    // --- Talking to the service (the clickable mockup swaps in window.SPRUCE_API) -------------------
    async function realApi(path, opts = {}) {
        const res = await fetch(path, { method: opts.method || 'GET', credentials: 'same-origin',
            headers: Object.assign({ 'x-requested-with': 'spruce-dashboard' }, opts.body ? { 'content-type': 'application/json' } : {}),
            body: opts.body ? JSON.stringify(opts.body) : undefined });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        return data;
    }
    // The AI move threshold and suspicious line in force, and whether the Let the AI alone move staff email (every
    // answer says them; 90%, 65% and off until the first one).
    let aiThreshold = 0.9, aiSuspicious = 0.65, aiMovesInside = false, reportedOn = false, suspiciousOff = false, clicksOn = false;
    // (0.6.1) admin, or moderator (MODERATOR_GROUP: the review pages only; the service refuses the rest whatever the page shows).
    let role = 'admin';
    const isModerator = () => role === 'moderator';
    const api = async (path, opts) => {
        const sends = !!(opts && opts.method && opts.method !== 'GET');
        const ticket = sends ? busyStart(busyWordsFor(path)) : null;
        let data;
        try { data = await (window.SPRUCE_API || realApi)(path, opts); } finally { if (ticket) busyEnd(ticket); }
        if (data && typeof data.aiThreshold === 'number') aiThreshold = data.aiThreshold;
        if (data && typeof data.aiSuspicious === 'number') aiSuspicious = data.aiSuspicious;
        if (data && typeof data.aiMovesInside === 'boolean') aiMovesInside = data.aiMovesInside;
        if (data && typeof data.reportedOn === 'boolean') reportedOn = data.reportedOn;   // (0.6.61) Review's Reported tab
        if (data && typeof data.suspiciousOff === 'boolean') suspiciousOff = data.suspiciousOff;   // (0.6.75) Settings → Policy → Ignore suspicious
        if (data && typeof data.clicksOn === 'boolean') clicksOn = data.clicksOn;   // (0.6.286) Review's who clicked (Settings → Link clicks)
        if (data && (data.role === 'admin' || data.role === 'moderator')) role = data.role;
        return data;
    };
    // A POST whose answer is a file (the retraining export): saved by the browser; its headers returned.
    async function downloadPost(path, body) {
        const res = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'x-requested-with': 'spruce-dashboard', 'content-type': 'application/json' }, body: JSON.stringify(body) });
        if (!res.ok) { const data = await res.json().catch(() => ({})); throw new Error(data.error || `HTTP ${res.status}`); }
        const blob = await res.blob();
        const name = (/filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '') || [])[1] || 'download';
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a'); a.href = url; a.download = name; document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 30000);
        return res.headers;
    }

    // --- Building the page safely ----------------------------------------------------------------
    function h(tag, props, ...kids) {
        const el = document.createElement(tag);
        for (const [k, v] of Object.entries(props || {})) {
            if (v === null || v === undefined || v === false) continue;
            if (k === 'class') el.className = v;
            else if (k === 'text') el.textContent = v;
            else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
            else el.setAttribute(k, v === true ? '' : String(v));
        }
        for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined && k !== false) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
        return el;
    }
    function s(tag, attrs, ...kids) {
        const el = document.createElementNS(SVG, tag);
        for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
        for (const k of kids.flat()) if (k) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
        return el;
    }
    const nf = new Intl.NumberFormat();
    const num = (n) => nf.format(Math.round(n || 0));
    const compact = (n) => (n >= 10000 ? new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 }).format(n) : num(n));
    const pct = (x, d = 0) => `${(100 * (x || 0)).toFixed(d)}%`;
    const when = (ms) => new Date(ms).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    // (0.6.39) A date without the time, in the same style as when() ("Nov 19").
    const dayOf = (ms) => (ms ? new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : '–');
    const dayLabel = (d) => new Date(`${d}T12:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    const A_DAY = 24 * 60 * 60 * 1000;
    const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    // (0.6.39) One wording for what happened to an email, and where it is, on every page.
    const ACTION = { move: ['Moved to the Spam folder', 'moved'], 'would-move': ['Would be moved', 'would'], flag: ['Suspicious (not moved)', 'flag'], promo: ['Promotional (not moved)', 'promo'] };
    const STATE = { moved: ['In the Spam folder', 'moved'], released: ['Moved back to the Inbox', 'released'], inbox: ['In the Inbox', 'inbox'], reported: ['Out of the Inbox: its reader reported it (Gmail)', 'moved'] };
    // (0.6.264) In the Trash: Send to Trash, or an admin's Move to Trash (trashedBy).
    const stateOf = (m) => (m.trashed ? [m.trashedBy ? `In the Trash (moved by ${m.trashedBy})` : 'In the Trash', 'moved'] : m.state === 'released' && m.releasedByUser ? ['Moved back by its reader', 'released'] : STATE[m.state] || [m.state, '']);
    const pill = ([label, cls]) => h('span', { class: `pill ${cls}`, text: label });
    // (0.6.39) What happened to an email; a move made while the service was in enforce mode says so, so it doesn't seem
    // to contradict a "Monitor mode" badge after switching back.
    const actionPill = (m) => {
        const [label, cls] = ACTION[m.action] || [m.action, ''];
        const old = m.action === 'move' && m.mode === 'enforce' && currentMode && currentMode !== 'enforce';
        return pill([old ? `${label} (in enforce mode)` : label, cls]);
    };
    // (0.6.27) Spam or phishing, plainly: what the service took the email for (its trigger, or an admin's "Spam"
    // answer), as a coloured label beside the subject and at the top of an opened email.
    // (0.6.158) Adult content and sextortion (the record's adult) come first: their own label.
    // (0.6.258) Phishing only for mail moved (or that would be in monitor mode): the rules' 5 points, the AI's move line or a
    // list. Mail left for review (flag) is Unknown until it is answered: 3 or 4 points, or an AI score short of moving it, is
    // a reason to look, not a verdict, and a Phishing tag on it led the answer.
    const kindOf = (m) => (!m ? null : m.kind !== undefined ? m.kind : m.adult === 'sextortion' ? 'sextortion' : m.adult === 'adult' ? 'adult' : m.spam || m.trigger === 'spam' ? 'spam' : m.action === 'promo' ? 'promotional' : ['move', 'would-move'].includes(m.action) ? 'phishing' : m.action === 'flag' ? 'unknown' : null);
    const KIND = { spam: ['Spam', 'Unwanted bulk or marketing mail, not phishing: moved to Spam as spam'], phishing: ['Phishing', 'Taken for phishing by the rules (5 points or more), the AI or a phishing list: moved, or would be in monitor mode'],
        unknown: ['Unknown', 'Left for review, not moved: something is worth a look, but neither the rules nor the AI is sure enough to call it phishing. Your answer decides'],
        promotional: ['Promotional', 'Marketing or subscribed mail (Gmail\'s Promotions category, or a one-click unsubscribe the sender signed): never moved for that; an admin answers it in Review → Promotional'],
        adult: ['Adult', 'Explicit sexual content (adult spam, an adult site\'s promotion): moved to Spam from outside, whatever the sender check says; left for review from inside'],
        safe: ['Safe', 'An admin answered it Safe: a false alarm'],
        sextortion: ['Sextortion', 'Claims a compromising recording of its reader and demands payment: extortion, moved as phishing from outside; left for review from inside'] };
    const kindTag = (k) => (KIND[k] ? h('span', { class: `kind-tag ${k}`, title: KIND[k][1], text: KIND[k][0] }) : null);
    // (0.6.263) What it came in as: the checks' verdict alone. The record's spam field is an admin's Spam answer (mark()); a spam
    // verdict is trigger 'spam'. And what it is now: an admin's (or a moderator's) answer when there is one (Phishing, Spam,
    // Safe; not Not sure, nor its reader moving it back), else what it came in as. Adult and sextortion keep their own label
    // when the answer agrees (Spam, Phishing).
    const originalKindOf = (m) => kindOf(m && m.kind === undefined && m.spam && m.trigger !== 'spam' ? Object.assign({}, m, { spam: false }) : m);
    const answerKindOf = (m) => {
        if (!m || !m.markedBy || m.unclear || (m.falseAlarm !== true && m.falseAlarm !== false)) return null;
        const o = originalKindOf(m);
        return m.falseAlarm ? 'safe' : m.spam ? (o === 'adult' ? 'adult' : 'spam') : (o === 'sextortion' ? 'sextortion' : 'phishing');
    };
    const currentKindOf = (m) => answerKindOf(m) || originalKindOf(m);
    // The list's tag: the answer, marked as one, saying what it came in as.
    const listKindTag = (m) => {
        const a = answerKindOf(m), o = originalKindOf(m), t = kindTag(a || o);
        if (!a || !t) return t;
        t.classList.add('answered');
        t.title = `Answered ${KIND[a][0]} by ${m.markedBy}${m.autoAnswered ? ' (automatically, from an earlier answer)' : ''}. It came in as ${o && KIND[o] ? KIND[o][0] : 'nothing found'}: the email's page shows what the checks found.`;
        t.prepend(h('span', { class: 'answered-mark', 'aria-hidden': 'true', text: '✓ ' }));
        return t;
    };
    const asKind = (m) => { const k = originalKindOf(m), a = (ACTION[m.action] || [m.action])[0]; return k === 'spam' ? `${a}: spam, not phishing` : k === 'phishing' && m.action !== 'flag' ? `${a}: phishing` : k === 'adult' ? `${a}: adult content` : k === 'sextortion' ? `${a}: sextortion` : a; };
    // (0.6.258) For mail left for review: where the AI and the rules disagree, said beside the Unknown tag.
    const aiOf = (m) => (!m ? null : typeof m.ai === 'number' ? m.ai : m.ai && typeof m.ai.probability === 'number' ? m.ai.probability : null);
    const disagreeNote = (m) => {
        if (!m || m.action !== 'flag' || kindOf(m) !== 'unknown') return null;
        const ai = aiOf(m), pts = typeof m.score === 'number' ? m.score : null, p = (n) => `${n} point${n === 1 ? '' : 's'}`;
        if (ai === null || pts === null) return null;
        const text = ai < 0.5 && pts >= 3 ? `The AI reads it as genuine (${pct(ai)}); the rules found ${p(pts)}.`
            : ai >= 0.7 && pts < 3 ? `The AI reads it as phishing (${pct(ai)}); the rules found ${pts ? p(pts) : 'nothing'}.` : null;
        return text ? h('span', { class: 'kind-note', text }) : null;
    };
    // Re-checked after delivery (0.5.35): what happened, and the outcomes that mean phishing had been delivered.
    const RECHECK_BAD = ['moved', 'would-move', 'held', 'not-in-inbox'];
    const WHERE = { archived: 'archived by its reader', spam: 'in Spam', trash: 'in the Trash', inbox: 'in the Inbox' };

    // The mode, in the header: set when the page loads, and again whenever Today or Settings is read
    // (the mode can be switched on the dashboard, by this admin or another).
    function showMode(mode) {
        const badge = $('#modeBadge');
        if (!badge || !mode) return;
        badge.hidden = false;
        currentMode = mode;
        badge.className = `mode ${mode}`;
        badge.textContent = mode === 'enforce' ? 'Enforce mode' : 'Monitor mode';
        // (0.6.0) And a card in the menu: what the mode means, and where to go from it.
        const card = $('#modeCard');
        if (!card || card.dataset.mode === mode) return;
        card.dataset.mode = mode;
        card.hidden = false;
        card.className = `mode-card ${mode}`;
        card.textContent = '';
        card.append(...[(mode === 'enforce'
            ? [h('b', { text: 'Enforce mode' }), 'Mail the policy flags is moved to Spam. The brake stops all moving if too much moves in an hour.', isModerator() ? null : [h('br'), h('a', { href: '#/settings', text: 'The policy' })]]
            : [h('b', { text: 'Monitor mode' }), 'Nothing is moved: emails the policy would move are only recorded, so you can measure false alarms first.', isModerator() ? null : [h('br'), h('a', { href: '#/readiness', text: 'Ready for Enforce?' })]])].flat(Infinity).filter(Boolean));
    }

    // (0.6.272) Ask the docs, in the menu's free space: with it on (Settings → Ask the docs), a question is answered by
    // Gemini from the docs (POST /api/ask), with the sections it used as links into Help; (0.6.276) off, it isn't shown
    // (before, the same box searched the docs: GET /api/help/search, still used if it is turned off while open). The conversation stays while the dashboard is open (the last four turns go with a
    // question, for follow-ups); nothing of it is kept anywhere. "Wider" opens it in a larger panel beside the menu.
    const askState = { on: false, ready: false, turns: [], busy: false, wide: false };
    function askSourceLink(x) {
        const route = helpRoute(x.doc);
        const label = `${x.docTitle} → ${x.heading}`;
        // a source opened from the wider panel makes it small again, so the page it opens is in sight
        return ROUTES[route] ? h('a', { href: `#/${route}${x.slug ? `?h=${encodeURIComponent(x.slug)}` : ''}`, text: label, onclick: () => { if (askState.wide) { askState.wide = false; showAskPanel(); } } }) : h('span', { text: label });
    }
    function askTurnNodes(t) {
        if (t.role === 'user') return h('div', { class: 'ask-q' }, h('span', { class: 'sr-only', text: 'You asked: ' }), t.text);
        if (t.error) return h('div', { class: 'ask-a ask-err', role: 'alert', text: t.error });
        if (t.results) return h('div', { class: 'ask-a' }, t.results.length ? h('ul', { class: 'ask-results' }, t.results.map(r => h('li', {}, askSourceLink(r), r.snippet ? h('span', { class: 'small muted', text: ` ${r.snippet}` }) : null)))
            : h('p', { class: 'small', text: 'Nothing found. Try fewer or other words.' }));
        return h('div', { class: 'ask-a' }, h('span', { class: 'sr-only', text: 'Answer: ' }), markdown(t.text),
            t.sources && t.sources.length ? h('div', { class: 'ask-sources small' }, h('b', { text: 'Sources' }), h('ol', {}, t.sources.map(x => h('li', { value: String(x.n) }, askSourceLink(x))))) : null);
    }
    function showAskPanel() {
        const panel = $('#askPanel');
        if (!panel || !askState.ready) return;
        // (0.6.276) Off, the panel isn't shown: Help and Settings have their own search boxes (0.6.271).
        if (!askState.on) { panel.hidden = true; panel.replaceChildren(); askState.wide = false; askState.turns = []; return; }
        panel.hidden = false;
        panel.classList.toggle('wide', askState.wide);
        const on = askState.on;
        const log = h('div', { class: 'ask-log', role: 'log', 'aria-live': 'polite' },
            askState.turns.length ? askState.turns.map(askTurnNodes) : h('p', { class: 'ask-empty small muted', text: on ? 'Ask how the service works, what a setting does, or what an alert means. Answers come from this version\'s docs, with their sources.' : 'Search this version\'s docs, the changelog and the AI model\'s docs.' }),
            askState.busy ? h('p', { class: 'ask-busy small muted', role: 'status', text: on ? 'Gemini is reading the docs…' : 'Searching…' }) : null);
        const box = h('textarea', { id: 'askInput', rows: '2', maxlength: '1000', placeholder: on ? 'Ask about the service…' : 'Search the docs…', 'aria-label': on ? 'Your question' : 'Search the docs', disabled: askState.busy });
        const go = h('button', { class: 'btn primary', type: 'submit', disabled: askState.busy }, on ? 'Ask' : 'Search');
        const form = h('form', { class: 'ask-form' }, box, go);
        form.addEventListener('submit', (e) => { e.preventDefault(); askSend(box.value); });
        box.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); askSend(box.value); } });
        panel.replaceChildren(
            h('div', { class: 'ask-head' }, h('h2', { id: 'askTitle', text: on ? 'Ask the docs' : 'Search the docs' }),
                askState.turns.length ? h('button', { class: 'linkbtn small', type: 'button', onclick: () => { askState.turns = []; showAskPanel(); $('#askInput').focus(); } }, 'Clear') : null,
                h('button', { class: 'linkbtn small', type: 'button', 'aria-pressed': String(askState.wide), onclick: () => { askState.wide = !askState.wide; showAskPanel(); $('#askInput').focus(); } }, askState.wide ? 'Smaller' : 'Wider')),
            log, form,
            h('p', { class: 'ask-note small muted' }, on ? 'Gemini can be wrong: check the sources. Don\'t paste emails here.' : isModerator() ? '' : [h('a', { href: '#/askdocs', text: 'Answers by Gemini' }), ': off']));
        // the newest question at the top of the log, its answer under it
        requestAnimationFrame(() => { const q = [...log.querySelectorAll('.ask-q')].pop(); log.scrollTop = q ? q.offsetTop - 4 : log.scrollHeight; });
    }
    async function askSend(text) {
        const q = String(text || '').trim();
        if (!q || askState.busy) return;
        const history = askState.turns.filter(t => !t.error && !t.results).slice(-4).map(t => ({ role: t.role, text: t.text }));
        askState.turns.push({ role: 'user', text: q });
        askState.busy = true; showAskPanel();
        try {
            if (askState.on) {
                const d = await api('/api/ask', { method: 'POST', body: { question: q, history } });
                askState.turns.push({ role: 'model', text: d.answer, sources: d.sources || [] });
            } else {
                const d = await api(`/api/help/search?q=${encodeURIComponent(q)}`);
                askState.turns.push({ role: 'model', results: d.results.slice(0, 8).map(r => ({ doc: r.doc, docTitle: r.docTitle, heading: r.heading, slug: r.slug, snippet: r.snippet })) });
            }
        } catch (e) {
            askState.turns.push({ role: 'model', error: e.message });
            if (/is off\./.test(e.message)) askState.on = false;
        } finally { askState.busy = false; askState.turns = askState.turns.slice(-20); showAskPanel(); const b = $('#askInput'); if (b) b.focus(); }
    }
    async function initAsk() {
        try { const st = await api('/api/ask/state'); askState.on = !!st.on; } catch (e) { askState.on = false; }
        askState.ready = true;
        showAskPanel();
    }

    // (0.6.5) The loading bar: anything the person started (an action, a page, a download) that takes more than
    // BUSY_AFTER_MS shows a bar across the top, and in the bottom corner what is happening, until it is done. The
    // live refresh in the background never shows it.
    // (0.6.12) Each start is its own entry, and each end takes away exactly its own: busyStart(label) returns a
    // ticket for busyEnd(ticket). busyEnd('the same words') takes away the newest entry with those words, and
    // busyEnd() with nothing the newest entry started with nothing, never another's (before, an action that drew the
    // page again took away the page's entry, and its own stayed: the bar never stopped). The words shown are the
    // newest entry's that has some: every request to the service says what it does (BUSY_WORDS).
    // (0.6.71) Every start in this file now ends by its ticket: two ended by "busyEnd()" an entry started with words
    // (a campaign box's answers, Mail's selection), found no entry without words to take away, and the bar stayed until the
    // page was reloaded, most often seen after going to another page while it was saving.
    const BUSY_AFTER_MS = 1000;
    let busyEntries = [], busyTimer = null, busyEl = null, busyNext = 0;
    const BUSY_WORDS = {
        '/api/mark': 'Saving your answer…', '/api/unclear': 'Saving your answer…', '/api/bulk': 'Saving your answers…',
        '/api/release': 'Moving it back to the Inbox…', '/api/rescan': 'Checking it again: reading the email from Gmail…',
        '/api/message/context': 'Reading the email from Gmail…', '/api/message/original': 'Reading the original from Gmail…', '/api/message/inspect': 'Inspecting the attachments…', '/api/check': 'Checking the email…',
        '/api/campaign/confirm': 'Confirming the campaign as phishing…', '/api/campaign/release': 'Moving the campaign\'s copies back…',
        '/api/campaign/find': 'Searching the watched mailboxes for copies…', '/api/resume': 'Resuming moving…', '/api/rechecked/seen': 'Marking them as seen…',
        '/api/policy': 'Saving the setting…', '/api/ask': 'Asking Gemini…', '/api/ask/settings': 'Saving Ask the docs\' settings…', '/api/lookalikes/mark': 'Saving the mark…', '/api/digest': 'Saving the weekly summary setting…',
        '/api/digest/send': 'Sending the weekly summary…', '/api/renew-watches': 'Reading the directory again…', '/api/lists/recheck': 'Downloading the phishing lists again…',
        '/api/keys/save': 'Testing and saving the key…', '/api/keys/remove': 'Removing the key…', '/api/safe-browsing/key': 'Testing and saving the key…',
        '/api/safe-browsing/remove': 'Removing the key…', '/api/clicks': 'Saving the link-clicks setting…', '/api/clicks/test': 'Testing with Google…', '/api/review-clicks': 'Reading Gmail\'s logs for who clicked…',
        '/api/training-export': 'Reading the emails for the retraining file (up to a minute)…', '/api/training-export/allow': 'Saving the setting…',
        '/api/phish-training/rule': 'Saving the rule…', '/api/phish-training/rule/edit': 'Saving the rule…', '/api/phish-training/rule/remove': 'Removing the rule…',
        '/api/phish-training/domains': 'Saving the domains…', '/api/settings-backup/export': 'Making the settings file…',
        '/api/settings-backup/preview': 'Reading the settings file…', '/api/settings-backup/import': 'Importing the settings…', '/api/update': 'Starting the update…', '/api/update/check': 'Asking GitHub for the newest version…', '/api/update/token/save': 'Testing the token with GitHub…', '/api/update/token/remove': 'Removing the token…'
    };
    const busyWordsFor = (path) => BUSY_WORDS[String(path || '').split('?')[0]] || 'Sending it to the service…';
    function busyLabel() {
        for (let i = busyEntries.length - 1; i >= 0; i--) if (busyEntries[i].label) return busyEntries[i].label;
        return 'Working…';
    }
    function busyShow() {
        busyTimer = null;
        if (!busyEntries.length) return;
        if (!busyEl) {
            busyEl = h('div', { class: 'busy', role: 'status', 'aria-live': 'polite' }, h('div', { class: 'busy-track', 'aria-hidden': 'true' }),
                h('div', { class: 'busy-label' }, h('span', { class: 'busy-spin', 'aria-hidden': 'true' }), h('span', { class: 'busy-words' })));
            document.body.append(busyEl);
        }
        busyEl.querySelector('.busy-words').textContent = busyLabel();
        busyEl.hidden = false;
    }
    function busyStart(label) {
        const ticket = ++busyNext;
        busyEntries.push({ ticket, label: label || null });
        if (busyEl && !busyEl.hidden) busyShow();
        else if (!busyTimer) busyTimer = setTimeout(busyShow, BUSY_AFTER_MS);
        return ticket;
    }
    function busyEnd(which) {
        let i = -1;
        if (typeof which === 'number') i = busyEntries.findIndex(e => e.ticket === which);
        else for (let j = busyEntries.length - 1; j >= 0 && i < 0; j--) if (which ? busyEntries[j].label === which : !busyEntries[j].label) i = j;
        if (i >= 0) busyEntries.splice(i, 1);
        if (busyEntries.length) { if (busyEl && !busyEl.hidden) busyShow(); return; }
        if (busyTimer) { clearTimeout(busyTimer); busyTimer = null; }
        if (busyEl) busyEl.hidden = true;
    }

    // (0.6.39) A message after an action; with undo, an Undo button and 10 seconds to use it. An error stays until closed.
    function toast(msg, { undo = null, error = false } = {}) {
        document.querySelectorAll('.toast').forEach(t => t.remove());
        const t = h('div', { class: `toast${error ? ' error' : ''}${undo ? ' with-undo' : ''}`, role: error ? 'alert' : 'status' }, h('span', { text: msg }));
        const close = () => t.remove();
        if (undo) t.append(h('button', { class: 'toast-btn', type: 'button', onclick: async (e) => {
            e.target.disabled = true;
            try { await undo(); close(); toast('Undone: the answer before is back.'); render(); }
            catch (err) { toast(`Couldn't undo it: ${err.message}`, { error: true }); }
        } }, 'Undo'));
        if (error) t.append(h('button', { class: 'toast-btn', type: 'button', 'aria-label': 'Close', onclick: close }, '✕'));
        document.body.append(t);
        if (!error) setTimeout(close, undo ? 10000 : 4000);
    }

    // --- Popup: an in-page dialog over the page (Escape or Close closes it; the page's keys wait meanwhile) ----
    function popup(title, ...content) {
        const close = h('button', { class: 'linkbtn', type: 'button', text: 'Close' });
        const dlg = h('dialog', { class: 'popup', 'aria-label': title },
            h('div', { class: 'popup-head' }, h('h2', { text: title }), close),
            h('div', { class: 'popup-body' }, ...content));
        close.addEventListener('click', () => dlg.close());
        dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });   // a click outside the box
        dlg.addEventListener('close', () => dlg.remove());
        document.body.append(dlg);
        if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
        return dlg;
    }
    const popupOpen = () => !!document.querySelector('dialog.popup[open]');
    // A list that shows its first two, then "…show more": the rest in a popup.
    // copy: each item is an email address, with its copy button (0.5.72).
    function shortList(items, title, { describe = (n) => `${n} in all`, copy = false } = {}) {
        const one = (x) => (copy ? addr(x) : x);
        const joined = (xs) => xs.flatMap((x, i) => (i ? [', ', one(x)] : [one(x)]));
        if (items.length <= 2) return h('span', {}, joined(items));
        const more = h('button', { class: 'linkbtn', type: 'button', text: `…show more (${items.length - 2})` });
        more.addEventListener('click', () => popup(title, h('p', { class: 'sub', text: describe(items.length) }), h('ul', { class: 'plain-list' }, items.map(x => h('li', {}, one(x))))));
        return h('span', {}, joined(items.slice(0, 2)), ' ', more);
    }

    // --- Tooltip (one, shared; values lead, names follow) ------------------------------------------
    const tip = () => $('#tip');
    function showTip(evt, title, rows) {
        const t = tip();
        t.textContent = '';
        t.append(h('div', { class: 't-title', text: title }));
        for (const r of rows) {
            const key = h('span', { class: 'key' });
            if (r.color) key.style.background = r.color;
            t.append(h('div', { class: 't-row' }, h('span', {}, r.color ? key : null, r.name), h('b', { text: r.value })));
        }
        t.hidden = false;
        const box = evt.target.getBoundingClientRect();
        const x = evt.clientX || box.left + box.width / 2, y = evt.clientY || box.top;
        const w = t.offsetWidth, hgt = t.offsetHeight;
        t.style.left = `${Math.min(window.innerWidth - w - 8, Math.max(8, x + 12))}px`;
        t.style.top = `${Math.max(8, y - hgt - 12)}px`;
    }
    const hideTip = () => { tip().hidden = true; };

    // --- Charts ----------------------------------------------------------------------------------
    // Round axis ticks: a step of 1, 2 or 5 × 10ⁿ, four or five of them.
    function niceAxis(v) {
        const raw = Math.max(1, v) / 4;
        const p = 10 ** Math.floor(Math.log10(raw)), f = raw / p;
        const step = Math.max(1, (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p);
        const n = Math.max(1, Math.ceil(Math.max(1, v) / step));
        return { max: n * step, step, n };
    }
    // Charts are drawn at the width they get, so their text stays 11px on a phone.
    const chartWidth = () => Math.max(320, Math.min(760, (view().clientWidth || 760) - (window.innerWidth < 900 ? 34 : 420)));
    // A column with a 4px rounded top (the data end) and a square base.
    function colPath(x, y, w, hgt, round) {
        const r = round ? Math.min(4, w / 2, hgt) : 0;
        return `M${x},${y + hgt}V${y + r}${r ? `Q${x},${y} ${x + r},${y}` : ''}H${x + w - r}${r ? `Q${x + w},${y} ${x + w},${y + r}` : ''}V${y + hgt}Z`;
    }
    // Stacked columns, one per day; series: [{ key, name, color }]. totals: the tooltip also gives the day's
    // emails checked (first) and moved back (last), when the rows have them (Today's trend).
    // back: a column drawn behind the stack, on the same axis (the emails checked, 0.5.45), unless zoom (the
    // axis fits the stack alone; the back column isn't drawn, never cut). One axis always.
    function stackedColumns(rows, series, { label = 'day', totals = false, back = null, zoom = false } = {}) {
        const W = chartWidth(), H = 230, L = 38, B = 24, T = 10, R = 8;
        const pw = W - L - R, ph = H - B - T;
        const stackMax = Math.max(1, ...rows.map(r => series.reduce((a, se) => a + (r[se.key] || 0), 0)));
        const showBack = !!back && !zoom;
        const ax = niceAxis(showBack ? Math.max(stackMax, ...rows.map(r => r[back.key] || 0)) : stackMax), max = ax.max;
        const band = pw / rows.length, bw = Math.max(3, Math.min(24, band * 0.62));
        const backW = Math.max(bw + 4, Math.min(band - 2, bw + 12));
        const y = (v) => T + ph - (v / max) * ph;
        const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `Emails per ${label}${showBack ? ', checked and moved' : ''}, by reason` });
        for (let i = 0; i <= ax.n; i++) {
            const v = ax.step * i, yy = y(v);
            svg.append(s('line', { class: i === 0 ? 'baseline' : 'gridline', x1: L, x2: W - R, y1: yy, y2: yy }));
            svg.append(s('text', { x: L - 6, y: yy + 3.5, 'text-anchor': 'end' }, compact(v)));
        }
        const every = Math.max(1, Math.ceil(rows.length / Math.max(3, Math.floor(pw / 90))));
        // what each column holds: moved, would move, or both (the tooltip and the table say which)
        const split = (r, se) => {
            if (!se.trig) return num(r[se.key] || 0);
            const m = r[se.trig] || 0, w = r[`wm:${se.trig}`] || 0;
            return m && w ? `${num(m)} moved, ${num(w)} would move` : w ? `${num(w)} would move` : m ? `${num(m)} moved` : '0';
        };
        rows.forEach((r, i) => {
            const x = L + i * band + (band - bw) / 2;
            let acc = 0;
            const segs = series.filter(se => (r[se.key] || 0) > 0);
            const checked = (totals || back) && typeof r.scanned === 'number' ? [{ name: 'Emails checked', value: num(r.scanned), color: back ? css(back.color) : undefined }] : [];
            const moved = totals && typeof r.released === 'number' ? [{ name: 'Moved back', value: num(r.released) }] : [];
            const g = s('g', { class: 'bar', tabindex: 0, role: 'img',
                'aria-label': `${dayLabel(r.day)}: ${[...checked, ...series.map(se => ({ name: se.name, value: split(r, se) })), ...moved].map(x => `${x.name} ${x.value}`).join(', ')}` });
            if (showBack && (r[back.key] || 0) > 0) {
                const yb = y(r[back.key]);
                g.append(s('path', { class: 'back-col', d: colPath(L + i * band + (band - backW) / 2, yb, backW, y(0) - yb, true), fill: css(back.color) }));
            }
            segs.forEach((se, j) => {
                const v = r[se.key];
                const y0 = y(acc), y1 = y(acc + v);
                const top = j === segs.length - 1;
                const hgt = Math.max(0, y0 - y1 - (j > 0 ? 2 : 0));           // 2px surface gap between segments
                if (hgt > 0) g.append(s('path', { d: colPath(x, y1, bw, Math.max(hgt, showBack ? 1.5 : 0), top), fill: css(se.color) }));
                acc += v;
            });
            g.append(s('rect', { class: 'hit', x: L + i * band, y: T, width: band, height: ph }));
            const rowsTip = [...checked, ...series.map(se => ({ name: se.name, value: split(r, se), color: css(se.color) })), ...moved];
            g.addEventListener('pointermove', (e) => showTip(e, dayLabel(r.day), rowsTip));
            g.addEventListener('focus', (e) => showTip(e, dayLabel(r.day), rowsTip));
            g.addEventListener('pointerleave', hideTip); g.addEventListener('blur', hideTip);
            svg.append(g);
            if (i % every === 0) svg.append(s('text', { x: L + i * band + band / 2, y: H - 6, 'text-anchor': 'middle' }, dayLabel(r.day)));
        });
        return svg;
    }
    function legend(series) {
        return h('div', { class: 'legend' }, series.map(se => { const i = h('i'); i.style.background = `var(${se.color})`; return h('span', {}, i, se.name); }));
    }
    function hbars(items, fmt = num) {
        const max = Math.max(1, ...items.map(i => i.value));
        return h('div', { class: 'hbars' }, items.map(i => {
            const fill = h('div', { class: 'fill' });
            fill.style.width = `${(100 * i.value) / max}%`;
            return h('div', { class: 'hbar' }, h('div', { class: 'name', text: i.name }), h('div', { class: 'track' }, fill), h('div', { class: 'num', text: fmt(i.value) }));
        }));
    }
    function histogram(buckets, threshold) {
        const W = chartWidth(), H = 220, L = 38, B = 26, T = 16, R = 8, pw = W - L - R, ph = H - B - T;
        const ax = niceAxis(Math.max(1, ...buckets.map(b => b.count))), max = ax.max;
        const band = pw / buckets.length, bw = Math.min(24, band * 0.6);
        const y = (v) => T + ph - (v / max) * ph;
        const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Recorded emails by AI score' });
        for (let i = 0; i <= ax.n; i++) { const v = ax.step * i; svg.append(s('line', { class: i ? 'gridline' : 'baseline', x1: L, x2: W - R, y1: y(v), y2: y(v) })); svg.append(s('text', { x: L - 6, y: y(v) + 3.5, 'text-anchor': 'end' }, compact(v))); }
        buckets.forEach((b, i) => {
            const x = L + i * band + (band - bw) / 2;
            const g = s('g', { class: 'bar', tabindex: 0, role: 'img', 'aria-label': `AI ${b.from}–${b.to}%: ${b.count} emails, ${b.released} moved back` });
            if (b.count) g.append(s('path', { d: colPath(x, y(b.count), bw, y(0) - y(b.count), true), fill: css('--s1') }));
            g.append(s('rect', { class: 'hit', x: L + i * band, y: T, width: band, height: ph }));
            const rows = [{ name: 'Emails', value: num(b.count) }, { name: 'Moved back (false alarm)', value: num(b.released) }];
            g.addEventListener('pointermove', (e) => showTip(e, `AI score ${b.from}–${b.to}%`, rows)); g.addEventListener('focus', (e) => showTip(e, `AI score ${b.from}–${b.to}%`, rows));
            g.addEventListener('pointerleave', hideTip); g.addEventListener('blur', hideTip);
            svg.append(g);
            if (b.count && b.from >= 80) svg.append(s('text', { x: x + bw / 2, y: y(b.count) - 5, 'text-anchor': 'middle' }, num(b.count)));
            if (pw > 500 || i % 2 === 0) svg.append(s('text', { x: L + i * band + band / 2, y: H - 8, 'text-anchor': 'middle' }, `${b.from}%`));
        });
        const tx = L + threshold * pw;
        svg.append(s('line', { class: 'thresh', x1: tx, x2: tx, y1: T - 6, y2: T + ph }));
        svg.append(s('text', { class: 'thresh-label', x: tx - 6, y: T - 2, 'text-anchor': 'end' }, `Moves at ${Math.round(threshold * 100)}%`));
        return svg;
    }
    // (0.6.39) Every table sorts the same way: click a column's heading (again for the other way). A column may give
    // its own value to sort by (c.sort(r): a date's time, a number); otherwise numbers sort as numbers, text as text.
    function sortable(table) {
        let col = -1, dir = 1;
        const key = (td) => { if (!td) return ''; const v = td.dataset.sort !== undefined ? td.dataset.sort : td.textContent.trim().toLowerCase().replace(/[%,]/g, ''); return v !== '' && !isNaN(Number(v)) ? Number(v) : v; };
        table.querySelectorAll('thead th').forEach((th, i) => {
            if (!th.textContent.trim()) return;
            th.setAttribute('aria-sort', 'none'); th.tabIndex = 0;
            const go = () => {
                dir = col === i ? -dir : 1; col = i;
                const tb = table.querySelector('tbody');
                [...tb.children].sort((a, b) => { const x = key(a.children[i]), y = key(b.children[i]); return dir * (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))); }).forEach(r => tb.append(r));
                table.querySelectorAll('thead th').forEach((t, j) => { if (t.hasAttribute('aria-sort')) t.setAttribute('aria-sort', j === i ? (dir > 0 ? 'ascending' : 'descending') : 'none'); });
            };
            th.addEventListener('click', go);
            th.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
        });
        return table;
    }
    const cell = (c, r, cls) => h('td', { class: cls, 'data-sort': c.sort ? String(c.sort(r)) : null, 'data-label': c.name || null }, c.get(r));
    // rowClass: a row's class (or ''), for a row that needs attention.
    function dataTable(cols, rows, rowClass = null) {
        return h('div', { class: 'table-wrap' }, sortable(h('table', {},
            h('thead', {}, h('tr', {}, cols.map(c => h('th', { class: c.num ? 'num' : '', text: c.name })))),
            h('tbody', {}, rows.map(r => h('tr', { class: (rowClass && rowClass(r)) || '' }, cols.map(c => cell(c, r, c.num ? 'num' : ''))))))));
    }
    // The red alert icon, beside something that needs an admin (a phishing list that missed its download).
    const alertIcon = (label) => h('span', { class: 'alert-icon', role: 'img', 'aria-label': label, title: label, text: '!' });
    // A service's state beside its page's title (0.5.40): on and working (a green check), on but not working
    // (red), or off (grey). state: 'on' | 'bad' | 'off'.
    function serviceTitle(title, state, text) {
        const icon = { on: '✓', bad: '!', off: '–', info: '✓' }[state] || '–';   // info (0.6.39): on, but not a protection (no green)
        return h('div', { class: 'title-row' }, h('h1', { text: title }),
            // (0.6.212) The chip holds only its word, coloured; what it means follows in plain text, as on a folded row.
            h('span', { class: 'title-state', role: 'status' }, h('span', { class: `svc-badge ${state}` }, h('span', { class: 'svc-icon', 'aria-hidden': 'true', text: icon }),
                h('b', { text: STATE_WORD[state] || 'Off' })), text ? h('span', { class: 'title-phrase', text: ` ${text}` }) : ''));
    }
    // (0.6.211) One status word everywhere: the chip of a page, of a row, of a feed.
    const STATE_WORD = { on: 'On', info: 'On', bad: 'Not working', off: 'Off' };
    // (0.6.211) A service page's phrase after its chip's word (On, Not working, Off): only when not working, where to look.
    const SERVICE_WORDS = { on: '', bad: 'see Status below', off: '' };
    // (0.6.208) Each threat feed's state from /api/settings, for its page and for its row on Settings → Threat feeds.
    function safeBrowsingState(d) {
        const sb = d.safeBrowsing || {}, hl = sb.health;
        return !sb.on ? 'off' : sb.on && (!sb.working || (hl && !hl.ok)) ? 'bad' : 'on';
    }
    function optionalState(d, id) {
        const def = OPTIONAL[id], o = (d.optional || {})[id] || {}, hl = o.health;
        const bad = o.on && (!o.saved || (hl && !hl.ok)) && !(def.always && !o.saved);
        const listBad = (id === 'abusech' || id === 'lumu') && (o.lists || []).some(l => !l.off && l.missed);
        return def.always && !o.saved ? (o.fcc && o.fcc.at ? 'on' : 'off') : !o.on ? 'off' : bad || listBad ? 'bad' : 'on';
    }
    // (0.6.208) The same state as a small chip at the start of a feed's row (short words; the full words for screen readers).
    function serviceChip(state) {
        const icon = { on: '✓', info: '✓', bad: '!', off: '–' }[state] || '–';
        // (0.6.211) The same words as a page's own chip (STATE_WORD), read out first: "On: Spamhaus".
        return h('span', { class: `svc-badge svc-chip ${state}` },
            h('span', { class: 'svc-icon', 'aria-hidden': 'true', text: icon }),
            h('span', { text: STATE_WORD[state] || 'Off' }), h('span', { class: 'sr-only', text: ':' }));
    }
    // Phishing found after it was delivered (0.5.35), on Messages until an admin marks it seen (Today lists it
    // under Needs attention since 0.6.0).
    function recheckBanner(rc) {
        if (!rc) return null;
        const one = rc.emails === 1;
        return h('div', { class: 'alert critical recheck-alert', role: 'alert' }, alertIcon('Alert'),
            h('div', { class: 'grow' }, h('b', { text: `${one ? 'An email' : `${num(rc.emails)} emails`} already delivered ${one ? 'was' : 'were'} found to be phishing on a re-check.` }),
                ` ${num(rc.people)} ${rc.people === 1 ? 'person' : 'people'} got ${one ? 'it' : 'them'}: ${num(rc.moved)} moved to Spam since, ${num(rc.opened)} opened before that`,
                rc.clicked ? h('b', { text: `, ${num(rc.clicked)} with a link clicked` }) : null, '. The admins were sent an alert. ',
                h('a', { href: '#/rechecked', text: 'Who got them, and what they did: Mail → Found later' }), '.'));
    }
    // (0.6.39) A search box over the table that follows it in the same card: hides the rows without the words.
    function searchRows(what) {
        const input = h('input', { type: 'search', class: 'list-search', placeholder: `Search ${what}`, 'aria-label': `Search ${what}`, autocomplete: 'off', spellcheck: 'false' });
        const count = h('span', { class: 'small muted list-count', 'aria-live': 'polite' });
        input.addEventListener('input', () => {
            const q = input.value.trim().toLowerCase(), card = input.closest('section') || document;
            let shown = 0, total = 0;
            for (const r of card.querySelectorAll('table tbody tr')) { total++; const ok = !q || r.textContent.toLowerCase().includes(q); r.hidden = !ok; if (ok) shown++; }
            count.textContent = q ? `${num(shown)} of ${num(total)} match` : '';
        });
        return h('div', { class: 'list-tools' }, input, count);
    }
    // (0.6.203) Two layers on every page: the plain one for everyone, and the technical detail (scores, thresholds, timings,
    // settings.env names, IDs) for those who want it. "Show technical details" in the top bar, off by default and kept in this
    // browser, opens every techFold and shows every tech() part. Nothing is removed: with it off, the detail is one click away.
    let detailsOn = false;
    try { detailsOn = localStorage.getItem('spruce.details') === 'on'; } catch (e) { /* not kept */ }
    function showDetails() {
        document.body.classList.toggle('details-on', detailsOn);
        const b = $('#detailsToggle'); if (b) b.setAttribute('aria-checked', String(detailsOn));
        for (const d of document.querySelectorAll('details.tech-fold')) d.open = detailsOn;
    }
    // A folded part: its summary always shows; open when technical details are on.
    const techFold = (summary, ...kids) => { const d = h('details', { class: 'tech-fold' }, h('summary', {}, summary), ...kids); d.open = detailsOn; return d; };
    // A part shown only with technical details on (a span inside a sentence, a div otherwise).
    const tech = (...kids) => h('div', { class: 'tech-only' }, ...kids);
    const techSpan = (...kids) => h('span', { class: 'tech-only' }, ...kids);
    // (0.6.203) The period (7, 30 or 90 days, within how long records are kept): from the top bar, or from a page's own buttons.
    function setDays(n) {
        days = Number(n);
        try { localStorage.setItem('spruce.days', String(days)); } catch (e) { /* not kept */ }
        for (const b of document.querySelectorAll('.range')) b.setAttribute('aria-pressed', String(Number(b.dataset.days) === days));
        pendingAt = 0; pendingSeen = false; refreshPending(); render();   // (0.6.50) the count follows the period
    }
    // A page's own period buttons (Today's chart): the same choices as the top bar's.
    function periodButtons() {
        const offered = [...document.querySelectorAll('.top .range')].filter(b => !b.hidden).map(b => Number(b.dataset.days));
        return h('div', { class: 'period', role: 'group', 'aria-label': 'Period' }, (offered.length ? offered : [7, 30, 90]).map(n =>
            h('button', { type: 'button', class: 'range-in', 'aria-pressed': String(n === days), onclick: () => setDays(n) }, `${n} days`)));
    }
    // (0.6.39) A page's long introduction: its first sentence, and the rest folded under "How this works".
    const foldedIntros = new Set();
    function foldIntro(root) {
        const p = [...root.querySelectorAll(':scope > p.sub, :scope .side-page > p.sub')][0];
        if (!p || p.children.length || p.textContent.length < 220) return;
        const text = p.textContent, cut = text.search(/\. [A-Z]/);
        if (cut < 40 || cut > 200) return;
        const key = currentHash().split('?')[0];
        const more = h('details', { class: 'intro-more' }, h('summary', { text: 'How this works' }), h('p', { class: 'sub', text: text.slice(cut + 2) }));
        if (foldedIntros.has(key)) more.open = true;
        more.addEventListener('toggle', () => { if (more.open) foldedIntros.add(key); else foldedIntros.delete(key); });
        p.textContent = text.slice(0, cut + 1);
        p.after(more);
    }
    // A table whose rows open something (mouse or keyboard).
    function clickTable(cols, rows, open, empty = 'Nothing in this period.', rowClass = null) {
        if (!rows.length) return h('div', { class: 'empty', text: empty });
        return h('div', { class: 'table-wrap row-cards' }, sortable(h('table', {},
            h('thead', {}, h('tr', {}, cols.map(c => h('th', { class: c.num ? 'num' : '', text: c.name })), h('th', { class: 'opens', 'aria-label': 'Opens' }))),
            h('tbody', {}, rows.map(r => h('tr', { class: `clickable ${(rowClass && rowClass(r)) || ''}`.trim(), tabindex: 0, onclick: () => open(r), onkeydown: (e) => { if (e.key === 'Enter') open(r); } },
                cols.map(c => cell(c, r, `${c.num ? 'num' : ''} ${c.cls || ''}`.trim())), h('td', { class: 'opens', 'aria-hidden': 'true', text: '›' })))))));
    }
    // Where the page is: the address bar's #/route, or, in the clickable mockup (which runs inside a frame
    // that keeps the address bar to itself), a route kept in the page with its own Back stack.
    const MEMORY = !!window.SPRUCE_MEMORY_ROUTER;
    let memRoute = '#/overview';
    const memStack = [];
    const currentHash = () => (MEMORY ? memRoute : location.hash);
    const go = (hash) => {
        if (!MEMORY) { location.hash = hash; return; }
        memStack.push(memRoute); memRoute = hash; render(); window.scrollTo(0, 0);
    };
    const back = () => { if (!MEMORY) { history.back(); return; } memRoute = memStack.pop() || '#/overview'; render(); };
    const q = (o) => Object.entries(o).filter(([, v]) => v).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');

    // --- Views -----------------------------------------------------------------------------------
    // The daily chart's columns (0.5.45): by what triggered the move, moved or (monitor mode, or held by a
    // brake) would be moved; the emails checked behind them, on the same scale.
    const TREND_SERIES = [
        { key: 'by:rules+ai', trig: 'rules+ai', name: 'Rules + AI', color: '--s1' },
        { key: 'by:ai', trig: 'ai', name: 'AI score only', color: '--s2' },
        { key: 'by:rules', trig: 'rules', name: 'Rules only', color: '--s3' },
        { key: 'by:admin', trig: 'admin', name: 'Copies of a campaign an admin marked Phishing', color: '--s4' },
        { key: 'by:spam', trig: 'spam', name: 'Spam (padded list mail)', color: '--s5' }
    ];
    const CHECKED_SERIES = { key: 'scanned', name: 'Emails checked', color: '--total' };

    async function overview() {
        const d = await api(`/api/overview?days=${days}`);
        showMode(d.mode);
        const sm = d.summary;
        const out = [];
        // (0.6.0) What needs an admin, as one list (it was a banner each): the brake, paused campaigns, a phishing list
        // that missed its download, phishing found after delivery, new look-alikes of your domain, and the review queue.
        const need = [];
        // (0.6.203) Each: a plain title, one short line, at most one action; what more there is to say (more) with technical details.
        const item = (tone, title, body, actions, more) => need.push({ tone, title, body, actions, more });
        const readyP = isModerator() || d.mode === 'enforce' ? null : api(`/api/readiness?days=${days}`).then(x => x.readiness).catch(() => null);
        const link = (href, text) => h('a', { class: 'btn', href, text });
        // A brake that is on (the domain-wide one; (0.6.63) spam's own, which stops only spam), with its two Resume buttons.
        const brakeItem = (b, spam) => {
            const held = b.held || 0, what = spam ? 'Moving spam' : 'Moving', mail = spam ? 'spam emails' : 'emails';
            const resume = (moveHeld) => postButton('/api/resume', () => ({ moveHeld, spam }), (o) => (moveHeld && o.held && !o.held.monitor ? `${what} resumed: ${num(o.held.moved)} moved to Spam${o.held.left ? `; ${num(o.held.left)} to go, press again` : ''}.` : `${what} resumed.`),
                moveHeld ? `Resume ${what.toLowerCase()}, and move the ${num(held)} ${mail} the brake left in the Inbox to Spam now?` : `Resume ${what.toLowerCase()}, and leave those emails in the Inbox?`);
            // (0.6.222) A brake that tripped before an admin turned it off: moving goes on, and its held emails can still be moved.
            const offNow = !spam && !!d.brakeOff;
            item(spam ? 'warning' : offNow ? 'warning' : 'critical', spam ? 'Moving spam is paused (spam brake).' : offNow ? 'The brake was on when it was turned off.' : 'Moving is paused (brake).',
                offNow ? `Moving goes on (the brake is off). ${num(held)} ${mail} it left in the Inbox are still there. ${isModerator() ? 'An administrator decides what happens to them.' : 'Choose what happens to them.'}`
                    : `${num(held)} ${mail} were left in the Inbox since. ${isModerator() ? 'An administrator resumes it.' : 'Resume, and choose what happens to them.'}`,
                isModerator() ? null : [h('button', { class: 'btn primary', type: 'button', onclick: resume(true) }, `Resume, and move those ${num(held)} to Spam`), h('button', { class: 'btn', type: 'button', onclick: resume(false) }, 'Resume, and leave them in the Inbox')],
                spam ? `${num(b.moves)} emails were moved as spam within an hour (spam's own limit is ${num(b.limit || b.moves)}). Phishing is still moved as usual.`
                    : `${num(b.moves)} emails were moved within an hour (the limit is ${num(b.limit || b.moves)}). Emails that would have been moved since were left in the Inbox, like any other email.`);
        };
        if (d.brake) brakeItem(d.brake, false);
        if (d.spamBrake) brakeItem(d.spamBrake, true);
        if (d.heldCampaigns && d.heldCampaigns.length) item('warning', `${d.heldCampaigns.length === 1 ? 'A campaign waits' : `${num(d.heldCampaigns.length)} campaigns wait`} for your decision.`,
            ['Open one: confirm it as phishing, or dismiss it as a false alarm.',
                h('ul', { class: 'held-list' }, d.heldCampaigns.slice(0, 5).map(c => h('li', {}, h('a', { href: `#/messages?${q({ campaign: c.campaign })}`, text: c.label }), ` (${num(c.held)} left in the Inbox)`)))], null,
            'Many copies were moved on evidence nothing outside the email confirms, so its other copies are left in the Inbox, like any email not moved. Confirming moves every copy to Spam; dismissing moves the moved ones back to the Inbox.');
        // A phishing list that missed its download (0.5.22): until it downloads again; the details on About.
        if (d.missedLists && d.missedLists.length) {
            const ml = d.missedLists, one = ml.length === 1;
            item('critical', `${one ? 'A phishing list' : `${num(ml.length)} phishing lists`} didn't download: ${ml.map(l => l.name).join(', ')}.`,
                `The service still works, with ${one ? 'its' : 'their'} last copy.`, isModerator() ? null : link('#/about?show=lists', 'Details'),
                `${one ? 'It is' : 'They are'} tried again every 3 hours; the admins were sent an alert.`);
        }
        if (d.rechecked) {
            const rc = d.rechecked, one = rc.emails === 1;
            item('critical', `${one ? 'A delivered email' : `${num(rc.emails)} delivered emails`} turned out to be phishing.`,
                [`${num(rc.people)} ${rc.people === 1 ? 'person' : 'people'} got ${one ? 'it' : 'them'}.`, rc.clicked ? [' ', h('b', { text: `${num(rc.clicked)} ${rc.clicked === 1 ? 'person' : 'people'} clicked a link.` })] : null],
                h('a', { class: 'btn primary', href: '#/rechecked', text: 'See who got them' }),
                `Found on a re-check: ${num(rc.moved)} moved to Spam since, ${num(rc.opened)} opened before that. The admins were sent an alert.`);
        }
        // New look-alikes of your domain, until an admin marks them (0.5.36).
        if (d.lookalikes && d.lookalikes.length) {
            const one = d.lookalikes.length === 1, names = `${d.lookalikes.slice(0, 5).join(', ')}${d.lookalikes.length > 5 ? '…' : ''}`;
            item('critical', one ? 'A fake copy of your domain was registered.' : `${num(d.lookalikes.length)} fake copies of your domain were registered.`,
                `${names} ${one ? 'looks' : 'look'} like yours.`, isModerator() ? null : link('#/lookalikes', 'Look at it'),
                'Mail from them counts as a strong sign of phishing. The admins were sent an alert. If one is the district\'s own, mark it so there.');
        }
        // (0.6.30) Allow-list domains the 30-day check flagged, until an admin answers.
        if (d.allowReview && d.allowReview.length) {
            const ar = d.allowReview, sus = ar.filter(x => x.suspended).length, one = ar.length === 1;
            item(sus ? 'critical' : 'warning', one ? `${ar[0].domain} on your Sender lists changed.` : `${num(ar.length)} domains on your Sender lists changed.`,
                `Check ${one ? 'it is' : 'they are'} still safe to trust.${sus ? ` ${num(sus)} ${sus === 1 ? 'is' : 'are'} suspended until you answer.` : ''}`,
                isModerator() ? null : link('#/allowlist', 'Check them'),
                `The 30-day check found a change in ${one ? 'its' : 'their'} registration or reputation: ${one ? 'it' : 'each'} may have lapsed and been registered by someone else, or been sold. The admins were emailed.`);
        }
        // (0.6.206) DMARC exceptions a moderator made, until an admin keeps or removes each (Sender lists).
        if (!isModerator() && d.dmarcToCheck && d.dmarcToCheck.length) {
            const dx = d.dmarcToCheck, one = dx.length === 1, x = dx[0];
            item('warning', one ? `A moderator made a DMARC exception for ${x.address}.` : `Moderators made ${num(dx.length)} DMARC exceptions.`,
                one ? `${x.by}, ${when(x.at)}${x.subject ? `, from the email "${x.subject}"` : ''}. Keep it, or remove it.` : `${dx.map(e => e.address).join(', ')}. Keep or remove each.`,
                one ? [h('button', { class: 'btn primary', type: 'button', onclick: postButton('/api/dmarc-exceptions', () => ({ address: x.address, keep: true }), () => `Kept: the DMARC exception for ${x.address}.`) }, 'Keep it'), link('#/allowlist?show=dmarc', 'Look at it')]
                    : link('#/allowlist?show=dmarc', 'Look at them'),
                'Its mail that fails Gmail\'s DMARC check but carries the proof that email carried counts as verified; every other check still runs. Activity → What admins did notes who made it, when, and from which email.');
        }
        if (unreviewed) item('info', `${num(unreviewed)} ${unreviewed === 1 ? 'email waits' : 'emails wait'} for your answer.`, 'Each answer teaches the service what a false alarm looks like.',
            h('a', { class: 'btn primary', href: '#/review', text: 'Start reviewing' }), 'Copies of one email count once and are answered together. The answers measure false alarms before enforce mode, and go into retraining.');
        const hour = new Date().getHours(), n = need.length;
        out.push(h('header', { class: 'hello' },
            h('div', { class: 'hello-date', text: new Date().toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric' }) }),
            h('h1', { text: `${hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening'}. ${n ? `${num(n)} thing${n === 1 ? ' needs' : 's need'} you.` : 'All clear.'}` }),
            h('p', { class: 'sub', text: d.mode === 'enforce' ? 'Your mail is being checked, and mail the policy flags is moved to Spam.' : 'Your mail is being checked. In monitor mode nothing is moved yet, only recorded.' })));
        if (n) out.push(h('section', { class: 'card attention', 'aria-labelledby': 'needs-title' }, h('h2', { id: 'needs-title', text: 'Needs you' }),
            need.map(x => h('div', { class: `need ${x.tone}`, role: x.tone === 'critical' ? 'alert' : null },
                h('span', { class: 'need-icon', 'aria-hidden': 'true', text: x.tone === 'info' ? num(unreviewed) : '!' }),
                h('div', { class: 'need-text' }, h('b', { text: x.title }), h('div', { class: 'need-body' }, x.body), x.more ? tech(h('div', { class: 'need-more small muted' }, x.more)) : null),
                x.actions ? h('div', { class: 'need-actions' }, x.actions) : null))));
        else out.push(h('div', { class: 'alert good', role: 'status' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '✓' }),
            h('div', { class: 'grow' }, h('b', { text: 'Nothing needs you right now.' }), ' No paused moving, no list behind, nothing found after delivery, and every email has an answer.')));
        // The four numbers, in words people use; the breakdowns with technical details.
        const movedBack = `${num(sm.released)} moved back (${pct(sm.releaseRate, 1)}): ${num(sm.released - (sm.userReleased || 0))} by admins, ${num(sm.userReleased || 0)} by their readers`;
        const wb = sm.wouldMoveBy || {};
        const rd = readyP ? await readyP : null;
        const okChecks = rd ? rd.checks.filter(c => c.ok).length : 0;
        const ready = rd ? h('a', { class: 'card kpi kpi-link', href: '#/readiness' }, h('div', { class: 'label', text: 'Ready for Enforce?' }),
            h('div', { class: 'value', text: `${num(okChecks)} of ${num(rd.checks.length)}` }),
            h('progress', { class: 'kpi-bar', max: String(rd.checks.length), value: String(okChecks), 'aria-label': `${num(okChecks)} of ${num(rd.checks.length)} checks pass` }),
            h('div', { class: 'note', text: rd.ready ? 'Every check passes.' : 'checks pass' })) : kpi('Campaigns', num(sm.campaigns), 'the same email to many people');
        out.push(h('div', { class: 'grid kpis' },
            kpi('Emails checked', compact(sm.scanned), `last ${days} days`),
            d.mode === 'enforce' ? kpi('Moved to Spam', num(sm.moved), `last ${days} days`) : kpi('Would be moved', num(sm.wouldMove), 'to Spam, if enforce mode were on'),
            kpi('People affected', num(sm.usersAffected), 'got a flagged email'),
            ready),
            tech(h('div', { class: 'kpi-strip' },
                d.mode === 'enforce' ? h('span', {}, movedBack) : h('span', {}, `Would be moved: ${num(wb['rules+ai'] || 0)} by rules + AI, ${num(wb.ai || 0)} by the AI score alone, ${num(wb.rules || 0)} by the rules alone${wb.spam ? `, ${num(wb.spam)} as spam` : ''}`),
                h('span', {}, h('b', { text: num(d.mode === 'enforce' ? sm.wouldMove : sm.moved) }), ` ${d.mode === 'enforce' ? 'recorded, not moved (monitor phase or brake)' : 'moved'}${d.mode !== 'enforce' && sm.moved ? ` · ${movedBack}` : ''}`),
                h('span', {}, h('b', { text: num(sm.flagged) }), ' suspicious only, below the move rules'),
                h('span', {}, h('b', { text: num(sm.campaigns) }), ' campaigns (same sender and subject)'),
                // (0.6.158) Adult content and sextortion, counted apart (they are also in the counts above).
                sm.adult ? h('a', { href: '#/messages?action=adult', title: 'Adult content and sextortion: moved from outside, left for review from inside' }, h('b', { text: num(sm.adult) }), ' adult content') : null)));
        // Trend (0.5.45): the emails checked behind, on the same scale; Zoom in fits the axis to the moved ones.
        let zoom = false;
        try { zoom = localStorage.getItem('spruce.trendZoom') === 'on'; } catch (e) { /* not kept */ }
        let asTable = false;
        const chartBox = h('div', { class: 'chart' });
        const draw = () => {
            chartBox.textContent = '';
            chartBox.append(asTable ? dataTable([{ name: 'Day', get: r => dayLabel(r.day) }, { name: 'Checked', num: true, get: r => num(r.scanned) },
                ...TREND_SERIES.flatMap(se => [{ name: `${se.name}: moved`, num: true, get: r => num(r[se.trig] || 0) }, { name: `${se.name}: would move`, num: true, get: r => num(r[`wm:${se.trig}`] || 0) }]),
                { name: 'Moved back', num: true, get: r => num(r.released) }], d.trend.slice().reverse())
                : stackedColumns(d.trend, TREND_SERIES, { totals: true, back: CHECKED_SERIES, zoom }));
        };
        draw();
        const toggle = h('button', { class: 'linkbtn', type: 'button', text: 'Show as table' });
        const zoomBtn = h('button', { class: 'linkbtn', type: 'button', 'aria-pressed': String(zoom), text: zoom ? 'Show emails checked' : 'Zoom in to the moved ones' });
        toggle.addEventListener('click', () => { asTable = !asTable; toggle.textContent = asTable ? 'Show as chart' : 'Show as table'; zoomBtn.hidden = asTable; draw(); });
        zoomBtn.addEventListener('click', () => {
            zoom = !zoom; zoomBtn.setAttribute('aria-pressed', String(zoom)); zoomBtn.textContent = zoom ? 'Show emails checked' : 'Zoom in to the moved ones';
            try { localStorage.setItem('spruce.trendZoom', zoom ? 'on' : 'off'); } catch (e) { /* not kept */ }
            draw();
        });
        // How much each trigger adds (moved or would move), in words.
        const bt = sm.byTrigger || {}, totalBy = (bt['rules+ai'] || 0) + (bt.ai || 0) + (bt.rules || 0) + (bt.spam || 0);
        const share = (x) => (totalBy ? ` (${pct(x / totalBy)})` : '');
        const triggerNote = totalBy ? h('p', { class: 'small muted trigger-note', text: `In these ${days} days, of ${num(totalBy)} emails moved or that would be moved: ${num(bt['rules+ai'] || 0)} by the rules and the AI together${share(bt['rules+ai'] || 0)}, ${num(bt.ai || 0)} by the AI score alone${share(bt.ai || 0)} (the AI score alone moves an email at ${pct(d.aiThreshold || 0.9)}), and ${num(bt.rules || 0)} by the rules alone${share(bt.rules || 0)}${bt.spam ? `; ${num(bt.spam)} were spam (list or marketing mail padded with hidden text, nothing else suspicious)${share(bt.spam)}` : ''}.` }) : null;
        out.push(h('div', { class: 'grid two' },
            h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('div', {}, h('h2', { text: `Last ${days} days` }),
                h('div', { class: 'sub', text: `Emails checked, and those ${d.mode === 'enforce' ? 'moved' : 'that would be moved'} to Spam. Hover a day for its numbers.` })),
                periodButtons()), h('div', { class: 'chart-actions' }, zoomBtn, toggle), legend([CHECKED_SERIES, ...TREND_SERIES]), chartBox,
                tech(h('p', { class: 'small muted', text: `Behind: every email checked. In front: the emails moved${d.mode === 'enforce' ? '' : ', or in monitor mode that would be moved,'} by what triggered it. On one scale the moved ones are a small share: zoom in to see them.` }), triggerNote)),
            h('section', { class: 'card' }, h('h2', { text: 'Why mail was flagged' }), h('div', { class: 'sub', text: 'The signs found most in moved and would-move emails.' }),
                d.topReasons.length ? hbars(d.topReasons.map(r => ({ name: r.reason, value: r.count }))) : h('div', { class: 'empty', text: 'Nothing flagged in this period.' }))));
        out.push(h('div', { class: 'grid two' },
            h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('div', {}, h('h2', { text: 'Largest campaigns' }), h('div', { class: 'sub', text: 'The same email sent to many people.' })), h('a', { href: '#/campaigns', text: 'All campaigns' })),
                campaignTable(d.campaigns, true, d.mode)),
            h('section', { class: 'card' }, h('h2', { text: 'Recent activity' }), h('div', { class: 'sub', text: 'Alerts, emails moved back, and changes, last 7 days.' }),
                d.alerts.length ? h('ul', { class: 'events' }, d.alerts.map(a => h('li', {}, h('time', { text: when(a.at) }), a.text))) : h('div', { class: 'empty', text: 'Nothing new.' }))));
        // (0.6.70) Re-checking delivered mail: one line; the whole card (runs, timings, errors) folded, open with technical details.
        const rc = recheckCard(d.recheck, d.mode);
        if (rc) out.push(techFold(recheckLine(d.recheck), rc));
        return out;
    }
    // (0.6.70) Today's "Re-checking delivered mail" card (GET /api/overview recheck; pipeline.js recheckStatus): shown while
    // emails wait to be checked again, and for a day after the last batch finished.
    const RECHECK_WHY = { update: 'an update changed how email is checked', lists: 'the phishing lists added sites or senders', lookalike: 'look-alike domains of yours',
        later: 'suspicious emails an hour and a day old' };
    // (0.6.203) The re-check in one line, for the fold's summary.
    function recheckLine(r) {
        const p = r.progress, running = r.queued > 0 || (p && !p.endedAt), cur = p && !p.endedAt ? p : null;
        if (!running) return `Last re-check of delivered mail: finished ${when(p.endedAt)}, ${num(p.checked)} emails.`;
        const done = cur ? cur.checked : 0, total = done + r.queued, perHour = cur ? (cur.perHour || (cur.lastRun ? cur.lastRun.checked : 0)) : 0;
        const hoursLeft = perHour ? Math.ceil(r.queued / perHour) : 0;
        return `Re-checking delivered mail: ${pct(total ? Math.min(1, done / total) : 1)} done${!hoursLeft ? '' : hoursLeft <= 1 ? ', the rest within the hour' : hoursLeft < 48 ? `, about ${num(hoursLeft)} hours left` : `, about ${num(Math.round(hoursLeft / 24))} days left`}.`;
    }
    function recheckCard(r, mode) {
        if (!r || !r.on) return null;
        const p = r.progress, now = Date.now();
        const running = r.queued > 0 || (p && !p.endedAt);
        if (!running && !(p && p.endedAt && now - p.endedAt < 24 * 3600 * 1000)) return null;
        // (0.6.100) Stopped by an admin (Today's "Stop the re-check after the update"): the card goes; Recent activity says who
        // stopped it and how many emails weren't checked, and Mail → Found later still lists what was found.
        if (!running && p.stoppedBy) return null;
        const cur = p && !p.endedAt ? p : null;      // the batch under way (a new one hasn't run yet: nothing checked)
        const done = running ? (cur ? cur.checked : 0) : p.checked, total = done + (running ? r.queued : 0);
        const share = total ? Math.min(1, done / total) : 1;
        const found = (x) => {
            const bits = [];
            if (x.moved) bits.push(`${num(x.moved)} moved to Spam`);
            if (x.wouldMove) bits.push(`${num(x.wouldMove)} ${mode === 'enforce' ? 'left in the Inbox by a brake' : 'would be moved'}`);
            if (x.suspicious) bits.push(`${num(x.suspicious)} suspicious`);
            return bits.length ? `Found: ${bits.join(', ')}.` : 'Nothing new found so far.';
        };
        const why = Object.entries(r.bySource || {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${num(n)} because ${k === 'update' && r.sweep ? `version ${r.sweep.version} changed how email is checked` : RECHECK_WHY[k] || k}`);
        // (0.6.73) The rate: emails checked in the last hour's runs (the hourly job runs the queue twice), and how long the rest takes.
        const perHour = cur ? (cur.perHour || (cur.lastRun ? cur.lastRun.checked : 0)) : 0;
        const hoursLeft = perHour ? Math.ceil(r.queued / perHour) : 0;
        const left = !hoursLeft ? '' : hoursLeft <= 1 ? 'the rest within the next hour' : hoursLeft < 48 ? `about ${num(hoursLeft)} hours more` : `about ${num(Math.round(hoursLeft / 24))} days more`;
        const last = cur && cur.lastRun;
        const secs = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(ms >= 10000 ? 0 : 1)} s` : `${num(ms)} ms`);
        const stepWords = (x) => {
            const from = [x.memory ? `${num(x.memory)} from memory` : '', x.store ? `${num(x.store)} from the shared store` : '', x.network ? `${num(x.network)} asked over the network` : ''].filter(Boolean);
            return `${x.step}: ${num(x.n)} × ${secs(x.avgMs)} on average (${secs(x.totalMs)} in all)${from.length ? `; ${from.join(', ')}` : ''}`;
        };
        const outcomeWords = (l) => {
            const o = l.outcomes || {}, n = (k) => o[k] || 0;
            const checked = n('moved') + n('would-move') + n('held') + n('flag') + n('not-in-inbox') + n('unchanged');
            const why = Object.entries(l.errorKinds || {}).sort((a, b) => b[1] - a[1]).map(([k, c]) => `${k}: ${num(c)}`).join('; ');
            const bits = [`${num(checked)} checked again`, n('gone') ? `${num(n('gone'))} no longer in the mailbox` : '', n('skipped') ? `${num(n('skipped'))} skipped (answered or moved since)` : '',
                n('error') ? `${num(n('error'))} failed (${why || 'no reason given'}; each is tried again, 3 times in all)` : ''].filter(Boolean);
            return `Last run's emails: ${bits.join(', ')}.`;
        };
        // The headline: an email's whole time, and its slowest part (not the totals that hold the others).
        const WHOLE = ['One email, in all', 'Checks (all)', 'Gmail fetch'];
        const stepHeadline = (list) => {
            const all = list.find(x => x.step === 'One email, in all'), part = list.find(x => !WHOLE.includes(x.step));
            return `Where the last run's time went: ${all ? `about ${secs(all.avgMs)} an email` : ''}${all && part ? '; ' : ''}${part ? `slowest part: ${stepWords(part)}` : ''}`;
        };
        const stalled = running && ((last && now - last.at > 2.5 * 3600 * 1000) || (!last && r.sweep && r.sweep.startedAt && now - r.sweep.startedAt > 2.5 * 3600 * 1000));
        const startedAt = cur ? cur.startedAt : (r.sweep && !r.sweep.doneAt ? r.sweep.startedAt : null);
        const sweepOpen = r.sweep && !r.sweep.doneAt;
        const body = running ? [
            h('div', { class: 'recheck-line' }, h('b', { text: `${num(done)} of ${num(total)} emails checked (${pct(share)})` }),
                ` · ${num(cur ? cur.mailboxes : 0)} mailbox${cur && cur.mailboxes === 1 ? '' : 'es'} done, ${num(r.queuedMailboxes)} waiting`),
            h('progress', { class: 'recheck-bar', max: String(Math.max(1, total)), value: String(done), 'aria-label': `Re-checks done: ${pct(share)}` }),
            h('div', { class: 'small recheck-times' }, startedAt ? `Started ${when(startedAt)}` : 'Starts at the next hourly run',
                last ? ` · last run ${when(last.at)}: ${num(last.checked)} checked${last.ms ? ` in ${Math.round(last.ms / 1000)} s` : ''}` : '',
                perHour ? ` · ${num(perHour)} in the last hour, ${left}` : ''),
            // (0.6.78) What became of the last run's emails, and why the failed ones failed.
            last && last.outcomes ? h('div', { class: 'small recheck-outcomes', text: outcomeWords(last) }) : null,
            // (0.6.77) Where the last run's time went (src/timing.js): the slowest steps, and where lookups' answers came from.
            last && (last.steps || []).length ? h('details', { class: 'small recheck-steps' }, h('summary', { text: stepHeadline(last.steps) }),
                h('ul', {}, last.steps.map(x => h('li', { text: stepWords(x) })))) : null,
            stalled ? h('div', { class: 'alert warning small', role: 'alert' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                h('div', { class: 'grow' }, `No re-check has run since ${when(last ? last.at : r.sweep.startedAt)}: the hourly job (spruce-sync-feeds) may not be running. `, h('a', { href: '#/status', text: 'Service status' }), ' says whether it does.')) : null,
            h('div', { class: 'small muted' }, why.length ? `Waiting: ${why.join('; ')}. ` : '',
                'They are checked in the hourly runs, as much as each run has time for. ',
                sweepOpen ? `More of the mail delivered before the update is added as the queue has room (up to ${num(r.sweep.max)}; ${num(r.sweep.queued)} so far). ` : '',
                cur ? found(cur) : '')
        ] : [
            h('div', { class: 'recheck-line' }, h('b', { text: `Finished ${when(p.endedAt)}: ${num(p.checked)} emails in ${num(p.mailboxes)} mailbox${p.mailboxes === 1 ? '' : 'es'}.` })),
            h('div', { class: 'small muted', text: found(p) })
        ];
        // (0.6.95) An update's re-check under way: stopped here (its emails waiting are dropped; the lists' re-checks go on).
        const updateWaiting = (r.bySource && r.bySource.update) || 0;
        const stop = running && updateWaiting && !isModerator() ? h('div', { class: 'actions' },
            h('button', { class: 'btn', type: 'button', onclick: postButton('/api/recheck/stop-update', () => ({}), (o) => `Stopped: ${num(o.dropped || 0)} emails won't be checked again. The re-checks for the phishing lists and look-alikes go on. A later update that changes how email is checked starts a new re-check (Settings → Policy → Re-check after an update: Off turns them off).`,
                `Stop the re-check after the update? ${num(updateWaiting)} emails still waiting won't be checked again with the new checks. The re-checks for the phishing lists and look-alikes go on. A later update that changes how email is checked starts a new re-check of its own.`) }, 'Stop the re-check after the update'),
            h('a', { href: '#/settings', class: 'small', text: 'How far back it goes: Settings → Policy' })) : null;
        return h('section', { class: 'card recheck-status', 'aria-labelledby': 'recheck-status-title' },
            h('div', { class: 'card-head' }, h('h2', { id: 'recheck-status-title', text: running ? 'Re-checking delivered mail' : 'Last re-check of delivered mail' }),
                h('a', { href: '#/rechecked', text: 'What was found' })),
            body, stop);
    }
    // A button's click handler that posts to the service (asking first when ask is set), says the
    // outcome, and redraws the page.
    // (0.6.70) Posts that answer or move emails: Review reads its kept lists again after them.
    const REVIEW_CHANGES = /^\/api\/(release|mark|unclear|undo|bulk|campaign\/|promotional|remembered|promotional-kept|spam-senders|allow)/;
    function postButton(path, body, done, ask) {
        return async (e) => {
            if (ask && !window.confirm(ask)) return;
            const b = e.currentTarget;
            b.disabled = true; acting++; const bt = busyStart();
            try { const out = await api(path, { method: 'POST', body: body() }); if (REVIEW_CHANGES.test(path)) forgetReviewLists(); toast(done(out)); render(); pendingAt = 0; refreshPending(); }
            catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); b.disabled = false; }
            finally { acting--; busyEnd(bt); }
        };
    }
    // A campaign's state and an admin's decisions for every copy (Messages, filtered to a campaign).
    // (0.6.39) The same four answers as anywhere else, for every copy (the last 90 days). Phishing ("confirm": later copies
    // are moved too) and Safe (false alarm) ("dismiss": moved copies back, later ones not moved) decide the campaign; Spam and Not sure
    // answer its copies, with Undo, until it is decided. (0.6.92) Shown as Review's card: the same evidence, details and
    // buttons, for every copy; the campaign's own state and choices under the buttons. list: the campaign's copies (Mail's rows).
    async function campaignCard(key, list) {
        let c;
        try { ({ campaign: c } = await api(`/api/campaign?${q({ key })}`)); } catch (e) { return null; }
        const firstKey = (list.find(x => x.action && x.action !== 'none') || list[0] || {}).key;
        let m = null, mode = currentMode;
        if (firstKey) { try { ({ message: m, mode } = await api(`/api/message?${q({ key: firstKey })}`)); } catch (e) { m = null; } }
        const enforce = (mode || currentMode) === 'enforce';
        const status = c.decision === 'confirmed' ? `Marked Phishing by ${c.decidedBy}: every copy is ${enforce ? 'moved to the Spam folder' : 'marked'}, and later copies too.`
            : c.decision === 'released' ? `Marked safe by ${c.decidedBy}: its copies went back to the Inbox, and later copies aren't moved.`
            : c.held ? `Moving is paused: ${num(c.held)} copies were left in the Inbox, because more than ${num(c.holdAfter)} were moved on weaker evidence (only the email itself looked bad). Mark it Phishing or Safe (false alarm).`
            : `${num(c.copies)} copies: ${num(c.moved)} in the Spam folder, ${num(c.recorded)} in the Inbox, ${num(c.released)} moved back.`;
        const search = h('input', { type: 'checkbox', checked: true });
        const found = (f) => (f ? `; ${num(f.found)} more found in ${num(f.searched)} of ${num(f.of)} mailboxes${f.moved ? `, ${num(f.moved)} moved` : ''}` : '');
        const run = async (label, fn) => {
            acting++; const bt = busyStart(label);
            try { await fn(); } catch (err) { toast(`Couldn't save your answer: ${err.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
        };
        const answerAll = (action) => run('Answering every copy…', async () => {
            if (!window.confirm(`Mark every copy of "${c.label}" ${ANSWER[action].label}?${action === 'spam' && enforce ? ' Copies in the Inbox are moved to the Spam folder.' : ''} You can undo it for an hour.`)) return;
            const o = await api('/api/campaign/answer', { method: 'POST', body: { key, action, addSender: action === 'spam' && spamAddSender && !isModerator() } });
            forgetAnswered((o.keys || []).concat((o.sameSender && o.sameSender.keys) || []));
            toast(answeredText(action, o, Math.max(2, o.done || 0)), { undo: undoKeys((o.keys || []).concat((o.sameSender && o.sameSender.keys) || [])) });
            render(); pendingAt = 0; refreshPending();
        });
        const decide = (action) => run('Answering every copy…', async () => {
            const back = action === 'false-alarm';
            if (!window.confirm(back ? `Mark every copy of "${c.label}" safe (not phishing or spam)?${enforce ? ' Copies in the Spam folder go back to the Inbox,' : ''} and later copies aren't moved.`
                : `Mark every copy of "${c.label}" Phishing?${enforce ? ' Every copy is moved to the Spam folder,' : ''} and later copies are treated the same${search.checked ? '. Every watched mailbox is also searched for copies not recorded' : ''}.`)) return;
            const o = await api(back ? '/api/campaign/release' : '/api/campaign/confirm', { method: 'POST', body: back ? { key } : { key, search: search.checked } });
            forgetReviewLists();   // (0.6.70) every copy answered: Review reads its lists again
            toast(back ? `Marked safe: every copy${o.released ? `, ${num(o.released)} moved back to the Inbox` : ''}.`
                : `Marked Phishing: every copy${o.moved && !o.moved.monitor && o.moved.moved ? `, ${num(o.moved.moved)} moved to the Spam folder` : ''}${found(o.found)}.`);
            render(); pendingAt = 0; refreshPending();
        });
        // The card's answers, for every copy: Phishing and Safe (false alarm) decide the campaign; Spam and Not sure answer its copies.
        const act = (groups, action) => (action === 'phishing' || action === 'false-alarm' ? decide(action) : answerAll(action));
        const extra = h('div', { class: `campaign-state${c.held && !c.decision ? ' held' : ''}` },
            h('div', { class: 'small' }, h('b', { text: 'Every copy: ' }), status),
            h('div', { class: 'actions small' },
                c.decision !== 'confirmed' ? h('label', { class: 'small' }, search, ' with Phishing, also search every watched mailbox for copies not recorded') : null,
                c.decision === 'confirmed' ? h('button', { class: 'btn', type: 'button', onclick: postButton('/api/campaign/find', () => ({ key }), (o) => `Searched: ${num(o.found.found)} more found in ${num(o.found.searched)} of ${num(o.found.of)} mailboxes${o.found.moved ? `, ${num(o.found.moved)} moved` : ''}.`) }, 'Search every mailbox again') : null,
                isModerator() ? null : h('button', { class: 'btn danger-outline', type: 'button', onclick: () => trashKeys({ campaign: key }, `every recorded copy of "${c.label}"`) }, 'Trash all copies')));
        if (!m) return h('section', { class: 'card' }, h('b', { text: c.label }), extra);
        const g = Object.assign(groupOfRecords(list.length ? list : [m], key), { subject: m.subject || c.label, sender: m.sender, kind: originalKindOf(m), dmarc: (m.auth && m.auth.dmarc) || 'none',
            signs: (m.signals || []).filter(x => x.weight > 0).sort((a, b) => b.weight - a.weight).slice(0, 3).map(x => ({ text: x.text, weight: x.weight })) });
        const st = { queue: queueOfRecord(m), mode: mode || currentMode, single: true, picked: new Set(), groups: [g], open: 0 };
        reviewKeys = { p: () => act([g], 'phishing'), s: () => act([g], 'spam'), f: () => act([g], 'false-alarm'), i: () => act([g], 'unclear') };
        return h('section', { class: 'card rv-list single', 'aria-label': 'The campaign' }, reviewRow(st, g, 0, reviewEvidence(st, g, m, act, null, { campaignView: true, extra }), act, () => {}));
    }
    function trashBlock(m, g) {
        const admin = !isModerator();
        const words = m.trashed ? (m.trashedBy ? `In its reader's Trash: moved there by ${m.trashedBy}${m.trashedAt ? `, ${when(m.trashedAt)}` : ''}.` : `In its reader's Trash: Send to Trash (${m.trashWhy || 'Settings → Policy'}).`)
            : m.trashWhy ? (m.action === 'would-move' ? `Send to Trash: it would have gone to the Trash, not Spam (${m.trashWhy}).` : `Send to Trash matched (${m.trashWhy}), but Gmail refused the Trash: it went to Spam.`) : null;
        const keys = (g && g.keys && g.keys.length ? g.keys : [m.key]);
        const btn = !admin ? null : m.trashed ? h('button', { class: 'btn', type: 'button', onclick: () => (m.trashedBy ? restoreKey(m.key) : act0Release(m)) }, m.trashedBy ? 'Restore from the Trash' : 'Release (out of the Trash, to the Inbox)')
            : h('button', { class: 'btn danger-outline', type: 'button', onclick: () => trashKeys({ keys }, keys.length > 1 ? `these ${num(keys.length)} copies` : 'this email') }, keys.length > 1 ? `Move ${num(keys.length)} copies to Trash` : 'Move to Trash');
        if (!words && !btn) return null;
        return h('div', { class: 'rv-trash small' }, words ? h('span', { text: words }) : null, btn);
    }
    // A trashed email Send to Trash put there: released as any moved email (out of the Trash, back to the Inbox).
    async function act0Release(m) {
        if (!window.confirm('Move it out of the Trash and back to the Inbox? It counts as a false alarm, as Release always does.')) return;
        acting++; const bt = busyStart();
        try { await api('/api/release', { method: 'POST', body: { key: m.key } }); toast('Moved back to the Inbox.'); render(); }
        catch (e) { toast(`Couldn't move it back: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
    }
    const kpi = (label, value, note) => h('div', { class: 'card kpi' }, h('div', { class: 'label', text: label }), h('div', { class: 'value', text: value }), note ? h('div', { class: 'note', text: note }) : null);

    // (0.6.203) short (Today's card): campaign, people, moved or would move (by mode), top reason, so it fits its half.
    function campaignTable(list, short, mode) {
        if (short) return clickTable([
            { name: 'Campaign', cls: 'trunc', get: c => h('div', {}, h('div', { text: c.subject || '(subject not stored)' }), h('div', { class: 'muted small', text: c.senderDomain })) },
            { name: 'People', num: true, get: c => num(c.recipients) },
            mode === 'enforce' ? { name: 'Moved', num: true, get: c => num(c.moved) } : { name: 'Moved or would move', num: true, get: c => num((c.moved || 0) + (c.wouldMove || 0)) },
            { name: 'Why', get: c => c.topReason }
        ], list, c => go(`#/messages?${q({ campaign: c.campaign })}`));
        return clickTable([
            { name: 'Campaign', cls: 'trunc', get: c => h('div', {}, h('div', { text: c.subject || '(subject not stored)' }), h('div', { class: 'muted small', text: c.senderDomain })) },
            { name: 'People', num: true, get: c => num(c.recipients) },
            // (0.6.44) Emails beside people: someone can get the same email twice (sent again, or to an alias too), and Moved
            // and Would move count emails.
            { name: 'Emails', num: true, get: c => num(c.messages) },
            { name: 'Moved', num: true, get: c => num(c.moved) },
            { name: 'Would move', num: true, get: c => num(c.wouldMove) },
            { name: 'Moved back', num: true, get: c => num(c.released) },
            { name: 'Top reason', get: c => c.topReason }
        ], list, c => go(`#/messages?${q({ campaign: c.campaign })}`));
    }

    // Mail → Campaigns (0.6.0): each campaign as a bar from its first copy to its last across the period (the
    // newest 15), one picked out with its numbers, and every campaign in the table below.
    let pickedCampaign = null;
    async function campaigns() {
        const d = await api(`/api/campaigns?days=${days}`);
        const list = d.campaigns || [];
        const head = [h('h1', { text: 'Campaigns' }), h('p', { class: 'sub', text: 'Emails grouped by sender domain and subject (numbers and the recipient\'s name taken out). Open one to see every copy.' })];
        if (!list.length) return [...head, h('section', { class: 'card' }, h('div', { class: 'empty', text: 'No campaigns in this period.' }))];
        const end = Date.now(), start = end - days * A_DAY, span = end - start;
        const at = (ms) => Math.max(0, Math.min(100, ((ms - start) / span) * 100));
        const recent = list.slice().sort((a, b) => b.lastAt - a.lastAt).slice(0, 15);
        let pick = recent.find(c => c.campaign === pickedCampaign) || recent[0];
        const bad = (c) => (c.moved || 0) + (c.wouldMove || 0) > 0;
        const detail = h('aside', { class: 'card tl-detail', 'aria-live': 'polite' });
        const drawDetail = () => {
            const c = pick;
            detail.textContent = '';
            detail.append(h('span', { class: `tl-state ${bad(c) ? 'bad' : ''}`, text: bad(c) ? (c.moved ? 'Moved to Spam' : 'Would move') : 'Suspicious, not moved' }),
                h('h2', { text: c.subject || '(subject not stored)' }), h('div', { class: 'small muted', text: `From ${c.senderDomain || 'an unknown domain'}` }),
                h('div', { class: 'tl-nums' }, [['People', c.recipients], ['Moved', c.moved], ['Would move', c.wouldMove], ['Moved back', c.released]].map(([l, v]) =>
                    h('div', {}, h('b', { text: num(v) }), h('span', { text: l })))),
                h('dl', { class: 'kv' }, kvRow('Highest AI score', pct(c.maxAi)), kvRow('Top reason', c.topReason || '–'), kvRow('First seen', when(c.firstAt)), kvRow('Last seen', when(c.lastAt))),
                h('a', { class: 'btn primary', href: `#/messages?${q({ campaign: c.campaign })}` }, 'Open every copy'));
        };
        const rows = recent.map(c => {
            const left = at(c.firstAt), right = at(c.lastAt);
            const bar = h('span', { class: `tl-bar ${bad(c) ? 'bad' : 'flag'}` });
            bar.style.left = `${left}%`; bar.style.width = `max(10px, ${Math.max(0, right - left)}%)`;
            const row = h('button', { class: 'tl-row', type: 'button', 'aria-pressed': String(c === pick), onclick: () => {
                pick = c; pickedCampaign = c.campaign;
                for (const r of rowsBox.querySelectorAll('.tl-row')) r.setAttribute('aria-pressed', String(r === row));
                drawDetail();
            } },
                h('span', { class: 'tl-name' }, h('span', { class: 'tl-subject', text: c.subject || '(subject not stored)' }), h('span', { class: 'tl-meta', text: `${c.senderDomain || '–'} · ${num(c.recipients)} people` })),
                h('span', { class: 'tl-track' }, bar));
            return row;
        });
        const ticks = [0, 0.25, 0.5, 0.75, 1].map(f => h('span', { text: dayLabel(new Date(start + f * span).toISOString().slice(0, 10)) }));
        const rowsBox = h('div', { class: 'tl-rows' }, rows);
        drawDetail();
        return [...head,
            h('div', { class: 'tl-wrap' },
                h('section', { class: 'card tl-card', 'aria-label': 'Campaigns over time' },
                    h('div', { class: 'card-head' }, h('div', {}, h('h2', { text: `The newest ${num(recent.length)}, over the last ${days} days` }), h('div', { class: 'sub', text: 'Each bar runs from the first copy to the last. Pick one to see its numbers.' })),
                        h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'tl-key bad' }), 'Moved or would move'), h('span', {}, h('i', { class: 'tl-key flag' }), 'Suspicious only'))),
                    h('div', { class: 'tl-axis', 'aria-hidden': 'true' }, h('span'), h('span', { class: 'tl-ticks' }, ticks)),
                    rowsBox),
                detail),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Every campaign' }), searchRows('campaigns'), clickTable([
                { name: 'Campaign', cls: 'trunc', get: c => h('div', {}, h('div', { text: c.subject || '(subject not stored)' }), h('div', { class: 'muted small', text: c.senderDomain })) },
                { name: 'People', num: true, get: c => num(c.recipients) },
            // (0.6.44) Emails beside people: someone can get the same email twice (sent again, or to an alias too), and Moved
            // and Would move count emails.
            { name: 'Emails', num: true, get: c => num(c.messages) },
                { name: 'Moved', num: true, get: c => num(c.moved) },
                { name: 'Would move', num: true, get: c => num(c.wouldMove) },
                { name: 'Moved back', num: true, get: c => num(c.released) },
                { name: 'Highest AI score', num: true, get: c => pct(c.maxAi) },
                { name: 'Top reason', get: c => c.topReason },
                { name: 'First seen', sort: c => c.firstAt || 0, get: c => when(c.firstAt) },
                { name: 'Last seen', sort: c => c.lastAt || 0, get: c => when(c.lastAt) }
            ], list, c => go(`#/messages?${q({ campaign: c.campaign })}`)))];
    }

    async function users() {
        const d = await api(`/api/users?days=${days}`);
        return [h('h1', { text: 'People' }), h('p', { class: 'sub', text: 'Everyone who had mail moved, would have had mail moved, or got suspicious mail in this period.' }),
            h('section', { class: 'card' }, searchRows('users'), clickTable([
                { name: 'User', get: u => u.user },
                { name: 'Moved', num: true, get: u => num(u.moved) },
                { name: 'Would move', num: true, get: u => num(u.wouldMove) },
                { name: 'Suspicious', num: true, get: u => num(u.flagged) },
                { name: 'Moved back', num: true, get: u => num(u.released) },
                { name: 'Last', sort: u => u.last || 0, get: u => when(u.last) }
            ], d.users, u => go(`#/messages?${q({ user: u.user })}`)))];
    }

    async function messages(params) {
        reviewKeys = null;   // (0.6.92) Review's keys only for a campaign's card (campaignCard), never for the list
        const filt = { user: params.get('user') || '', campaign: params.get('campaign') || '', action: params.get('action') || '', state: params.get('state') || '', q: params.get('q') || '' };
        const d = await api(`/api/messages?days=${days}&${q(filt)}`);
        const search = h('input', { type: 'search', placeholder: 'Search sender, recipient, subject or Message-ID', value: filt.q, 'aria-label': 'Search' });
        // (0.6.83) And what an admin answered: confirmed phishing, spam, or safe.
        const ANSWERED_FILTERS = { 'answered-phishing': 'Admin confirmed phishing', 'answered-spam': 'Admin confirmed spam', 'answered-safe': 'Admin confirmed safe (a false alarm)' };
        // (0.6.158) And by category: adult content (sextortion included), or sextortion alone.
        const CATEGORY_FILTERS = { adult: 'Adult content (sextortion included)', sextortion: 'Sextortion' };
        const action = h('select', { 'aria-label': 'Action' }, h('option', { value: '', text: 'Any action' }), Object.entries(ACTION).map(([k, [l]]) => h('option', { value: k, text: l, selected: filt.action === k })),
            h('optgroup', { label: 'Category' }, Object.entries(CATEGORY_FILTERS).map(([k, l]) => h('option', { value: k, text: l, selected: filt.action === k }))),
            h('optgroup', { label: 'Answered by an admin' }, Object.entries(ANSWERED_FILTERS).map(([k, l]) => h('option', { value: k, text: l, selected: filt.action === k }))));
        const state = h('select', { 'aria-label': 'Where it is' }, h('option', { value: '', text: 'Anywhere' }), Object.entries(STATE).map(([k, [l]]) => h('option', { value: k, text: l, selected: filt.state === k })));
        const apply = () => go(`#/messages?${q(Object.assign({}, filt, { q: search.value.trim(), action: action.value, state: state.value }))}`);
        search.addEventListener('keydown', (e) => { if (e.key === 'Enter') apply(); });
        action.addEventListener('change', apply); state.addEventListener('change', apply);
        const scope = filt.user ? `for ${filt.user}` : filt.campaign ? 'in this campaign' : '';
        // (0.6.204) 50 emails a page (the whole period at once was thousands of rows); a filter starts again at page 1.
        const PER = 50, pages = Math.max(1, Math.ceil(d.messages.length / PER)), pg = Math.min(pages, Math.max(1, Number(params.get('page')) || 1));
        const shown = d.messages.slice((pg - 1) * PER, pg * PER);
        const pageLink = (n) => `#/messages?${q(Object.assign({}, filt, { page: String(n) }))}`;
        const pager = pages > 1 ? h('nav', { class: 'pager', 'aria-label': 'Pages' },
            pg > 1 ? h('a', { class: 'btn', href: pageLink(pg - 1) }, '← Previous') : null,
            h('span', { class: 'small', 'aria-current': 'page', text: `Page ${num(pg)} of ${num(pages)} · emails ${num((pg - 1) * PER + 1)}–${num((pg - 1) * PER + shown.length)} of ${num(d.messages.length)}` }),
            pg < pages ? h('a', { class: 'btn', href: pageLink(pg + 1) }, 'Next →') : null) : null;
        const bar = filt.campaign ? await campaignCard(filt.campaign, d.messages || []) : null;
        const csv = isModerator() ? null : csvLink(`/api/export.csv?${q(Object.assign({ days: String(days) }, filt))}`, 'The emails listed (these filters, every page) as a spreadsheet');
        // Several at once: a checkbox on each row, and a bar with what to do with the selected ones.
        const selected = new Set(), boxes = [];
        const count = h('b', { text: '' });
        const bulkBar = h('div', { class: 'bulk-bar card', hidden: true });
        const changed = () => { bulkBar.hidden = !selected.size; count.textContent = `${num(selected.size)} selected`; };
        pageBusy = () => selected.size > 0;   // (live updates wait while some are selected)
        const box = (m) => {
            const c = h('input', { type: 'checkbox', 'aria-label': `Select the email from ${m.sender.address} to ${m.user}` });
            c.addEventListener('click', (e) => { e.stopPropagation(); if (c.checked) selected.add(m.key); else selected.delete(m.key); changed(); });
            c.addEventListener('keydown', (e) => e.stopPropagation());
            boxes.push([m, c]);
            return c;
        };
        const all = h('input', { type: 'checkbox', 'aria-label': 'Select every email on this page' });
        all.addEventListener('change', () => { for (const [m, c] of boxes) { c.checked = all.checked; if (all.checked) selected.add(m.key); else selected.delete(m.key); } changed(); });
        // (0.6.39) The same four answers as Review, the same message after them, with Undo; asked first when it is many.
        const bulk = (action) => async (ev) => {
            const btnEl = ev.currentTarget; btnEl.disabled = true; acting++; const bt = busyStart('Saving your answers…');
            try { const done = await answerKeys([...selected], action); if (done) { toast(done.text, { undo: undoKeys(done.keys) }); selected.clear(); render(); } }
            catch (err) { toast(`Couldn't save your answers: ${err.message}`, { error: true }); } finally { btnEl.disabled = false; acting--; busyEnd(bt); }
        };
        bulkBar.append(count,
            ...['phishing', 'spam', 'false-alarm', 'unclear'].map(a => h('button', { class: `btn ${ANSWER[a].cls}`, type: 'button', title: ANSWER[a].help, onclick: bulk(a) }, ANSWER[a].label)),
            spamSenderBox('their senders\'') || '',
            isModerator() ? '' : h('button', { class: 'btn danger-outline', type: 'button', onclick: async () => { if (await trashKeys({ keys: [...selected] }, `${num(selected.size)} selected email${selected.size === 1 ? '' : 's'}`)) { selected.clear(); } } }, 'Move to Trash'),
            h('button', { class: 'linkbtn', type: 'button', onclick: () => { selected.clear(); all.checked = false; for (const [, c] of boxes) c.checked = false; changed(); } }, 'Clear'));
        return [pageHead(`Emails ${scope}`.trim(), downloads(csv)),
            h('p', { class: 'sub' }, `${num(d.total)} recorded in the last ${days} days. `, (filt.user || filt.campaign) ? h('a', { href: '#/messages', text: 'Show all' }) : null),
            recheckBanner(d.rechecked),
            bar,
            h('div', { class: 'toolbar' }, search, action, state, h('button', { class: 'btn', type: 'button', onclick: apply }, 'Filter'),
                MEMORY ? null : h('a', { class: 'btn', href: '#/check' }, 'Check an email'),
                d.messages.length ? h('label', { class: 'small select-all' }, all, ' Select all on this page') : null),
            bulkBar,
            h('section', { class: 'card msg-table' }, clickTable([
                // (0.6.39) What happened stays in view: the email (subject and sender together), what happened and where it
                // is now, then the scores and when; fewer columns, so nothing hides off to the right.
                { name: '', get: m => box(m) },
                // (0.6.204) Six columns that fit: who it was to is under the sender; where it is now beside what happened.
                { name: 'Email', cls: 'trunc', sort: m => (m.subject || '').toLowerCase(), get: m => h('div', {}, h('div', { class: 'msg-subject', text: m.subject || '(subject not stored)' }), h('div', { class: 'muted small', text: `${m.sender.name ? `${m.sender.name} · ` : ''}${m.sender.address}` }), h('div', { class: 'muted small', text: `to ${m.user}` })) },
                { name: 'What happened, and where it is now', get: m => h('div', { class: 'what-happened' }, h('span', { class: 'kind-slot' }, listKindTag(m)), h('span', { class: 'wh-pills' }, actionPill(m), pill(stateOf(m)),
                    m.recheck ? h('span', { class: 'found-later small' }, alertIcon(`Found after it was delivered (checked again ${when(m.recheck.at)})${m.recheck.clicked ? ': a link in it was clicked' : m.recheck.opened ? ': it had been opened' : ''}`), ' found later') : null)) },
                { name: 'AI score', num: true, sort: m => (m.score || 0) * 1000 + (m.ai || 0), get: m => h('div', { class: 'scores' }, h('div', { text: `AI ${m.ai === null ? '–' : pct(m.ai)}` }), typeof m.aiSpam === 'number' ? h('div', { class: 'tech-only' }, h('div', { class: 'muted small', title: 'The AI\'s spam answer: how sure it is that this is a business\'s bulk marketing', text: `spam ${pct(m.aiSpam)}` })) : null, h('div', { class: 'muted small tech-only', text: `rules ${m.score === null || m.score === undefined ? '–' : m.score}` })) },
                { name: 'When', sort: m => m.processedAt || 0, get: m => h('span', { class: 'nowrap', text: when(m.processedAt) }) }
            ], shown, m => go(`#/message?${q({ key: m.key })}`), 'No messages match.', m => (m.recheck && RECHECK_BAD.includes(m.recheck.outcome) ? 'row-alert' : ''))), pager];
    }

    // (0.6.92) An email's records as one Review item (aggregate.js reviewGroups' fields): one email, or a campaign's copies.
    function groupOfRecords(list, campaign = null) {
        const first = list[0] || {};
        const dm = (r) => (r.auth && r.auth.dmarc) || r.dmarc || 'none';
        let dmarc = null, ai = null, score = null, firstAt = null;
        for (const r of list) {
            const d = dm(r);
            dmarc = !dmarc ? (d === 'pass' || d === 'fail' ? d : 'none') : dmarc === 'fail' || d === 'fail' ? 'fail' : dmarc === 'pass' && d === 'pass' ? 'pass' : 'none';
            const a = r.ai && typeof r.ai === 'object' ? r.ai.probability : r.ai;
            if (typeof a === 'number' && (ai === null || a > ai)) ai = a;
            if (typeof r.score === 'number' && (score === null || r.score > score)) score = r.score;
            const at = r.receivedAt || r.processedAt;
            if (at && (!firstAt || at < firstAt)) firstAt = at;
        }
        // (0.6.287) Who clicked a link, as Review's groups say it (aggregate.js reviewGroups): Gmail's logs, Review's or the re-check's.
        const clicked = [];
        let opened = 0, clicksChecked = 0, clicksAt = null;
        const checkedKeys = [];
        for (const r of list) {
            const c = (r.clicks && r.clicks.checkedAt ? r.clicks : null) || (r.recheck && r.recheck.clicks && r.recheck.clicks.checkedAt ? r.recheck.clicks : null);
            if (!c) continue;
            clicksChecked++; checkedKeys.push(r.key); if (c.opened) opened++;
            if (!clicksAt || c.checkedAt > clicksAt) clicksAt = c.checkedAt;
            if (c.clicked && clicked.length < 50) clicked.push({ user: r.user || '', at: c.clickedAt || null, key: r.key });
        }
        clicked.sort((a, b) => (a.at || 0) - (b.at || 0));
        return { clicked, opened, clicksChecked, clicksAt, checkedKeys, campaign: campaign || first.campaign || null, label: first.campaignLabel || '', count: list.length, keys: list.map(r => r.key).filter(Boolean),
            users: [...new Set(list.map(r => r.user).filter(Boolean))], senders: [...new Set(list.map(r => r.sender && r.sender.address).filter(Boolean))],
            subject: first.subject || '', sender: first.sender ? { name: first.sender.name || '', address: first.sender.address || '' } : null, firstAt, ai, score, inside: !!first.inside,
            kind: originalKindOf(first), dmarc: dmarc || 'none',
            signs: (first.signals || []).filter(x => x.weight > 0).sort((a, b) => b.weight - a.weight).slice(0, 3).map(x => ({ text: x.text, weight: x.weight })) };
    }
    // The queue an email would be listed in, for the card's wording (QUEUES).
    const queueOfRecord = (m) => (m.userReported ? 'reported' : m.action === 'flag' ? 'suspicious' : 'moved');
    // (0.6.92) An email (from Mail, Activity, an alert): the same card as Review, open, with its details; any answer can be
    // given or changed here (it was the "More details" page).
    async function message(params) {
        const key = params.get('key') || '';
        const { message: m, mode } = await api(`/api/message?${q({ key })}`);
        const g = groupOfRecords([m]);
        const st = { queue: queueOfRecord(m), mode: mode || currentMode, single: true, picked: new Set(), groups: [g], open: 0 };
        const act = async (groups, action) => {
            acting++; const bt = busyStart();
            try { const done = await answerKeys([m.key], action); if (done) { toast(done.text, { undo: undoKeys(done.keys) }); render(); pendingAt = 0; refreshPending(); } }
            catch (e) { toast(`Couldn't save your answer: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
        };
        reviewKeys = { p: () => act([g], 'phishing'), s: () => act([g], 'spam'), f: () => act([g], 'false-alarm'), i: () => act([g], 'unclear') };
        return [h('button', { class: 'linkbtn back', type: 'button', onclick: back }, '← Back'),
            h('section', { class: 'card rv-list single', 'aria-label': 'The email' }, reviewRow(st, g, 0, reviewEvidence(st, g, m, act, null, { detailsOpen: true }), act, () => {}))];
    }
    // Copies text to the clipboard (or, where the browser doesn't allow it, through a hidden field), then says
    // done in a toast. copyButton: a Copy button for an identifier (what: what it is; label: the button's text).
    async function copyText(text, done) {
        try { await navigator.clipboard.writeText(text); }
        catch (e) {
            const t = h('textarea', { 'aria-hidden': 'true' });
            t.value = text; t.style.position = 'fixed'; t.style.opacity = '0';
            document.body.append(t); t.select();
            try { document.execCommand('copy'); } finally { t.remove(); }
        }
        toast(done);
    }
    // (0.6.232) Every page's downloads look and sit the same: in the page's head, top right, named by the file's kind
    // ("Download CSV", "Download JSON"). csvLink: a file the server makes (not in the clickable mockup, which has no
    // server); saveJson: this page's own numbers, saved by the browser.
    function downloads(...items) { const xs = items.flat().filter(Boolean); return xs.length ? h('div', { class: 'page-downloads' }, xs) : null; }
    const csvLink = (href, title) => (MEMORY ? null : h('a', { class: 'btn', href, download: '', title: title || null }, 'Download CSV'));
    function saveFile(name, text, type) {
        const a = h('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name });
        document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    }
    // (Every answer also carries who is signed in and their role: left out of the file.)
    const withoutWho = (x) => { if (!x || typeof x !== 'object' || Array.isArray(x)) return x; const o = Object.assign({}, x); delete o.admin; delete o.role; delete o.demo; return o; };
    const saveJson = (name, data, title) => h('button', { type: 'button', class: 'btn', title: title || null, onclick: () => saveFile(name, JSON.stringify(withoutWho(typeof data === 'function' ? data() : data), null, 2), 'application/json') }, 'Download JSON');
    // A page's head: its title on the left, its downloads (and any other controls) on the right.
    const pageHead = (title, ...right) => h('div', { class: 'page-head' }, typeof title === 'string' ? h('h1', { text: title }) : title, ...right);
    function copyButton(text, what, label = 'Copy') {
        return h('button', { class: 'linkbtn copy', type: 'button', 'aria-label': `Copy the ${what}`, onclick: () => copyText(text, `${what} copied.`) }, label);
    }
    // (0.5.72) An email address with a small copy button after it (the icon: two sheets).
    // shown: the text in place of the address ("Name <address>"); the button still copies the address alone.
    function addr(address, shown = address) {
        const a = String(address || '');
        if (!a) return shown || '';
        const icon = s('svg', { viewBox: '0 0 16 16', width: 13, height: 13, 'aria-hidden': 'true', focusable: 'false' },
            s('rect', { x: 5.5, y: 5.5, width: 8, height: 9, rx: 1.5 }), s('path', { d: 'M3.5 10.5h-.5A1.5 1.5 0 0 1 1.5 9V3A1.5 1.5 0 0 1 3 1.5h6A1.5 1.5 0 0 1 10.5 3v.5' }));
        return h('span', { class: 'addr' }, shown, h('button', { class: 'copy-addr', type: 'button', title: `Copy ${a}`, 'aria-label': `Copy ${a}`,
            onclick: (e) => { e.stopPropagation(); copyText(a, `Copied ${a}.`); } }, icon));
    }
    // A row with an identifier, its Copy button (and any others: extra), and what it is for.
    const idRow = (label, value, note, extra = []) => [h('dt', { text: label }),
        h('dd', {}, value ? [h('code', { class: 'mid', text: value }), ' ', copyButton(value, label), ...extra.flatMap(b => [' ', b]), note ? h('div', { class: 'muted small', text: note }) : null]
            : h('span', { class: 'muted', text: 'not recorded (emails before 0.3.1)' }))];
    // (0.6.142) Google Admin's security investigation tool: a link that copies the Message-ID and opens the tool in a new
    // tab. Google publishes no address that fills the search in, so the admin pastes it (Gmail messages → Message ID → Is).
    const INVESTIGATION_URL = 'https://admin.google.com/ac/sc/investigation';
    function investigateLink(id) {
        const mid = String(id || '').replace(/^<|>$/g, '');
        return h('a', { class: 'linkbtn investigate', href: INVESTIGATION_URL, target: '_blank', rel: 'noopener noreferrer',
            title: 'Copies the Message-ID and opens Google Admin\'s security investigation tool in a new tab',
            onclick: () => { copyText(mid, 'Message-ID copied. In Google Admin\'s investigation tool: choose Gmail messages, then Message ID → Is, paste it and press Search.'); } },
            'Investigate in Google Admin ↗');
    }
    // Google Vault's search finds an email by its Message-ID written as rfc822msgid:<id> (no angle brackets).
    const vaultQuery = (id) => `rfc822msgid:${String(id || '').replace(/^<|>$/g, '')}`;
    const PASTED = { move: 'Would be moved to Spam', 'would-move': 'Would be recorded as "would move" (monitor mode: nothing is moved)', flag: 'Would be recorded as suspicious, not moved', none: 'Nothing would happen: the checks find nothing to act on' };

    // Re-scan (Review, an email's page): the email read again from its mailbox and judged now, with today's checks
    // and model; nothing is moved, and the record keeps what happened on arrival beside it.
    const pctOr = (x) => (typeof x === 'number' ? pct(x) : 'none');
    // (0.6.6) An email being re-scanned isn't asked again until it is done (its button is greyed out meanwhile).
    // The service refuses one too (within 30 s of its last re-scan, or while one runs) and says why: the toast shows it.
    const rescanning = new Set();
    async function rescanEmail(key) {
        if (rescanning.has(key)) { toast('This email is being re-scanned now: wait for it to finish.'); return; }
        rescanning.add(key);
        for (const b of document.querySelectorAll('[data-rescan-key]')) if (b.dataset.rescanKey === key) b.disabled = true;
        acting++; const bt = busyStart('Checking it again: reading the email from Gmail…');
        try {
            const out = await api('/api/rescan', { method: 'POST', body: { key } });
            const r = out.rescan;
            toast(`Checked again with ${r.model || 'no AI model'}: AI ${pctOr(r.ai)}, rules score ${r.score}. ${PASTED[r.action] || r.action}.`);
            render();
        } catch (e) { toast(`Couldn't re-scan it: ${e.message}`); } finally {
            rescanning.delete(key); acting--; busyEnd(bt);
            for (const b of document.querySelectorAll('[data-rescan-key]')) if (b.dataset.rescanKey === key) b.disabled = false;
        }
    }
    function rescanButton(m, cls) {
        if (m.pasted || !m.key || MEMORY) return null;
        return h('button', { class: cls, type: 'button', 'data-rescan-key': m.key, disabled: rescanning.has(m.key), title: 'Read it again from the mailbox and judge it with today\'s checks and AI model. Nothing is moved. Once every 30 seconds per email.', onclick: () => rescanEmail(m.key) },
            cls.includes('review') ? [h('kbd', { text: 'R' }), ' Check again'] : 'Check again');
    }
    function rescanBox(m) {
        const r = m.rescan;
        if (!r) return null;
        // On arrival: kept apart since 0.5.4 (arrival); a record re-scanned by 0.5.3 still has it in ai and score.
        const arr = m.arrival || { ai: m.ai, score: m.score };
        const was = arr.ai && typeof arr.ai.probability === 'number' ? arr.ai.probability : null;
        const other = arr.ai && arr.ai.model && r.model && arr.ai.model !== r.model ? `, ${arr.ai.model}` : '';
        return h('div', { class: 'rescan' },
            h('b', { text: `Checked again ${when(r.at)}${r.by ? ` by ${r.by}` : ''}` }),
            h('div', { text: `With ${r.model || 'no AI model'}: AI ${pctOr(r.ai)} (on arrival ${pctOr(was)}${other}); rules score ${r.score} (on arrival ${arr.score === null || arr.score === undefined ? '–' : arr.score}).` }),
            h('div', { text: `With today's checks and model: ${PASTED[r.action] || r.action}.` }),
            h('div', { class: 'small muted', text: 'The scores, the AI opinion and the signs on this page are the re-scan\'s; what happened to the email stays, and nothing was moved by the re-scan: decide with the buttons. The sender counts as new if it was new on arrival.' }));
    }

    // Found after it was delivered (0.5.35): why, when, where it was, opened, a link clicked.
    function recheckBox(m) {
        const r = m.recheck;
        if (!r) return null;
        const c = r.clicks;
        // (the same words as src/recheck.js foundWords)
        const why = r.source === 'lists' ? `${r.list || 'A phishing list'} listed ${r.site || 'one of its sites'} after it was delivered`
            : r.source === 'lookalike' ? (r.list === 'marked' ? `An admin marked ${r.site || 'a look-alike'} a threat after it was delivered` : `The look-alike watch found ${r.site || 'a domain'} imitating your domain after it was delivered`)
            : r.source === 'update' ? `Version ${r.version || 'a new version'} changed how email is checked after it was delivered`
            : `A second look ${r.round === 2 ? 'a day' : 'an hour'} after it arrived`;
        const did = { moved: `It was moved to Spam ${when(r.movedAt || r.at)}.`, 'would-move': 'Monitor mode: it was recorded as "would move" and left in the Inbox.', held: 'A brake left it in the Inbox.',
            'not-in-inbox': `It had already left the Inbox (${WHERE[r.where] || r.where}), so it wasn't moved.`, flag: 'It is now suspicious, and was left in the Inbox.' }[r.outcome] || '';
        return h('div', { class: `rescan recheck-box${RECHECK_BAD.includes(r.outcome) ? ' bad' : ''}` },
            h('b', {}, RECHECK_BAD.includes(r.outcome) ? alertIcon('Found after delivery') : null, ` Found on a re-check, ${when(r.at)}`),
            h('div', { text: `${why}. ${r.before === 'none' ? 'Nothing was found on arrival' : `On arrival it was ${(ACTION[r.before] || [r.before])[0].toLowerCase()}`}${typeof r.beforeScore === 'number' ? ` (score ${r.beforeScore})` : ''}. ${did}` }),
            h('div', { text: `Delivered ${when(m.receivedAt)}. Opened before the re-check: ${c && c.opened ? `yes${c.openedAt ? `, ${when(c.openedAt)}` : ''}` : r.opened ? 'yes' : 'no'}. Link clicked: ${c ? (c.clicked ? `YES${c.clickedAt ? `, ${when(c.clickedAt)}` : ''}` : `none found in Gmail's logs (checked ${when(c.checkedAt)})`) : 'not checked (Settings → Link clicks)'}.` }),
            h('a', { class: 'small', href: '#/rechecked', text: 'Every copy: Mail → Found later' }));
    }

    // The AI's opinion of one email: its score and where that stands against the lines that move or flag
    // mail, what weighed most, and "…show more" (showAiReading: the email itself, then what the model reads of
    // it, sentence by sentence; read from Gmail on demand, the service keeps no email text). No score: why
    // (mail from inside, or a language it doesn't read).
    // (0.6.39) Said first: when the rule checks or a list moved or flagged the email, not the AI, so a low AI number
    // next to a red verdict doesn't read as a contradiction.
    function aiNotTheCause(m) {
        const t = m.trigger;
        if (!['move', 'would-move'].includes(m.action) || !['rules', 'spam', 'admin'].includes(t)) return null;
        const by = t === 'rules' ? 'the rule checks' : t === 'admin' ? 'an admin\'s answer' : m.spamSender ? 'the Spam senders list' : 'the spam check';
        const what = m.action === 'move' ? 'Moved' : 'Would be moved';
        return h('p', { class: 'ai-cause' }, h('b', { text: `${what} because of ${by}, not the AI.` }), ' The AI\'s number below is its own opinion; a low number doesn\'t mean the checks were wrong.');
    }
    function aiOpinion(m, ai, opts = {}) {
        if (ai === null) {
            if (m.ai && m.ai.skipped === 'inside') return h('div', { class: 'ai-none' },
                h('b', { text: 'Not scored: the sender is inside your organization.' }),
                h('div', { text: 'The AI doesn\'t read mail from inside (your domains, Gmail confirmed the sender is real (DMARC)): Settings → Policy, "AI reads staff email", turns it on. The rule checks read it as usual: its links, its headers and the rest.' }));
            // (0.6.124) A Google Classroom notification about one of your teachers or students: inside mail.
            if (m.ai && m.ai.skipped === 'classroom') return h('div', { class: 'ai-none' },
                h('b', { text: 'Not scored: a Google Classroom notification about one of your teachers or students.' }),
                h('div', { text: 'It is mail from inside (Settings → Google Classroom: your teacher and student groups and your domains), and the AI doesn\'t read mail from inside: Settings → Policy, "AI reads staff email", turns it on. The rule checks read it as usual: its links, its headers and the rest.' }));
            // (0.6.136) A Google share or notification sent by one of your people: inside mail.
            if (m.ai && m.ai.skipped === 'share') return h('div', { class: 'ai-none' },
                h('b', { text: 'Not scored: a Google share or notification sent by one of your people.' }),
                h('div', { text: 'Gmail confirmed Google sent it, and the account it names is one of yours: it is mail from inside, and the AI doesn\'t read mail from inside: Settings → Policy, "AI reads staff email", turns it on. The rule checks read it as usual: its links, its headers and the rest.' }));
            if (m.ai && m.ai.skipped === 'bounce') return h('div', { class: 'ai-none' },
                h('b', { text: 'Not scored: a delivery report from a mail provider.' }),
                h('div', { text: 'A "couldn\'t be delivered" report from a mail provider\'s own mail system (its sender check passed): the AI reads its failure wording as a lure, so it gives no opinion. The rule checks read it as usual, the returned copy included.' }));
            if (m.ai && m.ai.skipped === 'language') return h('div', { class: 'ai-none' },
                h('b', { text: 'Not scored: the AI model reads English only.' }),
                h('div', { text: `This email looks like it is in ${m.ai.language || 'another language'}, so the AI gives no opinion of it. The rule checks don't depend on the language and ran as usual; decide from the signs and the email itself.` }));
            return h('div', { class: 'empty', text: m.ai && m.ai.error ? `The model gave no score (${m.ai.error}).` : 'The model gave no score.' });
        }
        const inside = !!m.inside || !!m.classroomInside || !!m.shareInside;
        // (0.6.218) insideClaimed: named as one of yours only in the notification's own text or its account's name, so the AI read it
        const who = m.insideClaimed && !m.inside ? 'it is a Google notification that names one of your people only in its own text or its account\'s name, which whoever sent it can write (treated as mail from inside, but read by the AI)'
            : m.classroomInside && !m.inside ? 'it is a Google Classroom notification about one of your teachers or students (mail from inside)' : m.shareInside && !m.inside ? 'it is a Google share sent by one of your people (mail from inside)' : 'the sender is inside your organization';
        const where = ai >= aiThreshold ? (inside ? (aiMovesInside ? `at or over the move line (${pct(aiThreshold)}): the AI score alone moves it, though ${who} ("Let the AI alone move staff email" is on)`
                : `at or over the move line (${pct(aiThreshold)}), but ${who}, so the AI score alone doesn't move it ("Let the AI alone move staff email" is off)`) : `at or over the move line (${pct(aiThreshold)}): the AI score alone moves an outside email`)
            : ai >= aiSuspicious ? `over the suspicious line (${pct(aiSuspicious)}), under the move line (${pct(aiThreshold)}): recorded as suspicious, not moved`
            : ai >= 0.5 ? `50% or more, so it leans toward phishing, but under the suspicious line (${pct(aiSuspicious)}): the AI alone does nothing`
            : m.ai && typeof m.ai.spam === 'number' && m.ai.spam >= 0.5 ? `under 50%: the AI doesn't read it as phishing (it reads it as marketing: its spam score is below)`
            : `under 50%: the AI reads it as genuine`;
        const canRead = !m.pasted && !!m.key;
        const more = canRead ? h('button', { class: 'linkbtn', type: 'button', text: '…show more' }) : null;
        if (more) more.addEventListener('click', () => showAiReading(m));
        return [
            h('div', { class: 'kpi kpi-small' }, h('div', { class: 'value', text: pct(ai) }), h('div', { class: 'note', text: `${m.ai.model}: how likely it is phishing` })),
            m.rescan && m.arrival ? h('div', { class: 'small muted', text: `Checked again ${when(m.rescan.at)}. On arrival: ${m.arrival.ai ? `${pct(m.arrival.ai.probability)}, ${m.arrival.ai.model || 'an unknown model'}` : 'no AI score'}.` }) : null,
            (() => { const mt = h('div', { class: `meter ${ai >= aiThreshold ? 'hot' : ''}`, role: 'meter', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': Math.round(ai * 100), 'aria-label': 'AI score' }, h('div')); mt.firstChild.style.width = pct(ai); return mt; })(),
            h('div', { class: 'small ai-where', text: `Where it stands: ${pct(ai)} is ${where}.` }),
            aiSpamLine(m),
            m.ai.reasons && m.ai.reasons.length ? [h('div', { class: 'small muted', text: 'What weighed most (each part scored on its own):' }),
                m.ai.reasons.map(r => h('div', { class: 'quote', text: r.facts ? 'Who sent it, the sender check and where its links go' : `“${r.sentence}”` }))]
                : ai >= 0.5 ? h('div', { class: 'small muted', text: 'Which parts weighed most isn\'t kept for this email (STORE_AI_QUOTES=off, or recorded before it was).' }) : null,
            h('div', { class: 'small muted' }, 'The model reads the subject, the sender\'s name and domain, the sender check, where the links go and the text, with addresses and numbers replaced. ',
                more ? [more, ' to see the whole email as the model reads it, sentence by sentence, with what weighed most.'] : null)];
    }
    // (0.6.6) The email itself, as received: who, the subject, all its text (the quoted earlier messages and any text
    // hidden from the reader folded away), every link with where it really goes (not clickable), the attachments.
    // m.links (the record's flagged links) marks the links the checks flagged.
    function emailAsReceived(e, m) {
        const who = (p) => (p.name ? `${p.name} <${p.address}>` : p.address);
        const row = (k, v) => (v ? [h('dt', { text: k }), h('dd', {}, v)] : null);
        const people = (l) => (l && l.length ? l.map((p, i) => [i ? ', ' : '', addr(p.address, who(p))]) : null);
        const flagged = new Set((m.links || []).map(l => l.url));
        const size = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} bytes`);
        const fold = (title, text, note) => (text ? h('details', { class: 'email-fold' }, h('summary', { text: title }), note ? h('div', { class: 'small muted', text: note }) : null, h('div', { class: 'email-text', text })) : null);
        return h('section', { class: 'email-received' },
            h('h3', { text: 'The email' }),
            h('dl', { class: 'kv email-head' },
                row('From', e.from.address ? addr(e.from.address, who(e.from)) : e.from.name || 'unknown'), row('To', people(e.to)), row('Cc', people(e.cc)), row('Reply-To', people(e.replyTo)),
                row('Date', e.date ? when(e.date) : ''), row('Subject', e.subject || '(no subject)')),
            emailTools(e, m),
            e.text ? h('div', { class: 'email-text', text: e.text }) : h('div', { class: 'empty', text: e.pictures || e.attachments.length ? `No text in the email itself: its content is ${[e.pictures ? `${num(e.pictures)} picture${e.pictures === 1 ? '' : 's'}` : '', e.attachments.length ? `${num(e.attachments.length)} attachment${e.attachments.length === 1 ? '' : 's'}` : ''].filter(Boolean).join(' and ')} (below).` : 'No text in the email.' }),
            fold('Earlier messages quoted below it', e.quoted),
            fold('Text hidden from the reader', e.hidden, 'In the email but not shown to its reader (white on white, tiny, or hidden): often filler to fool filters.'),
            e.links.length ? [h('h4', { text: `Links (${num(e.links.length)})` }), h('ul', { class: 'email-links' }, e.links.map(l => h('li', { class: flagged.has(l.href) ? 'flagged' : null },
                h('span', { text: l.text && l.text !== l.href ? `“${l.text}”` : '' }), l.text && l.text !== l.href ? ' → ' : '', h('code', { class: 'mid', text: l.href }),
                l.hidden ? h('span', { class: 'small muted', text: ' (hidden)' }) : null, flagged.has(l.href) ? h('span', { class: 'small flag-note', text: ' flagged' }) : null)))] : null,
            e.attachments.length ? [h('h4', { text: `Attachments (${num(e.attachments.length)})` }), h('ul', { class: 'plain-list' }, e.attachments.map(a => h('li', { text: `${a.name || '(no name)'} · ${a.type || 'unknown type'} · ${size(a.size)}` })))] : null,
            e.pictures ? h('div', { class: 'small muted', text: `${num(e.pictures)} picture${e.pictures === 1 ? '' : 's'} in the email (not loaded here).` }) : null,
            h('div', { class: 'small muted', text: 'Shown as text: nothing in it is opened, loaded or clickable here. Read from Gmail just now; nothing is kept.' }));
    }
    // (0.6.209) For an admin, in the email's window: its original (every header and part, as Gmail's "Show original"), and its
    // attachments and pictures inspected. Each read from Gmail when asked; nothing is opened, shown or run, and nothing is
    // kept. The original is text on the page (copy, or download as a .txt: never an .eml, which a mail program would open).
    function emailTools(e, m) {
        if (isModerator() || !m || !m.key || m.pasted) return null;
        const out = h('div', { class: 'email-tool-out' });
        const files = (e.attachments || []).length + (e.pictures || 0);
        const busy = (btn, fn) => async () => {
            btn.disabled = true;
            try { await fn(); } catch (err) { out.replaceChildren(h('div', { class: 'alert warning', role: 'alert' }, h('div', { text: `Couldn't read it: ${err.message}` }))); }
            finally { btn.disabled = false; }
        };
        const origBtn = h('button', { class: 'btn sm', type: 'button' }, 'View original');
        origBtn.addEventListener('click', busy(origBtn, async () => {
            out.replaceChildren(h('p', { class: 'small muted', text: 'Reading the original from Gmail…' }));
            const d = await api('/api/message/original', { method: 'POST', body: { key: m.key } });
            const dl = h('button', { class: 'linkbtn', type: 'button', text: 'Download TXT', title: 'The original as a text file (.txt)' });
            dl.addEventListener('click', () => {
                const a = h('a', { href: URL.createObjectURL(new Blob([d.original], { type: 'text/plain;charset=utf-8' })), download: `email-original-${String(m.key).split('|').pop().replace(/[^a-z0-9-]/gi, '').slice(0, 40) || 'email'}.txt` });
                document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
            });
            out.replaceChildren(h('section', { class: 'email-original', 'aria-label': 'The original email' },
                h('div', { class: 'row email-tool-head' }, h('h4', { text: `The original (${fmtBytes(d.bytes)})` }), copyButton(d.original, 'original email'), dl),
                h('p', { class: 'small muted', text: `Every header and part, as Gmail has it${d.cut ? `; the first ${fmtBytes(d.original.length)} only (the rest is the attachments' encoded content)` : ''}. Read from Gmail just now; nothing is kept, and Activity notes that you looked.` }),
                h('pre', { class: 'mono original-text', tabindex: '0', text: d.original })));
        }));
        const insBtn = files ? h('button', { class: 'btn sm', type: 'button' }, `Inspect the attachments${files ? ` (${num(files)})` : ''}`) : null;
        if (insBtn) insBtn.addEventListener('click', busy(insBtn, async () => {
            out.replaceChildren(h('p', { class: 'small muted', text: 'Reading the attachments from Gmail and inspecting them…' }));
            const d = await api('/api/message/inspect', { method: 'POST', body: { key: m.key } });
            out.replaceChildren(fileReport(d));
        }));
        return h('div', { class: 'email-tools' }, h('div', { class: 'row' }, origBtn, insBtn), out);
    }
    const fmtBytes = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} bytes`);
    // (0.6.210) What a known-malware service answered for a file's fingerprint (src/intel/hash-lookup.js).
    const LOOKUP_WORDS = (a, keyPage) => {
        const st = a && a.state;
        return st === 'found' ? 'KNOWN MALWARE' : st === 'none' ? 'not on its list'
            : st === 'nokey' ? `not asked: no key saved (Settings → Threat feeds → ${keyPage})` : st === 'refused' ? `refused the key (Settings → Threat feeds → ${keyPage})`
            : `not checked: couldn't be asked${a && a.error ? ` (${a.error})` : ''}`;
    };
    const VERDICT = { danger: ['bad', '!', 'Dangerous'], warn: ['warn', '?', 'Suspicious'], none: ['off', '–', 'Nothing unusual found'] };
    function fileReport(d) {
        const list = d.files || [];
        const nokey = (f) => !f.lookups || (f.lookups.malwarebazaar.state === 'nokey' && f.lookups.otx.state === 'nokey');
        const asked = list.some(f => !nokey(f));
        const bad = list.filter(f => f.verdict === 'danger').length, odd = list.filter(f => f.verdict === 'warn').length;
        const sum = bad ? `${num(bad)} of ${num(list.length)} ${list.length === 1 ? 'file is' : 'files are'} dangerous${odd ? `, ${num(odd)} suspicious` : ''}. Don't open ${bad + odd === 1 ? 'it' : 'them'}.`
            : odd ? `${num(odd)} of ${num(list.length)} ${list.length === 1 ? 'file is' : 'files are'} suspicious. Don't open ${odd === 1 ? 'it' : 'them'} unless you know why it is so.`
            : `Nothing unusual found in ${list.length === 1 ? 'the file' : `the ${num(list.length)} files`}.`;
        return h('section', { class: 'file-report', 'aria-label': 'The attachments, inspected' },
            h('h4', { text: 'The attachments and pictures, inspected' }),
            h('div', { class: `alert ${bad ? 'critical' : odd ? 'warning' : 'info'}`, role: 'status' }, h('div', {}, h('b', { text: sum }),
                list.some(f => f.verdict === 'none') ? (asked ? ' Nothing unusual found is not a promise a file is safe: a new file is in no malware database yet.' : ' Nothing unusual found is not a promise a file is safe: no virus database is checked.') : '',
                ' Nothing was opened or shown here, and nothing is kept.')),
            h('ul', { class: 'file-list' }, list.map(f => {
                const [cls, icon, word] = VERDICT[f.verdict] || VERDICT.none;
                return h('li', { class: `file-item ${f.verdict}` },
                    h('div', { class: 'file-head' },
                        h('span', { class: `svc-badge ${cls}` }, h('span', { class: 'svc-icon', 'aria-hidden': 'true', text: icon }), word),
                        h('b', { class: 'file-name', text: f.name || (f.inline ? 'a picture in the email (no name)' : '(no name)') })),
                    h('div', { class: 'small muted', text: `${f.inline ? 'A picture in the email' : 'Attached'} · ${fmtBytes(f.size)} · its content is ${f.is}${f.type ? ` · sent as ${f.type.split(';')[0]}` : ''}` }),
                    f.findings.length ? h('ul', { class: 'file-findings' }, f.findings.map(x => h('li', { class: x.level },
                        h('span', { class: 'sr-only', text: { danger: 'Danger: ', warn: 'Warning: ', info: 'Note: ' }[x.level] }), x.text.replace(/^./, c => c.toUpperCase())))) : null,
                    f.inside && f.inside.length ? h('details', { class: 'small' }, h('summary', { text: `What is inside (${num(f.inside.length)})` }),
                        h('ul', { class: 'mono' }, f.inside.map(n => h('li', { text: n })))) : null,
                    !nokey(f) ? h('div', { class: 'small file-lookups' }, h('b', { text: 'Checked against malware databases: ' }),
                        `MalwareBazaar: ${LOOKUP_WORDS(f.lookups.malwarebazaar, 'abuse.ch')} · OTX: ${LOOKUP_WORDS(f.lookups.otx, 'OTX')}.`) : null,
                    f.sha256 ? h('div', { class: 'small muted file-hash' }, 'SHA-256 ', h('code', { class: 'mono', text: f.sha256 }), ' ', copyButton(f.sha256, 'SHA-256')) : null);
            })),
            d.more ? h('p', { class: 'small muted', text: `${num(d.more)} more not inspected (at most 30 an email).` }) : null,
            list.length && !asked
                ? h('p', { class: 'small muted' }, 'To also check each file against known malware (MalwareBazaar, AlienVault OTX; only its fingerprint is sent), save a key under ', h('a', { href: '#/otx', text: 'Settings → Threat feeds' }), '.') : null);
    }
    // (0.6.79) The terms of the line about the sender and links that the AI reads (vendor/spruce/ai.js modelInputParts), in plain
    // words: [term, meaning] for those this line has.
    function headTerms(head) {
        const t = String(head || ''), out = [];
        if (/\(outside your organization\)/.test(t)) out.push(['outside your organization', 'the sender\'s domain isn\'t one of yours']);
        if (/\(your organization\)/.test(t)) out.push(['your organization', 'the sender\'s address is one of your domains']);
        if (/\(shared mailbox\)/.test(t)) out.push(['shared mailbox', 'the SENDER\'s address is a team or role address (alerts@, no-reply@, info@, support@…), not one person\'s own. It says nothing about who received the email: the reader\'s mailbox is never described here']);
        if (/identity: /.test(t)) out.push(['identity', 'who the sender\'s name claims to be (a brand, a colleague) and whether the address\'s domain is really theirs']);
        if (/sender check: /.test(t)) out.push(['sender check', 'Gmail\'s DMARC check: "pass" means the address really belongs to that domain (not forged); "fail" or "none" means it couldn\'t be confirmed. SPF or DKIM are named only when they failed']);
        if (/reply-to: /.test(t)) out.push(['reply-to', 'replies would go to this domain, not the sender\'s']);
        if (/links: /.test(t)) out.push(['links', 'each link\'s visible text (or a picture\'s description) and the site it goes to; "then" is where it leads after a redirect; a warning is what the link checks found']);
        if (/attachments: /.test(t)) out.push(['attachments', 'the kinds of files attached (their endings and types), never their names']);
        if (/layout: /.test(t)) out.push(['layout', 'how the email shows its text (only pictures, text after a large blank gap…)']);
        out.push(['addresses and numbers', 'only an address\'s domain is given to the AI; phone numbers and long numbers are replaced by "number", your name by "your name"']);
        return out;
    }
    // "…show more" and Show the email: the email as received (0.6.6), then what the model reads of it, read from
    // Gmail now (nothing is kept; Activity notes the look), in a popup.
    async function showAiReading(m) {
        const body = h('div', { class: 'ai-reading' }, h('div', { class: 'empty', text: 'Reading the email from Gmail…' }));
        popup(`The email: ${m.subject || '(no subject)'}`, body);
        try {
            const { language, reading: r, skipped, email } = await api('/api/message/context', { method: 'POST', body: { key: m.key } });
            body.textContent = '';
            if (email) body.append(emailAsReceived(email, m));
            body.append(h('h3', { class: 'ai-part', text: 'What the AI reads' }));
            if (skipped === 'inside') { body.append(h('div', { class: 'ai-none' }, h('b', { text: 'Not scored: the sender is inside your organization.' }), h('div', { text: 'The AI doesn\'t read mail from inside (Settings → Policy, "AI reads staff email").' }))); return; }
            if (skipped === 'classroom') { body.append(h('div', { class: 'ai-none' }, h('b', { text: 'Not scored: a Google Classroom notification about one of your teachers or students.' }), h('div', { text: 'It is mail from inside (Settings → Google Classroom), and the AI doesn\'t read mail from inside (Settings → Policy, "AI reads staff email").' }))); return; }
            if (skipped === 'share') { body.append(h('div', { class: 'ai-none' }, h('b', { text: 'Not scored: a Google share or notification sent by one of your people.' }), h('div', { text: 'It is mail from inside (Gmail confirmed Google sent it for an account of yours), and the AI doesn\'t read mail from inside (Settings → Policy, "AI reads staff email").' }))); return; }
            if (skipped === 'bounce') { body.append(h('div', { class: 'ai-none' }, h('b', { text: 'Not scored: a delivery report from a mail provider.' }), h('div', { text: 'The AI doesn\'t score a mail provider\'s own "couldn\'t be delivered" reports; the rule checks read it as usual.' }))); return; }
            body.append(h('p', { class: 'sub', text: 'Read from Gmail just now; nothing is kept, and Activity notes that you looked. Addresses keep only their domain, and phone numbers and long numbers are replaced, as the model sees them. Each part is also scored on its own: how much that part alone reads like phishing.' }));
            if (!r) { body.append(h('div', { class: 'ai-none' }, h('b', { text: 'Not scored: the AI model reads English only.' }), h('div', { text: `This email looks like it is in ${language && language.name || 'another language'}.` }))); return; }
            const lean = (w) => 1 / (1 + Math.exp(-w));
            // The whole email's score is the AI's opinion. A part scored alone, out of context, can read
            // more like phishing than the email does ("click here to accept" is in invitations too): when
            // the whole email reads as genuine (under 50%), nothing is marked or shown in red.
            const calm = r.probability < 0.5;
            const weighed = calm ? new Set() : new Set(r.sentences.map((x, i) => [x.weight, i]).filter(([w]) => w > 0).sort((a, b) => b[0] - a[0]).slice(0, 3).map(([, i]) => i));
            const badge = (w) => (w === null || w === undefined ? null : h('span', { class: `lean ${!calm && lean(w) >= 0.5 ? 'hot' : ''}`, text: `${pct(lean(w))} on its own` }));
            const partsHigher = calm && [r.headWeight, ...r.sentences.map(x => x.weight)].some(w => lean(w) >= 0.5);
            // (0.6.120) The two answers and the parts, said so they can't be read as one sum.
            const then = m.ai && typeof m.ai.probability === 'number' ? m.ai.probability : null;
            body.append(h('div', { class: 'small' }, h('b', { text: `The AI now: ${pct(r.probability)} phishing${typeof r.spam === 'number' ? `, ${pct(r.spam)} spam` : ''}` }),
                ` (${r.model} ${r.version}, the whole email, with what the service knew of it when it arrived${then !== null && Math.abs(then - r.probability) >= 0.01 ? `; ${pct(then)} phishing when it was checked: the email's links, Gmail's labels or the lookups' answers have changed since` : ''}).`));
            body.append(h('div', { class: 'small muted', text: `Two separate answers, each from 0% to 100%: phishing (a lure for passwords, money or a click) and spam (a business's bulk mail). They don't add up, and spam doesn't make an email phishing. The "on its own" number beside each part below is that part scored alone, to show what the AI reacted to; the parts aren't added or averaged into the whole email's score.` }));
            if (partsHigher) body.append(h('div', { class: 'alert info' }, h('div', { text: `The whole email reads as genuine to the AI (${pct(r.probability)} phishing): that is its opinion. Some parts score higher on their own, because without the rest of the email a single line (a link, "click here to accept", who sent it) reads like many phishing emails; together, the AI doesn't find it phishing.` })));
            // What weighed most, each with the nearest sentence of real text before and after it (blank
            // lines, lone punctuation and invisible padding skipped: reading() marks them filler).
            const inContext = calm ? [] : (r.weighed || []).filter(c => r.sentences[c.index]);
            if (inContext.length) body.append(h('h3', { text: 'What weighed most, with the sentence before and after' }),
                ...inContext.map(c => h('div', { class: 'in-context' },
                    h('div', { class: 'ctx muted', text: c.before ? c.before.text : '(the start of the text)' }),
                    h('div', { class: 'ctx weighed' }, h('span', { text: r.sentences[c.index].text }), badge(r.sentences[c.index].weight)),
                    h('div', { class: 'ctx muted', text: c.after ? c.after.text : '(the end of the text)' }))));
            // (0.6.54) With a Copy button: the exact line the AI read, to paste into a report.
            body.append(h('h3', {}, 'About the sender and links ', copyButton(r.head, 'line about the sender and links')), h('div', { class: 'reading-line' }, h('div', { class: 'mono small', text: r.head }), badge(r.headWeight)));
            // (0.6.79) The line is written in the model's own words (what it was trained on: changing them means a new model):
            // what each of its terms means, for the ones this line has.
            const terms = headTerms(r.head);
            if (terms.length) body.append(h('details', { class: 'small head-terms' }, h('summary', { text: 'What these words mean' }), h('ul', {}, terms.map(([t, d]) => h('li', {}, h('b', { text: t }), `: ${d}`)))));
            const shown = r.sentences.map((x, i) => [x, i]).filter(([x]) => !x.filler);
            const left = r.sentences.length - shown.length;
            body.append(...[h('h3', { text: `The whole text, sentence by sentence${weighed.size ? ' (what weighed most is marked)' : ''}` }),
                shown.length ? h('ol', { class: 'reading' }, shown.map(([x, i]) => h('li', { class: `${weighed.has(i) ? 'weighed' : ''}${x.unread ? ' unread' : ''}`.trim() || null }, h('span', { text: x.text }), x.unread ? h('span', { class: 'lean', text: 'not read by the model' }) : badge(x.weight))))
                    : h('div', { class: 'empty', text: 'No text: the model read only the subject, the sender and the links.' }),
                left ? h('div', { class: 'small muted', text: `${num(left)} blank or filler line${left === 1 ? '' : 's'} (spaces, lone punctuation, invisible characters) left out.` }) : null,
                r.scored && r.scored < r.sentences.length ? h('div', { class: 'small muted', text: `The whole email is shown. Its first ${num(r.scored)} sentences are also scored on their own${r.read && r.read < r.sentences.length ? `; the model's input keeps ${num(r.read)} of them (${r.readsEnd ? 'the first 40 and the last 20' : `the first ${num(r.read)}`}), so the others are marked "not read by the model"` : '; the rest are read by the model with the email, not one by one'}.` }) : null,
                r.more ? h('div', { class: 'small muted', text: `…and ${num(r.more)} more sentences the model reads, not scored one by one here.` }) : null].filter(Boolean));
        } catch (e) {
            body.textContent = '';
            body.append(h('div', { class: 'alert warning' }, h('div', { text: `Couldn't read it: ${e.message}` })));
        }
    }

    // (0.6.55) The AI's spam answer (phish-tiny 0.26.0 on): how sure it is that the email is a business's bulk marketing,
    // wanted or not, and what the spam rules do with it. Nothing for a model without one.
    function aiSpamLine(m) {
        const q = m.ai && typeof m.ai.spam === 'number' ? m.ai.spam : null;
        if (q === null) return null;
        const p = m.ai.probability || 0;
        const where = q < 0.5 ? 'it doesn\'t read as bulk marketing'
            : q < aiThreshold || p >= aiSuspicious ? `it reads as a business's bulk marketing, under the line where the spam rules act (${pct(aiThreshold)})`
            : m.inside ? 'it reads as bulk marketing, but the sender is inside your organization, so it is never moved as spam'
            : m.gmailPromotions ? `at or over ${pct(aiThreshold)}, but Gmail put it in its Promotions tab: never moved for this alone`
            : m.verified || (m.auth && m.auth.dmarc === 'pass') ? `at or over ${pct(aiThreshold)}, from a sender Gmail confirmed (DMARC): never moved for this alone; the company's marketing is listed in Review → Promotional for one answer`
            : `at or over ${pct(aiThreshold)}, from a sender Gmail couldn't confirm: moved as spam when nothing else is suspicious (like other spam: moving on the rules on, enforce mode)`;
        return h('div', { class: 'small ai-spam' }, h('b', { text: `Spam: ${pct(q)}` }), ` (${m.ai.model}: how likely it is a business's bulk marketing, wanted or not; not phishing). ${where.replace(/^./, c => c.toUpperCase())}.`);
    }
    // One email's decision: a record (Messages), or a pasted email's answer (Check an email: m.pasted).
    // opts.inReview: the review queue shows its own buttons and title.
    // (0.6.159) An email a near-copy answer answered: "Answered like a near-copy (93% alike) of an email answered Safe on … by …".
    function nearAnswerWords(m) {
        const a = m.autoAnswered || {}, word = { safe: 'Safe', phishing: 'Phishing', spam: 'Spam' }[a.answer] || 'the same way';
        return `Answered like a near-copy${typeof a.alike === 'number' ? ` (${a.alike}% alike)` : ''} of an email answered ${word}${a.answeredAt ? ` on ${dayOf(a.answeredAt)}` : ''} by ${m.markedBy || 'an admin'} (Settings → Sender lists → Remembered answers).`;
    }
    // (0.6.92) Whether and how an email was answered, in one sentence (the email's card, and the pasted check).
    function answerStatus(m) {
        if (m.pasted) return 'Checked from a pasted copy: nothing was stored, moved or counted.';
        if (m.userReported && !m.markedBy) return `Its reader reported it as phishing with Gmail's Report phishing${m.userReported.at ? `, ${when(m.userReported.at)}` : ''}. No admin has answered it yet.`;
        if (m.falseAlarm === true && m.releasedByUser && !m.markedBy) return 'Its reader moved it back to the Inbox, so it counts as safe for now. No admin has looked at it yet.';
        if (m.autoAnswered && m.autoAnswered.kind === 'near') return nearAnswerWords(m);
        if (m.falseAlarm === true && m.autoAnswered) return m.autoAnswered.kind === 'campaign' ? `Marked safe automatically: ${m.markedBy || 'an admin'} dismissed its campaign as a false alarm.` : `Marked safe automatically: ${m.markedBy || 'an admin'} marked an identical email safe.`;
        if (m.falseAlarm === true) return `Marked safe by ${m.markedBy || 'an admin'}.`;
        if (m.falseAlarm === false) return `${m.spam ? 'Answered Spam' : m.takeover ? 'Answered Phishing, from a real account that was taken over,' : 'Answered Phishing'} by ${m.markedBy || 'an admin'}${m.answeredFrom === 'another copy' ? ' (on another copy of the same email)' : ''}.`;
        if (m.unclear && m.markedBy) return `Answered Not sure by ${m.markedBy}: left as it is, and not used to train the AI.`;
        return 'Not answered yet.';
    }
    // (0.6.161) Landing pages (src/intel/landing.js): what each page a followed link ended on showed.
    function landingWords(p) {
        const said = [p.password ? 'a password field' : '', p.signIn ? 'a sign-in look' : '', p.formElsewhere ? 'a form sending to another site' : '',
            p.brand ? `names ${p.brand} (${p.brandOwner === 'yes' ? `${p.brand}'s own site` : p.brandOwner === 'unsure' ? `${p.brand}'s name under another ending` : `not ${p.brand}'s site`})` : '',
            p.redirect ? `sends the reader on${p.redirectHost ? ` (to ${p.redirectHost}, not followed)` : ''}` : '', p.parked ? 'a parked or error page' : ''].filter(Boolean);
        // (0.6.163) An address Follow links refuses only for its sign-in words (login, verify…), read as a sign-in address.
        return `${p.host}${p.status ? ` (${p.status})` : ''}: ${said.length ? said.join(', ') : 'nothing of note'}${p.signInWordsException ? ' (read without its query, as a sign-in address)' : ''}`;
    }
    const landingRow = (m) => {
        const pages = m && m.aiFacts5 && Array.isArray(m.aiFacts5.landing) ? m.aiFacts5.landing : [];
        return pages.length ? [h('dt', { text: 'Landing pages' }), h('dd', {}, pages.map(p => h('div', { text: landingWords(p) })),
            h('div', { class: 'small muted', text: 'Read once as text by the service, never run (Settings → Policy → Landing page). Measured, not counted.' }))] : null;
    };
    // (0.6.162) The sender's mail records (src/intel/mailrecords.js): can its domain (and the Reply-To's) receive mail, and its BIMI.
    const mailRecordsRow = (m) => {
        const x = m && m.mailRecords;
        if (!x || !x.sender) return null;
        const mx = (r) => `${r.domain}: ${r.mail === true ? (r.why === 'address' ? 'receives mail (no MX, an address)' : 'receives mail (MX)') : r.mail === false ? (r.why === 'null-mx' ? 'accepts no mail (a null MX)' : r.why === 'nxdomain' ? 'doesn\'t exist' : 'can\'t receive mail (no MX, no address)') : 'not known'}`;
        const b = x.bimi;
        return [h('dt', { text: 'Mail records' }), h('dd', {}, h('div', { text: [x.sender, ...(x.replyTo || [])].map(mx).join('; ') }),
            b ? h('div', { text: `BIMI: ${b.vmc ? 'a logo naming a mark certificate (not checked)' : b.record ? 'a logo, no mark certificate' : 'none'}${b.domain !== x.sender.domain ? ` (on ${b.domain})` : ''}; DMARC ${b.dmarc ? `p=${b.dmarc}${b.enforced ? '' : b.dmarc === 'none' ? '' : ' (not on all failing mail)'}` : 'none'}` }) : null,
            h('div', { class: 'small muted', text: 'Looked up in public DNS by the service (nothing downloaded). Measured, not counted.' }))];
    };
    // (0.6.158) Adult content or sextortion (src/adult.js): its category and the names of the rules that matched.
    const adultRow = (m) => (m && (m.adult === 'adult' || m.adult === 'sextortion') ? [h('dt', { text: 'Category' }), h('dd', {}, kindTag(m.adult), h('span', { text: `${m.adult === 'sextortion' ? 'Sextortion' : 'Adult content'}${(m.adultTerms || []).length ? `: ${m.adultTerms.join(', ')}` : ''}${m.adultLabel ? ' (labelled in its mailbox)' : ''}` }))] : null);
    // (0.6.92) What the email's page ("More details", retired) showed beside Review's evidence, now in the card itself: the
    // answer, how strong the evidence is, what the AI thought (its spam answer too), the sender check in full, what moved it,
    // the mode, the lookups, the attachments, and the IDs with Copy (and Copy for Vault). Open: opts.open.
    function emailDetails(m, opts = {}) {
        const ai = m.ai && typeof m.ai.probability === 'number' ? m.ai.probability : null;
        const notMoved = m.action === 'flag';
        const evidence = m.evidence && !notMoved && !(m.heldMovedBy && !m.trigger) ? (m.evidence === 'strong' ? `Strong evidence: the rules flagged it, and ${(m.confirmedBy || []).join('; ')}.`
            : m.evidence === 'admin' ? 'A copy found by an admin\'s search for a campaign.' : 'Weaker evidence: nothing outside the email confirms it, so moving its campaign\'s copies can pause for your decision (they stay in the Inbox meanwhile).') : null;
        const kv = h('dl', { class: 'kv' },
            h('dt', { text: 'Answer' }), h('dd', { text: answerStatus(m) }),
            evidence ? [h('dt', { text: 'Evidence' }), h('dd', { text: evidence })] : null,
            h('dt', { text: 'Sender check' }), h('dd', { text: m.auth ? `DMARC ${m.auth.dmarcException ? `${m.auth.dmarcException.was} (counted as verified by a DMARC exception: ${m.auth.dmarcException.kind === 'dkim' ? 'DKIM' : 'SPF'} ${m.auth.dmarcException.domain}${m.auth.dmarcException.shared ? ', a shared sending service' : ''})` : m.auth.dmarc || '–'}${m.auth.derived ? ` (worked out from ${m.auth.derived}: Gmail wrote no DMARC result)` : ''}${m.auth.arcForward ? ` (confirmed when it first reached ${m.auth.arcForward.by}, before ${m.auth.arcForward.list ? 'that mailing list sent it on' : 'it was forwarded inside your organization'}: Gmail kept that result, sealed (ARC). This ${m.auth.arcForward.list ? 'copy from the list' : 'forwarded copy'} itself failed: DMARC ${m.auth.arcForward.gmail.dmarc || '–'}, SPF ${m.auth.arcForward.gmail.spf || '–'}, DKIM ${m.auth.arcForward.gmail.dkim || '–'})` : ''}${m.auth.gmailDmarc ? ` (Gmail's result was ${m.auth.gmailDmarc}, but the signature leaves out ${(m.auth.tamper || []).includes('dkim-appended') ? 'text added after it' : 'the subject or Reply-To'}, so the sender isn't counted as confirmed)` : ''}, SPF ${m.auth.spf || '–'}, DKIM ${m.auth.dkim || '–'}` : 'not recorded' }),
            // (0.6.145) The server that handed it to Gmail (from Gmail's own record), and the lists it is on.
            m.route && m.route.ip ? [h('dt', { text: 'Delivered by' }), h('dd', { text: `${m.route.server || 'a server with no name'} (${m.route.ip})${m.route.listed && m.route.listed.length ? `, on ${m.route.listed.join(', ')}` : ''}` })] : null,
            // (0.6.161) The pages its links led to, read as text (Settings → Policy → Landing page): what each showed, never its text.
            landingRow(m),
            // (0.6.162) The sender's mail servers and BIMI, from public DNS.
            mailRecordsRow(m),
            h('dt', { text: 'What moved it' }), h('dd', { text: m.trigger ? ({ rules: 'Rules', ai: 'AI score', 'rules+ai': 'Rules and AI', admin: 'An admin marked its campaign Phishing, and the search for its copies found it', spam: 'Taken for spam', promotional: 'Promotional (never moved for that)' })[m.trigger] || m.trigger : m.state === 'moved' && m.heldMovedBy ? `none: ${m.heldMovedBy} confirmed it as phishing` : 'none' }),
            adultRow(m),
            m.mode ? [h('dt', { text: 'Mode when it arrived' }), h('dd', { text: m.mode === 'enforce' ? 'Enforce (moves mail)' : m.mode === 'monitor' ? 'Monitor (moves nothing)' : m.mode })] : null,
            m.pasted ? null : [h('dt', { text: 'Looked up' }), h('dd', { text: m.checks ? [m.checks.cloudflare ? `Cloudflare: ${m.checks.cloudflare} site${m.checks.cloudflare === 1 ? '' : 's'}` : '', m.checks.safeBrowsing ? `Safe Browsing: ${m.checks.safeBrowsing} link${m.checks.safeBrowsing === 1 ? '' : 's'}` : '', m.checks.lists ? 'phishing lists' : '', m.checks.ages ? `site age: ${m.checks.ages}` : '', m.checks.notChecked ? `${m.checks.notChecked} not checked` : ''].filter(Boolean).join(' · ') || 'nothing to look up' : 'offline checks only' })],
            h('dt', { text: 'Attachments' }), h('dd', { text: m.attachments && m.attachments.length ? m.attachments.map(a => a.name || a.type).join(', ') : 'none' }),
            m.attachmentFindings && m.attachmentFindings.length ? [h('dt', { text: 'Found in them' }), h('dd', {}, h('ul', { class: 'plain-list' }, m.attachmentFindings.map(f => h('li', { text: f.what }))))] : null,
            m.pasted ? null : idRow('Message-ID', m.rfc822MessageId, 'Investigate in Google Admin copies it and opens Google Admin\'s security investigation tool in a new tab: there, choose Gmail messages, then Message ID → Is, paste and press Search (your admin role needs access to the tool). It also works in Admin console → Reporting → Email log search (Message ID). Copy for Vault gives Google Vault\'s search for it (rfc822msgid:…).',
                m.rfc822MessageId ? [copyButton(vaultQuery(m.rfc822MessageId), 'Vault search', 'Copy for Vault'), investigateLink(m.rfc822MessageId)] : []),
            m.pasted ? null : idRow('Gmail ID', m.messageId, 'The Gmail API\'s id of this copy, in this mailbox.'),
            m.processedAt ? [h('dt', { text: 'Checked' }), h('dd', { text: when(m.processedAt) })] : null);
        return h('details', { class: 'rv-more', open: !!opts.open },
            h('summary', {}, 'Details: the answer, what the AI thought, the sender check, lookups and IDs'),
            h('div', { class: 'rv-more-grid' },
                h('section', { 'aria-label': 'What the AI thought' }, h('h3', { text: 'What the AI thought' }), aiNotTheCause(m), aiOpinion(m, ai, opts)),
                h('section', { 'aria-label': 'Details' }, h('h3', { text: 'Details' }), kv)));
    }
    function emailView(m, opts = {}) {
        const pasted = !!m.pasted, quiet = pasted || !!opts.inReview;
        const ai = m.ai && typeof m.ai.probability === 'number' ? m.ai.probability : null;
        // A user took back an email the checks flagged, and no admin has looked yet: worth a look.
        const rescueToCheck = !pasted && m.state === 'released' && m.releasedByUser && !m.markedBy && (m.score >= 5 || m.trigger === 'ai');   // (0.6.222) the AI's moves too
        const decisionClass = rescueToCheck ? 'would' : m.state === 'released' ? 'released' : m.action === 'move' ? 'move' : m.action === 'would-move' ? 'would' : m.action === 'none' ? 'released' : 'flag';
        const act = async (path, body, done) => { acting++; const bt = busyStart(); try { const out = await api(path, { method: 'POST', body }); toast(typeof done === 'function' ? done(out) : done); render(); } catch (e) { toast(`Couldn't save that: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); } };
        // Suspicious emails weren't moved, so "not phishing" says it better than "false alarm"; in enforce
        // mode, phishing still in the Inbox is moved to Spam when confirmed.
        const notMoved = m.action === 'flag';
        const moves = opts.mode === 'enforce' && m.state === 'inbox' && m.action !== 'move';
        // (0.6.39) The same four answers as Review, worded the same, each shown unless it is already this email's answer
        // (so any answer can be changed); Not phishing also for an email its reader took back, which no admin has
        // looked at yet. None is styled as the page's main button; Undo is in the message after.
        const isPhish = m.falseAlarm === false && !m.spam, isSpam = m.falseAlarm === false && !!m.spam;
        const reviewed = !!m.markedBy;
        const answer = (action) => async () => {
            acting++; const bt = busyStart();
            try { const done = await answerKeys([m.key], action); if (done) { toast(done.text, { undo: undoKeys(done.keys) }); render(); } }
            catch (e) { toast(`Couldn't save your answer: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
        };
        const btn = (action, label) => h('button', { class: `btn ${ANSWER[action].cls}`, type: 'button', title: ANSWER[action].help, onclick: answer(action) }, label);
        const canSender = m.auth && m.auth.dmarc === 'pass' && !m.inside;
        const actions = quiet ? null : h('div', { class: 'actions answer-actions' },
            !isPhish || moves ? btn('phishing', answerLabel('phishing', moves)) : null,
            !isSpam || moves ? btn('spam', answerLabel('spam', moves)) : null,
            m.falseAlarm !== true || !reviewed ? btn('false-alarm', answerLabel('false-alarm', m.state === 'moved')) : null,
            !(m.unclear && reviewed) ? btn('unclear', ANSWER.unclear.label) : null,
            !isPhish || moves || !m.takeover ? takeoverOpt(m) : null,
            (!isSpam || moves) && canSender ? spamSenderBox(m.spamKey ? `${m.spamKey}'s` : 'its sender\'s') : null,
            (!isSpam || moves) && !canSender ? unverifiedSenderOpt(m) : null,
            !canSender ? dmarcExceptionOpt(m) : null,
            rescanButton(m, 'btn'),
            quiet ? null : knownPhoneOffer(m));
        const verdictText = pasted ? 'Checked from a pasted copy: nothing was stored, moved or counted.'
            : m.userReported && !m.markedBy ? `Its reader reported it as phishing with Gmail's Report phishing${m.userReported.at ? `, ${when(m.userReported.at)}` : ''}. No admin has answered it yet: answer it below (Review → Reported lists it).`
            : m.falseAlarm === true && m.releasedByUser && !m.markedBy ? 'Its reader moved it back to the Inbox, so it counts as safe for now. No admin has looked at it yet: answer it below.'
            : m.autoAnswered && m.autoAnswered.kind === 'near' ? `${nearAnswerWords(m)} Undo, or answer it again, if it isn't.`
            : m.falseAlarm === true && m.autoAnswered ? (m.autoAnswered.kind === 'campaign' ? `Marked safe automatically: ${m.markedBy || 'an admin'} dismissed its campaign as a false alarm.` : `Marked safe automatically: ${m.markedBy || 'an admin'} marked an identical email safe (Settings → Sender lists → Remembered answers).`)
            : m.falseAlarm === true ? `Marked safe by ${m.markedBy || 'an admin'}.` : m.falseAlarm === false ? (m.spam ? `Answered Spam by ${m.markedBy || 'an admin'}.` : m.spam === false ? `Answered Phishing by ${m.markedBy || 'an admin'}.` : `Answered Phishing or spam by ${m.markedBy || 'an admin'} (before Spam was its own answer).`)
            : m.unclear && m.markedBy ? `Answered Not sure by ${m.markedBy}: left as it is, and not used to train the AI.` : 'Not answered yet.';
        return [quiet ? null : h('button', { class: 'linkbtn back', type: 'button', onclick: back }, '← Back'),
            h(quiet ? 'h2' : 'h1', { class: quiet ? 'pasted-title' : null, text: m.subject || (pasted ? '(no subject)' : '(subject not stored)') }),
            h('p', { class: 'sub' }, 'From ', m.sender.address ? addr(m.sender.address, m.sender.name ? `${m.sender.name} <${m.sender.address}>` : m.sender.address) : (m.sender.name || 'an unknown sender'),
                ' to ', m.user ? addr(m.user) : '–', m.receivedAt ? `, ${when(m.receivedAt)}` : ''),
            h('div', { class: 'grid detail' },
                h('div', { class: 'grid' },
                    h('section', { class: 'card' }, h('h2', { text: 'What happened' }),
                        h('div', { class: `decision ${decisionClass}` }, h('b', { text: pasted ? (PASTED[m.action] || m.action) : m.state === 'released' ? (m.releasedByUser ? 'Moved back to the Inbox by the user' : `Moved back to the Inbox by ${m.releasedBy}`) : asKind(m) }), pasted || m.state === 'released' ? null : [kindTag(originalKindOf(m)), disagreeNote(m)], h('div', { text: m.state === 'released' ? `${when(m.releasedAt)}. It was moved because ${m.why}.` : m.why ? `Because ${m.why}.` : 'No sign of phishing from the checks or the AI.' }),
                            rescueToCheck ? h('div', { text: m.trigger === 'ai' && !(m.score >= 5) ? 'The AI flagged it as phishing. Make sure it is safe, or confirm phishing and warn the user.' : 'The checks flagged it. Make sure it is safe, or confirm phishing and warn the user.' }) : null),
                        h('div', { class: 'small muted', text: `${verdictText} ${m.markedBy ? `(${m.markedBy})` : ''}`.trim() }),
                        // (0.6.32) A pasted email with a training rule's header the rule didn't match: why.
                        pasted && (m.trainingMiss || []).length ? h('div', { class: 'alert warning' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                            h('div', { class: 'grow' }, h('b', { text: 'Not recognized as a training email. ' }), m.trainingMiss.map(x => `It has the "${x.name}" rule's header, but ${x.why}.`).join(' '), ' Settings → Phishing training: edit the rule.')) : null,
                        pasted ? null : recheckBox(m),
                        pasted ? null : rescanBox(m),
                        // (about moving, so not for an email the service didn't move: suspicious, or moved by an admin's decision)
                        m.evidence && !notMoved && !(m.heldMovedBy && !m.trigger) ? h('div', { class: 'small muted', text: m.evidence === 'strong' ? `Strong evidence: the rules flagged it, and ${(m.confirmedBy || []).join('; ')}. Moving its campaign is never paused for it.`
                            : m.evidence === 'admin' ? 'A copy found by an admin\'s search for a campaign.' : 'Weaker evidence: nothing outside the email confirms it, so moving its campaign\'s copies can pause for your decision (they stay in the Inbox meanwhile).' }) : null,
                        actions),
                    h('section', { class: 'card' }, h('h2', { text: 'Signs found' }), h('div', { class: 'sub', text: `The rule checks: score ${m.score === null || m.score === undefined ? '–' : m.score} (suspicious from 3, moved from 5).` }),
                        m.signals.length ? h('ul', { class: 'signals' }, m.signals.slice().sort((a, b) => b.weight - a.weight).map(sg => h('li', {}, h('span', { class: `weight ${sg.weight >= 3 ? 'high' : ''}`, text: String(sg.weight) }), h('span', { text: sg.text })))) : h('div', { class: 'empty', text: 'No signs.' })),
                    m.links && m.links.length ? h('section', { class: 'card' }, h('h2', { text: 'Links the checks found' }), h('ul', { class: 'signals' }, m.links.map(l => h('li', {}, h('span', { class: `weight ${l.severity === 'danger' ? 'high' : ''}`, text: l.severity === 'danger' ? '!' : '?' }), h('span', {}, h('div', { text: l.reason || '' }), h('div', { class: 'muted small', text: `${l.from ? `${l.from[0].toUpperCase()}${l.from.slice(1)}: ` : ''}${l.finalUrl && l.finalUrl !== l.url ? `${l.url} → ${l.finalUrl}` : l.url}` })))))) : null),
                h('div', { class: 'grid' },
                    h('section', { class: 'card' }, h('h2', { text: 'What the AI thought' }), aiNotTheCause(m), aiOpinion(m, ai, opts)),
                    h('section', { class: 'card' }, h('h2', { text: 'Details' }), h('dl', { class: 'kv' },
                        h('dt', { text: 'Sender check' }), h('dd', { text: m.auth ? `DMARC ${m.auth.dmarcException ? `${m.auth.dmarcException.was} (counted as verified by a DMARC exception: ${m.auth.dmarcException.kind === 'dkim' ? 'DKIM' : 'SPF'} ${m.auth.dmarcException.domain}${m.auth.dmarcException.shared ? ', a shared sending service' : ''})` : m.auth.dmarc || '–'}${m.auth.derived ? ` (worked out from ${m.auth.derived}: Gmail wrote no DMARC result)` : ''}${m.auth.arcForward ? ` (confirmed when it first reached ${m.auth.arcForward.by}, before ${m.auth.arcForward.list ? 'that mailing list sent it on' : 'it was forwarded inside your organization'}: Gmail kept that result, sealed (ARC). This ${m.auth.arcForward.list ? 'copy from the list' : 'forwarded copy'} itself failed: DMARC ${m.auth.arcForward.gmail.dmarc || '–'}, SPF ${m.auth.arcForward.gmail.spf || '–'}, DKIM ${m.auth.arcForward.gmail.dkim || '–'})` : ''}, SPF ${m.auth.spf || '–'}, DKIM ${m.auth.dkim || '–'}` : 'not recorded' }),
                        h('dt', { text: 'What moved it' }), h('dd', { text: m.trigger ? ({ rules: 'Rules', ai: 'AI score', 'rules+ai': 'Rules and AI', admin: 'An admin marked its campaign Phishing, and the search for its copies found it' })[m.trigger] || m.trigger : m.state === 'moved' && m.heldMovedBy ? `none: ${m.heldMovedBy} confirmed it as phishing` : 'none' }),
                        adultRow(m),
                        h('dt', { text: 'Mode when it arrived' }), h('dd', { text: m.mode === 'enforce' ? 'Enforce (moves mail)' : m.mode === 'monitor' ? 'Monitor (moves nothing)' : (m.mode || '–') }),
                        h('dt', { text: 'Looked up' }), h('dd', { text: m.checks ? [m.checks.cloudflare ? `Cloudflare: ${m.checks.cloudflare} site${m.checks.cloudflare === 1 ? '' : 's'}` : '', m.checks.safeBrowsing ? `Safe Browsing: ${m.checks.safeBrowsing} link${m.checks.safeBrowsing === 1 ? '' : 's'}` : '', m.checks.lists ? 'phishing lists' : '', m.checks.ages ? `site age: ${m.checks.ages}` : '', m.checks.notChecked ? `${m.checks.notChecked} not checked` : ''].filter(Boolean).join(' · ') || 'nothing to look up' : 'offline checks only' }),
                        h('dt', { text: 'Attachments' }), h('dd', { text: m.attachments && m.attachments.length ? m.attachments.map(a => a.name || a.type).join(', ') : 'none' }),
                        // What the attachment checks found (0.5.34): a QR code's site, a form, a script…
                        m.attachmentFindings && m.attachmentFindings.length ? [h('dt', { text: 'Found in them' }), h('dd', {}, h('ul', { class: 'plain-list' }, m.attachmentFindings.map(f => h('li', { text: f.what }))))] : null,
                        idRow('Message-ID', m.rfc822MessageId, 'Investigate in Google Admin copies it and opens Google Admin\'s security investigation tool in a new tab: there, choose Gmail messages, then Message ID → Is, paste and press Search (your admin role needs access to the tool). It also works in Admin console → Reporting → Email log search (Message ID). Copy for Vault gives Google Vault\'s search for it (rfc822msgid:…).',
                            m.rfc822MessageId ? [copyButton(vaultQuery(m.rfc822MessageId), 'Vault search', 'Copy for Vault'), investigateLink(m.rfc822MessageId)] : []),
                        pasted ? null : idRow('Gmail ID', m.messageId, 'The Gmail API\'s id of this copy, in this mailbox.'),
                        h('dt', { text: 'Checked' }), h('dd', { text: when(m.processedAt) })))))];
    }

    // --- Mail → Check an email: what the service would decide for a reported email -----------------------
    async function check() {
        const area = h('textarea', { class: 'paste', rows: 10, spellcheck: 'false', 'aria-label': 'The email\'s original',
            placeholder: 'In Gmail, open the email, then ⋮ → Show original → Copy to clipboard, and paste it here. Or choose a saved .eml file below.' });
        const file = h('input', { type: 'file', accept: '.eml,message/rfc822,text/plain', 'aria-label': 'An .eml file' });
        const out = h('div', { class: 'check-result', 'aria-live': 'polite' });
        const run = async (raw) => {
            if (!raw.trim()) { toast('Paste the email\'s original first, or choose an .eml file.'); return; }
            acting++; const bt = busyStart();
            out.textContent = '';
            out.append(h('div', { class: 'muted', text: 'Checking…' }));
            try {
                const { result } = await api('/api/check', { method: 'POST', body: { raw } });
                out.textContent = '';
                out.append(...[].concat(emailView(result)).flat(Infinity).filter(Boolean));
            } catch (e) {
                out.textContent = '';
                out.append(h('div', { class: 'alert critical', role: 'alert' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '⚠️' }), h('div', {}, h('b', { text: 'Couldn\'t check it. ' }), e.message)));
            } finally { acting--; busyEnd(bt); }
        };
        file.addEventListener('change', async () => {
            const f = file.files && file.files[0];
            if (!f) return;
            if (f.size > 10 * 1024 * 1024) { toast('That file is over 10 MB.'); return; }
            run(await f.text());
        });
        return [h('h1', { text: 'Check an email' }),
            h('p', { class: 'sub', text: 'What the service would decide for an email someone reported, and why: judged as on arrival, in the current mode, with the same lookups. Nothing is stored, moved or counted; Activity notes that you checked one.' }),
            h('section', { class: 'card' }, area, h('div', { class: 'actions' }, h('button', { class: 'btn primary', type: 'button', onclick: () => run(area.value) }, 'Check the pasted email'),
                // (0.6.39) The file picker as a plain button that says what it does.
                h('label', { class: 'btn file-btn' }, file, 'Or choose a saved .eml file…'))),
            out];
    }

    // The model in use, and, when others scored some of the period's emails (before an upgrade), which.
    function modelLine(d) {
        const now = d.current || d.model || 'unknown';
        const models = d.models || [];
        if (!models.length || (models.length === 1 && models[0].model === now)) return `Model in use: ${now}.`;
        const total = models.reduce((n, m) => n + m.count, 0);
        return `Model in use: ${now}. The scores above for these ${num(total)} emails came from ${models.map(m => `${m.model} (${num(m.count)})`).join(', ')}: emails are scored on arrival, and keep the score the model in use then gave them.`;
    }
    // (0.6.143) The rules' signs and link findings on the emails admins answered: false alarms beside confirmed phishing.
    function signsCard(sg) {
        if (!sg || !(sg.falseAlarms + sg.phishing + sg.spam)) return null;
        const share = (r) => (sg.falseAlarms ? r.falseAlarms / sg.falseAlarms : 0);
        return h('section', { class: 'card' }, h('h2', { text: 'Signs on false alarms' }),
            h('div', { class: 'sub', text: `The rules' signs and link findings on the emails answered in this period: ${num(sg.falseAlarms)} false alarm${sg.falseAlarms === 1 ? '' : 's'}, ${num(sg.phishing)} confirmed phishing, ${num(sg.spam)} spam. A sign found mostly on false alarms, and rarely on phishing, is the rules' doing, not the AI's: worth reporting.` }),
            h('div', { class: 'table-wrap' }, dataTable([
                { name: 'Sign', get: r => r.label }, { name: 'Group', get: r => r.group },
                { name: 'False alarms', num: true, get: r => num(r.falseAlarms) }, { name: 'Of all false alarms', num: true, get: r => pct(share(r), 0) },
                { name: 'Phishing', num: true, get: r => num(r.phishing) }, { name: 'Spam', num: true, get: r => num(r.spam) }], sg.rows)));
    }
    async function health() {
        const d = await api(`/api/health?days=${days}`);
        const reviewedRate = d.reviewed ? d.falseAlarms / d.reviewed : 0;
        return [h('h1', { text: 'Model health' }), h('p', { class: 'sub', text: 'Whether the move rules are right: how often each kind of move had to be undone. Use this to choose the AI move level (Settings → Policy).' }),
            h('div', { class: 'grid kpis' }, kpi('Moved back by users', num(d.userReleased || 0), 'Not spam, or dragged to the Inbox'), kpi('Reviewed', num(d.reviewed), 'moved back, marked or confirmed'), kpi('Confirmed phishing', num(d.confirmed), d.spam != null ? `${num(d.spam)} more answered Spam` : ''), kpi('False alarms', num(d.falseAlarms), d.reviewed ? `${pct(reviewedRate, 1)} of reviewed` : ''), kpi('AI move level', pct(d.threshold), 'Settings → Policy')),
            h('div', { class: 'grid' },
                h('section', { class: 'card' }, h('h2', { text: 'Recorded emails by AI score' }), h('div', { class: 'sub', text: 'Each column is a 10-point range of the model\'s score; hover for how many were moved back.' }), h('div', { class: 'chart' }, histogram(d.buckets, d.threshold))),
                h('section', { class: 'card' }, h('h2', { text: 'Moves taken back, by what moved them' }), h('div', { class: 'sub', text: 'Moved back ÷ moved. A high rate for "AI score" alone means the AI move level is too low (Settings → Policy).' }),
                    dataTable([{ name: 'What moved it', get: r => r.label }, { name: 'Moved', num: true, get: r => num(r.moved) }, { name: 'Moved back', num: true, get: r => num(r.released) }, { name: 'By users', num: true, get: r => num(r.byUser || 0) }, { name: 'Rate', num: true, get: r => pct(r.rate, 1) }], d.byTrigger),
                    h('p', { class: 'small muted', text: modelLine(d) }))),
            togetherCard(d), signsCard(d.signs),
            // (0.6.161) Settings → Policy → Landing page: how many pages were read today (their signs are measured above).
            d.landing && d.landing.on ? h('p', { class: 'small muted' }, `Landing pages read today: ${num(d.landing.today || 0)}${d.landing.follow === 'off' ? ' (Follow links is off, so none are read)' : ''}. Their signs (landing …) weigh 0 and are counted in Signs on false alarms. `, h('a', { href: '#/settings', text: 'Settings → Policy → Landing page' })) : null,
            h('p', { class: 'small muted' }, 'The signs\' points as your answers would set them (a proposal): ', h('a', { href: '#/weights', text: 'Health → Proposed weights' }), '. Examples for retraining the AI model: ', h('a', { href: '#/trainingexport', text: 'Health → Retraining examples' }), '.')];
    }
    // (0.6.195) Health → Combined score: the combined score in preview (src/combined.js) beside today's verdicts. Judges nothing.
    async function combinedPage() {
        const days = Number(new URLSearchParams((location.hash.split('?')[1] || '')).get('days')) || 14;
        const d = await api(`/api/combined?days=${days}`);
        const WORDS = { move: 'Moved / would move', spam: 'Spam', suspicious: 'Suspicious', none: 'Left alone' };
        const CH = { links: 'links to a site it never used', reply: 'a new Reply-To', attach: 'a first attachment', dkim: 'another signing domain', via: 'another mail service', fanout: 'sent to 10+ of your people', fanoutWide: 'sent to 30+ of your people' };
        const KIND = { company: 'company Gmail confirmed', personal: 'personal account', unconfirmed: 'sender Gmail couldn\'t confirm', inside: 'inside' };
        const head = [h('div', { class: 'page-head' }, h('div', { class: 'title-row' }, h('h1', { text: 'Combined score' }), h('span', { class: 'svc-badge info' }, h('b', { text: 'Preview' }))),
                h('div', { class: 'head-tools' }, h('label', { class: 'small' }, 'Days ', h('select', { onchange: (e) => go(`#/combined?days=${e.target.value}`) }, [7, 14, 35].map(n => h('option', { value: n, selected: n === d.days ? '' : null, text: String(n) })))),
                    // (0.6.232) CSV: every email counted, one row each (the server's, no 80-row limit); JSON: this page's numbers.
                    d.setting === 'off' ? null : downloads(csvLink(`/api/combined.csv?days=${d.days}`, 'Every email counted here, one row each: what today\'s checks and the combined score made of it'),
                        saveJson(`spruce-combined-score-${d.days}d-${new Date().toISOString().slice(0, 10)}.json`, d, 'This page\'s numbers and lists as a JSON file')))),
            h('div', { class: 'alert warning', role: 'note' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                h('div', { class: 'grow' }, h('b', { text: 'A preview: it decides nothing. ' }), 'Every email is still judged by today\'s checks. This page shows what one combined judgment would do instead, so you can compare before anyone turns it on.')),
            h('p', { class: 'sub', text: 'Today the rules and the AI each decide on their own, and the stronger one wins. The combined score weighs them together with a third question: does this email act like its sender normally does? A known sender suddenly linking to a site it never used, adding a Reply-To or writing to many of your people at once is how a taken-over account looks, even when every sender check passes. The AI counts fully where it reads well (senders Gmail couldn\'t confirm, and a known sender whose mail changed) and hardly at all for a known sender writing the way it always does.' })];
        if (d.setting === 'off') return [...head, h('p', { class: 'muted', text: 'It is turned off (COMBINED_SCORE=off).' })];
        if (!d.withShadow) return [...head, h('section', { class: 'card' }, h('p', { text: `No email has a combined score yet: it is worked out from this version on. ${num(d.recorded)} email${d.recorded === 1 ? '' : 's'} recorded in the last ${d.days} days were judged before it.` }))];
        const a = d.answered;
        const row = (name, o, good) => h('tr', {}, h('td', { text: name }), h('td', { text: num(o.n) }),
            h('td', { text: `${num(o.movedToday)} → ${num(o.movedCombined)}` }), h('td', { text: `${num(o.flaggedToday)} → ${num(o.flaggedCombined)}` }),
            h('td', { text: `${num(o.spamToday)} → ${num(o.spamCombined)}` }),
            h('td', { class: 'small', text: `${num(o.newlyFlagged)} newly flagged, ${num(o.noLongerFlagged)} no longer` }));
        const answeredCard = h('section', { class: 'card' }, h('h2', { text: 'On the emails your admins answered' }),
            h('p', { class: 'sub', text: 'Who is right: fewer Safe emails flagged and moved is better; fewer Phishing emails flagged or moved is worse. "Flagged" is moved or suspicious as phishing; Spam is its own outcome (moved as spam), counted apart.' }),
            a.phishing.n + a.safe.n + a.spam.n ? h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Answer', 'Emails', 'Moved: today → combined', 'Flagged: today → combined', 'Spam: today → combined', 'Changed'].map(t => h('th', { text: t })))),
                h('tbody', {}, row('Phishing', a.phishing), a.takeover && a.takeover.n ? row('… taken over', a.takeover) : null, row('Safe (false alarms)', a.safe), row('Spam', a.spam)))) : h('p', { class: 'muted', text: 'No email with a combined score has been answered yet.' }));
        const m = d.matrix;
        const matrixCard = h('section', { class: 'card' }, h('h2', { text: `Every email recorded (${num(d.withShadow)})` }),
            h('p', { class: 'sub', text: 'Rows: today\'s verdict. Columns: the combined score\'s. The diagonal is where they agree. Promotional mail counts as left alone (from 0.6.233).' }),
            // (0.6.233) What your lists and answers decided: the combined score would apply them as today's checks do.
            Object.keys(d.decided || {}).length ? h('p', { class: 'small muted', text: `Not compared: ${Object.entries(d.decided).map(([k, n]) => `${num(n)} ${({ 'spam-senders': 'on your Spam senders', promotional: 'from promotional senders answered Spam', learned: 'by spam learning', answer: 'answered the same way as an earlier answer' })[k] || k}`).join(', ')}. Your lists and answers decide these, and the combined score would apply them just as today\'s checks do.` }) : null,
            h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', { text: 'Today \\ combined' }), ['move', 'spam', 'suspicious', 'none'].map(v => h('th', { text: WORDS[v] })))),
                h('tbody', {}, ['move', 'spam', 'suspicious', 'none'].map(t => h('tr', {}, h('th', { text: WORDS[t] }), ['move', 'spam', 'suspicious', 'none'].map(v => h('td', { class: t === v ? 'muted' : null, text: num(m[t][v]) }))))))));
        const u = d.unrecorded;
        const unrecCard = h('section', { class: 'card' }, h('h2', { text: 'On the mail today\'s checks leave alone' }),
            h('p', { class: 'sub', text: `Nothing is recorded about an ordinary email, so a sample is kept as numbers only: one in ${u.sampleEvery}, and every one the combined score would flag (with its mailbox, Gmail's message id and the sender's domain, to look it up). This is what it would add that today\'s checks don\'t catch, and what new false alarms would cost.` }),
            // (0.6.233) Rows of the sample that couldn't be kept (Activity says when).
            u.dropped ? h('div', { class: 'alert warning small', role: 'note' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }), h('div', { class: 'grow', text: `${num(u.dropped)} row${u.dropped === 1 ? '' : 's'} of the sample couldn't be kept in these ${d.days} days (more mail than the service keeps, or the database refused them): the numbers per 1,000 rest on fewer emails.` })) : null,
            u.sampled ? h('p', { text: `${num(u.sampled)} sampled: per 1,000 such emails it would flag ${u.flagsPer1000} as suspicious, move ${u.movesPer1000} and call ${u.spamPer1000 === undefined ? 0 : u.spamPer1000} spam.` }) : h('p', { class: 'muted', text: 'No sample yet (written every 10 minutes).' }),
            u.extra.length ? h('div', { class: 'table-wrap row-cards' }, h('table', {}, h('thead', {}, h('tr', {}, ['Day', 'Mailbox', 'Sender', 'Combined', 'Why'].map(t => h('th', { text: t })))),
                h('tbody', {}, u.extra.map(x => h('tr', {}, h('td', { 'data-label': 'Day', text: x.day }), h('td', { 'data-label': 'Mailbox', text: x.user }), h('td', { 'data-label': 'Sender', text: x.sender }),
                    h('td', { 'data-label': 'Combined', text: `${WORDS[x.verdict]} (${x.L})` }),
                    h('td', { 'data-label': 'Why', class: 'small', text: [KIND[x.kind] || x.kind, typeof x.ai === 'number' ? `AI ${Math.round(x.ai * 100)}%` : '', ...x.changes.map(c => CH[c] || c), ...Object.keys(x.groups)].filter(Boolean).join(' · ') }))))))
                : h('p', { class: 'muted', text: 'None it would flag so far.' }));
        const ch = Object.entries(d.changes).sort((x, y) => y[1].all - x[1].all);
        const changeCard = h('section', { class: 'card' }, h('h2', { text: 'Changes from a sender\'s usual mail' }),
            ch.length ? h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['What changed', 'Emails', 'Answered Phishing', 'Answered taken over', 'Answered Safe'].map(t => h('th', { text: t })))),
                h('tbody', {}, ch.map(([k, v]) => h('tr', {}, h('td', { text: CH[k] || k }), h('td', { text: num(v.all) }), h('td', { text: num(v.phishing) }), h('td', { text: num(v.takeover || 0) }), h('td', { text: num(v.safe) }))))))
                : h('p', { class: 'muted', text: 'No recorded email from a known sender changed its usual way of mailing.' }));
        const diffCard = h('section', { class: 'card' }, h('h2', { text: `Where they disagree (${num(d.differCount)})` }),
            h('p', { class: 'sub', text: `Answered emails first${d.differCount > 30 ? '; the first 30 shown' : ''}. "Score" is the combined evidence: suspicious from 1, moved from 3.` }),
            d.differ.length ? h('div', { class: 'table-wrap row-cards' }, h('table', {}, h('thead', {}, h('tr', {}, ['Sender', 'Today', 'Combined', 'Answer', 'Score', 'Why'].map(t => h('th', { text: t })))),
                h('tbody', {}, d.differ.slice(0, 30).map(x => h('tr', {}, h('td', { 'data-label': 'Sender' }, h('a', { href: `#/message?${q({ key: x.key })}`, text: x.sender || '(open)' })),
                    h('td', { 'data-label': 'Today', text: WORDS[x.today] }), h('td', { 'data-label': 'Combined', text: WORDS[x.combined] }), h('td', { 'data-label': 'Answer', text: x.answer || '–' }),
                    h('td', { 'data-label': 'Score', text: String(x.L) }),
                    h('td', { 'data-label': 'Why', class: 'small', text: [KIND[x.kind] || x.kind, `sender ${x.parts.prior}`, `rules ${x.parts.clues}`, `AI ${x.parts.ai}${typeof x.ai === 'number' ? ` (${Math.round(x.ai * 100)}%)` : ''}`, x.parts.change ? `change ${x.parts.change}` : '', ...x.changes.map(c => CH[c] || c), ...x.proof].filter(Boolean).join(' · ') }))))))
                : h('p', { class: 'muted', text: 'They agree on every email.' }));
        // (0.6.198) The emails answered as a real account taken over: what each judgment made of them.
        const tks = d.takeovers || [];
        const takeoverCard = h('section', { class: 'card' }, h('h2', { text: `Real accounts taken over (${num(d.takeoverCount || 0)})` }),
            h('p', { class: 'sub', text: 'Emails your admins answered Phishing with "from a real account that was taken over" ticked. Every sender check passes for them, so only a change from how the sender normally writes, or the AI, can find them: this is what the combined score is meant to catch.' }),
            tks.length ? h('div', { class: 'table-wrap row-cards' }, h('table', {}, h('thead', {}, h('tr', {}, ['Sender', 'Today', 'Combined', 'Score', 'What changed'].map(t => h('th', { text: t })))),
                h('tbody', {}, tks.slice(0, 30).map(x => h('tr', {}, h('td', { 'data-label': 'Sender' }, h('a', { href: `#/message?${q({ key: x.key })}`, text: x.sender || '(open)' })),
                    h('td', { 'data-label': 'Today', text: WORDS[x.today] }), h('td', { 'data-label': 'Combined', text: WORDS[x.combined] }), h('td', { 'data-label': 'Score', text: String(x.L) }),
                    h('td', { 'data-label': 'What changed', class: 'small', text: [...x.changes.map(c => CH[c] || c), typeof x.ai === 'number' ? `AI ${Math.round(x.ai * 100)}%` : ''].filter(Boolean).join(' · ') || 'nothing' }))))))
                : h('p', { class: 'muted', text: 'None answered yet. When a sender you know turns out to be a taken-over account, tick "from a real account that was taken over" with the Phishing answer (Review, or the email\'s page).' }));
        const v = d.values;
        const how = h('details', { class: 'card' }, h('summary', { text: 'How it is worked out (starting values)' }),
            h('ul', { class: 'small' },
                h('li', { text: `Start by sender: ${Object.entries(v.prior).map(([k, x]) => `${KIND[k] || k} ${x}`).join(', ')}; a first email from the address adds a little.` }),
                h('li', { text: `Proof decides alone (a sender on a threat list, a look-alike of your domain or a company you deal with, headers a mail program writes once repeated, your Lumu incidents). Every other sign is a clue: related clues count once, each point ${v.cluePerPoint}, and one clue never moves an email alone: that needs a second, unrelated kind of evidence (another clue, the AI, or a change from the sender's usual mail).` }),
                h('li', { text: 'Spam evidence (Spamhaus\'s spam list, a mail system\'s spam mark, a bulk tool\'s marks, padded filler, the AI\'s spam answer for a sender Gmail couldn\'t confirm) adds no phishing points: it leads to Spam when nothing points at phishing.' }),
                h('li', { text: `The AI: its evidence times how far it is trusted here: ${Object.entries(v.aiTrust).map(([k, x]) => `${k} ${x}`).join(', ')}. A low AI score counts at most a little against.` }),
                h('li', { text: `Change from the sender's usual mail: ${Object.entries(v.change).map(([k, x]) => `${CH[k] || k} +${x}`).join(', ')}; an answer in a conversation the reader wrote in counts against.` }),
                h('li', { text: `Suspicious from ${v.suspiciousAt}, moved from ${v.moveAt}. Mail from inside is never moved on the AI or a change alone.` }),
                h('li', { text: 'These are starting values, not findings: they change only in a later version, on what this page shows.' })));
        return [...head, answeredCard, takeoverCard, matrixCard, unrecCard, changeCard, diffCard, how];
    }

    // (0.6.160) Health → Proposed weights: the rule signs' points as the admins' answers would set them (src/dashboard/weights.js).
    // A proposal only: nothing that judges email reads it; a later version, made by the maintainer, may apply new weights.
    // (0.6.198) "kind@points": one level of a sign with several (fitted apart).
    const weightLabel = (k) => { const m = /^(.*)@(-?[\d.]+)$/.exec(String(k)); if (m) return `${weightLabel(m[1])}, at ${m[2]} points`; return /^other:/.test(k) ? `${k.slice(6)} (signs without a name)` : String(k).replace(/-/g, ' '); };
    const pts = (x) => (x === null || x === undefined ? '–' : String(Math.round(x * 10) / 10));
    const CHANGE_WORDS = { keep: 'Keep', raise: 'Raise', lower: 'Lower', unknown: '–' };
    const faWords = (n) => `${num(n)} false alarm${n === 1 ? '' : 's'}`;
    async function weightsPage() {
        const { proposal: p } = await api('/api/weights');
        const again = h('button', { class: 'btn', type: 'button', onclick: postButton('/api/weights', () => ({}), () => 'Worked out again from the answers.') }, 'Work it out again');
        // (0.6.167) The proposal and the answered emails it rests on, as a file (no text, address, domain, date or who answered).
        const download = MEMORY ? null : h('a', { class: 'btn', href: '/api/weights.json', download: '', title: 'The proposal and the answered emails it rests on (each one\'s answer, signs and points, AI score and kind of sender; no text, address, domain, date or who answered), to review it or try other weights.' }, 'Download JSON');
        const head = [pageHead('Proposed weights', downloads(download)),
            h('div', { class: 'alert warning', role: 'note' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                h('div', { class: 'grow' }, h('b', { text: 'A proposal: nothing changes until the maintainer applies new weights in a later version. ' }),
                    'Every email is still judged with today\'s points; this page only shows what your admins\' answers say the points should be.')),
            h('p', { class: 'sub', text: `Each rule sign adds points (suspicious from 3, moved from 5). Here they are learned from the emails your admins answered (the last ${num(p.days || 0)} days): Phishing against Safe, with the AI score and the kind of sender taken into account, so a sign that is mostly on false alarms gets fewer points and one that is only on phishing gets more. Worked out again every day when the page is opened, or now with the button.` })];
        // (0.6.164) What it rests on: the answers of the last ANSWERS_LOG_DAYS (the records kept, and the answers log for older ones).
        const restsOn = `It rests on ${num((p.answers !== undefined ? p.answers : p.phishing + p.safe) || 0)} answered email${(p.answers !== undefined ? p.answers : p.phishing + p.safe) === 1 ? '' : 's'} (Phishing or Safe, each once) of the last ${num(p.days || 0)} days${p.fromLog ? `: ${num(p.fromLog)} of them from the answers log only (their records, kept ${num(p.recordDays || 0)} days, are gone${p.oldestFromLog ? `; the oldest answered ${when(p.oldestFromLog)}` : ''})` : ''}.`;
        const foot = h('p', { class: 'small muted' }, `Worked out ${when(p.at)}${p.by ? ` by ${p.by}` : ''}. ${restsOn} How many days: `, h('a', { href: '#/settings', text: 'Settings → Policy → Answers kept for Proposed weights' }), '. ', again);
        const left = p.left || {};
        // (0.6.256) Which checks judged the answers, and those whose signs' points changed since (left out of the fit).
        const bl = p.byLevel, st = p.stale;
        const levelText = bl ? `Judged by which checks: ${num(bl.recent.phishing)} Phishing and ${num(bl.recent.safe)} Safe by the recent checks (level ${bl.recentFrom} or later; today's is ${bl.level}), ${num(bl.older.phishing)} and ${num(bl.older.safe)} by older ones, ${num(bl.unknown.phishing)} and ${num(bl.unknown.safe)} from before checks levels were recorded. Answers judged by older checks may describe signs that work differently today.` : '';
        const staleText = st && st.phishing + st.safe ? `Left out because a sign's points changed since they were judged: ${num(st.phishing)} Phishing and ${num(st.safe)} Safe (${st.signs.slice(0, 8).map(x => `${weightLabel(x.key)} ${num(x.n)}${x.unknown ? ', points today not known' : ''}`).join('; ')}). Their AI scores still count for the AI's line.` : '';
        const levelNote = levelText || staleText ? h('p', { class: 'small muted', text: [levelText, staleText].filter(Boolean).join(' ') }) : null;
        const leftText = `Left out: ${num(left.spam)} Spam answer${left.spam === 1 ? '' : 's'} (spam isn't phishing), ${num(left.auto)} answered by themselves (remembered answers, near copies, a dismissed campaign), ${num(left.notSure)} Not sure, ${num(left.readerOnly)} moved back by their readers with no admin answer, and ${num(left.copies)} other copies of an email already counted.`;
        if (!p.enough) {
            return [head, h('div', { class: 'grid kpis' }, kpi('Answered Phishing', num(p.phishing), `at least ${p.minimums.perAnswer} needed`), kpi('Answered Safe', num(p.safe), `at least ${p.minimums.perAnswer} needed`)),
                h('section', { class: 'card' }, h('h2', { text: 'Not enough answers yet' }), h('p', { text: p.why }), h('p', { class: 'small muted', text: `Answer emails in Review (Phishing, Spam or Safe (false alarm)): each one helps. ${leftText}` }), levelNote), foot];
        }
        const e = p.effect, change = (a, b) => (b === a ? '0' : `${b > a ? '+' : '−'}${num(Math.abs(b - a))}`);
        const effectRows = [
            { name: 'Answered Phishing moved', now: e.phishing.movedNow, after: e.phishing.movedAfter, detail: `${num(e.phishing.newlyMoved)} more moved, ${num(e.phishing.noLongerMoved)} no longer moved` },
            { name: 'Answered Phishing at least suspicious', now: e.phishing.flaggedNow, after: e.phishing.flaggedAfter, detail: `${num(e.phishing.newlyFlagged)} more caught, ${num(e.phishing.noLongerFlagged)} missed` },
            { name: 'Answered Safe moved (false alarms)', now: e.safe.movedNow, after: e.safe.movedAfter, detail: `${num(e.safe.noLongerMoved)} fewer, ${num(e.safe.newlyMoved)} new` },
            { name: 'Answered Safe at least suspicious', now: e.safe.flaggedNow, after: e.safe.flaggedAfter, detail: `${num(e.safe.noLongerFlagged)} fewer, ${num(e.safe.newlyFlagged)} new` }];
        const ctxWords = { personal: 'A personal free-mail account', unconfirmed: 'A sender Gmail couldn\'t confirm', inside: 'Inside the organization', rarer: 'Signs with too few answers, per point' };
        return [head,
            h('div', { class: 'grid kpis' }, kpi('Answered Phishing', num(p.phishing), 'each email once'), kpi('Answered Safe', num(p.safe), 'each email once'),
                kpi('Signs with a proposal', num(p.signs.length), `seen on ${p.minimums.perSign}+ answered emails`), kpi('Spam answers', num(left.spam), 'left out of the fit')),
            levelNote,
            h('section', { class: 'card' }, h('h2', { text: 'Signs: today\'s points and the proposal' }),
                h('div', { class: 'sub', text: `The interval is where the proposed points fall in 95% of ${num(p.boot)} resamples of the answers (copies of one email drawn together): a narrow one rests on many answers that agree. "Keep": today's points are inside the interval. "Answers" counts the answered emails with the sign.` }),
                dataTable([
                    { name: 'Sign', get: r => `${weightLabel(r.key)}${r.measured ? ' (measured, not counted yet)' : ''}`, sort: r => weightLabel(r.key) },
                    { name: 'Points today', num: true, get: r => (r.currentRange ? `${pts(r.current)} (${pts(r.currentRange[0])}–${pts(r.currentRange[1])})` : pts(r.current)), sort: r => r.current },
                    { name: 'Proposed', num: true, get: r => `${pts(r.proposed)}${r.interval ? ` (${pts(r.interval[0])}–${pts(r.interval[1])})` : ''}`, sort: r => r.proposed },
                    { name: 'Change', get: r => CHANGE_WORDS[r.change] || r.change },
                    { name: 'Answers', num: true, get: r => num(r.n), sort: r => r.n }, { name: 'Phishing', num: true, get: r => num(r.phishing), sort: r => r.phishing }, { name: 'Safe', num: true, get: r => num(r.safe), sort: r => r.safe },
                    // (0.6.196) How often the sign is on the mail today's checks leave alone (the combined score's sample).
                    ...(p.ordinary ? [{ name: 'Per 1,000 left alone', num: true, get: r => String(r.ordinaryPer1000 || 0), sort: r => r.ordinaryPer1000 || 0 }] : []),
                    // (0.6.257) The second fit's points, with the mail left alone as genuine (below).
                    ...(p.withOrdinary ? [{ name: 'With mail left alone', num: true, get: r => (typeof r.withOrdinary === 'number' ? pts(r.withOrdinary) : '–'), sort: r => r.withOrdinary || 0 }] : [])], p.signs)),
            // (0.6.168) The proposal as a whole, by its held-out effect: a warning when it would move more Safe or catch fewer Phishing.
            // (0.6.256) Worse: it would miss phishing or move more genuine mail; mixed: more genuine mail flagged somewhere, fewer elsewhere.
            p.verdict && (p.verdict.kind === 'worse' || p.verdict.kind === 'mixed') ? h('div', { class: 'alert warning', role: 'note' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                h('div', { class: 'grow' }, h('b', { text: p.verdict.kind === 'worse' ? 'Not worth taking as a whole. ' : 'A trade-off, not an improvement. ' }),
                    `On held-out answers and the mail left alone, these points would ${[p.verdict.fewerCaught ? 'catch fewer answered Phishing' : '', p.verdict.moreMoved ? 'move more genuine mail' : '', p.verdict.moreFlagged ? 'flag more genuine mail somewhere' : ''].filter(Boolean).join(', ')}${p.verdict.fewerFalse ? ', while flagging or moving fewer genuine emails elsewhere' : ''} (Expected effect below). Single signs whose interval is clearly away from today's points can still be worth changing.`)) : null,
            h('section', { class: 'card spaced' }, h('h2', { text: 'Expected effect' }),
                h('div', { class: 'sub', text: `How the answered emails would be judged with the proposed points, compared with today's. Measured on held-out answers: each email judged with points worked out without it (${e.folds}-fold cross-validation), not on the answers the points were fitted to. Only the rule points change here; the AI lines stay as they are (${pct(p.aiSuspicious)} suspicious, ${pct(p.aiThreshold)} moved).` }),
                dataTable([{ name: 'Answered emails', get: r => r.name }, { name: 'Today', num: true, get: r => num(r.now) }, { name: 'With the proposal', num: true, get: r => num(r.after) },
                    { name: 'Change', num: true, get: r => change(r.now, r.after) }, { name: 'Which', get: r => r.detail }], effectRows),
                // (0.6.196) And on the mail nobody answers: what the proposal would add there (false alarms nobody has seen yet).
                p.ordinary ? h('p', { class: 'small', text: `On the mail today's checks leave alone (${num(p.ordinary.sampled)} sampled, one in 20, numbers only): per 1,000 such emails the proposal would flag ${p.ordinary.newlyFlagged} and move ${p.ordinary.newlyMoved} that today's points leave alone (flagged in all: ${p.ordinary.flaggedNow} today, ${p.ordinary.flaggedAfter} with the proposal). Most of that mail is genuine, so these are mostly new false alarms.` })
                    : h('p', { class: 'small muted', text: 'No sample of the mail today\'s checks leave alone yet (Health → Combined score keeps one): what the proposal would add to ordinary mail can\'t be measured yet.' })),
            // (0.6.257) The second fit: the mail nobody answers counted as genuine, beside the answered Safe.
            p.withOrdinary ? (() => {
                const w = p.withOrdinary, we = w.effect, vk = w.verdict ? w.verdict.kind : null;
                const VW = { worse: 'Not worth taking as a whole', mixed: 'A trade-off', better: 'Better on every count', same: 'No change' };
                return h('section', { class: 'card spaced' }, h('h2', { text: 'With the mail left alone counted as genuine' }),
                    h('div', { class: 'sub', text: `Only flagged mail gets answered, so the answered Safe emails are today's false alarms, and a sign that caused them can look like evidence of genuine mail. This second fit also counts the mail today's checks leave alone (${num(w.sampled)} emails from the combined score's sample, one in 20) as genuine, together as much as the answered Safe (each counts ${w.weightEach}). Its points are in the signs' table ("With mail left alone"). Measured on the same held-out answers; the mail left alone is in every fold's training part, so its own numbers below are not held out.` }),
                    vk ? h('p', {}, h('b', { text: `${VW[vk] || vk}. ` }), (([w.verdict.fewerCaught ? 'it would catch fewer answered Phishing' : '', w.verdict.moreMoved ? 'it would move more genuine mail' : '', w.verdict.moreFlagged ? 'it would flag more genuine mail somewhere' : '', w.verdict.fewerFalse ? 'it would flag or move fewer genuine emails somewhere' : ''].filter(Boolean).join('; ') || 'nothing changes') + '.').replace(/^./, c => c.toUpperCase())) : null,
                    dataTable([{ name: 'Answered emails', get: r => r.name }, { name: 'Today', num: true, get: r => num(r.now) }, { name: 'With these points', num: true, get: r => num(r.after) }, { name: 'Change', num: true, get: r => change(r.now, r.after) }], [
                        { name: 'Answered Phishing moved', now: we.phishing.movedNow, after: we.phishing.movedAfter }, { name: 'Answered Phishing at least suspicious', now: we.phishing.flaggedNow, after: we.phishing.flaggedAfter },
                        { name: 'Answered Safe moved (false alarms)', now: we.safe.movedNow, after: we.safe.movedAfter }, { name: 'Answered Safe at least suspicious', now: we.safe.flaggedNow, after: we.safe.flaggedAfter }]),
                    w.ordinary ? h('p', { class: 'small', text: `On the mail left alone, per 1,000: it would flag ${w.ordinary.newlyFlagged} and move ${w.ordinary.newlyMoved} that today's points leave alone (flagged in all: ${w.ordinary.flaggedNow} today, ${w.ordinary.flaggedAfter} with these points).` }) : null);
            })() : null,
            h('section', { class: 'card spaced' }, h('h2', { text: 'The AI\'s move line, by sender' }),
                h('div', { class: 'sub', text: `For each kind of sender, a line that keeps false alarms (answered Safe at or above it) at today's count or fewer while catching at least as many answered Phishing as today's ${pct(p.aiThreshold)}. Chosen by ${p.folds}-fold cross-validation: in each fold, the middle of the range of such lines on the other answers, then measured on the held-out answers; the proposal is the folds' median line. The counts are the held-out ones (each fold's own line), summed over the folds. One line for everyone is all Settings → Policy has today.${p.model ? ` Only the answers today's model (${p.model}) scored count here: another model's scores say nothing about today's line.` : ''}${p.models && p.models.length ? ` Answers with an AI score, by model: ${p.models.map(m => `${m.model || 'not recorded'} ${num(m.phishing)} phishing, ${num(m.safe)} safe`).join('; ')}.` : ''}` }),
                dataTable([{ name: 'Sender', get: r => r.label }, { name: 'Answers with an AI score', num: true, get: r => (r.phishing !== undefined ? `${num(r.phishing)} phishing, ${num(r.safe)} safe` : '–') },
                    { name: 'Today, held out', num: true, get: r => (r.proposed ? `${pct(r.today.line)}: ${num(r.today.caught)} caught, ${faWords(r.today.falseAlarms)}` : '–') },
                    { name: 'Proposed line', num: true, get: r => (r.proposed ? pct(r.proposed.line) : r.why) },
                    { name: 'With it, held out', num: true, get: r => (r.proposed ? `${num(r.proposed.caught)} caught, ${faWords(r.proposed.falseAlarms)}` : '–') }], p.aiLines)),
            // (0.6.168) Signs that only say where the sender is (outside-org): not given points of their own (src/dashboard/weights.js).
            p.excluded && p.excluded.length ? h('section', { class: 'card spaced' }, h('h2', { text: 'Not proposed: where the sender is' }),
                h('div', { class: 'sub', text: 'These signs only say that the sender is outside the organization. The kind of sender already counts that, so the fit gives them no points of their own (it would otherwise load the weight of all outside mail on them). They keep today\'s points.' }),
                dataTable([{ name: 'Sign', get: r => weightLabel(r.key) }, { name: 'Points today', num: true, get: r => pts(r.current) },
                    { name: 'Answers', num: true, get: r => num(r.n) }, { name: 'Phishing', num: true, get: r => num(r.phishing) }, { name: 'Safe', num: true, get: r => num(r.safe) }], p.excluded)) : null,
            p.few && p.few.length ? h('section', { class: 'card spaced' }, h('h2', { text: 'Not enough answers yet' }),
                h('div', { class: 'sub', text: `Signs seen on fewer than ${p.minimums.perSign} answered emails get no proposal of their own: they keep today's points. In the fit they share one feature (per point), shown below.` }),
                dataTable([{ name: 'Sign', get: r => `${weightLabel(r.key)}${r.measured ? ' (measured, not counted yet)' : ''}` }, { name: 'Points today', num: true, get: r => pts(r.current) },
                    { name: 'Answers', num: true, get: r => num(r.n) }, { name: 'Phishing', num: true, get: r => num(r.phishing) }, { name: 'Safe', num: true, get: r => num(r.safe) }], p.few)) : null,
            h('section', { class: 'card spaced' }, h('h2', { text: 'What else the fit weighed' }),
                h('div', { class: 'sub', text: 'Not signs, and not proposed as points: what the kind of sender is worth beside a company Gmail confirmed, in the same points, so that the signs\' points aren\'t blamed for it.' }),
                dataTable([{ name: 'Sender kind', get: r => ctxWords[r.key] || r.key }, { name: 'Points', num: true, get: r => `${pts(r.points)}${r.interval ? ` (${pts(r.interval[0])} to ${pts(r.interval[1])})` : ''}` }, { name: 'Answers', num: true, get: r => num(r.n) }], p.context)),
            h('section', { class: 'card spaced' }, h('h2', { text: 'How it is worked out' }),
                h('ul', { class: 'plain-list small' },
                    h('li', { text: `The answers: every email an admin answered Phishing (1) or Safe (0) in the last ${num(p.days || 0)} days, copies of one email once. The records are kept ${num(p.recordDays || 0)} days here; for older answers a short entry is kept in the answers log (only the answer, its date, the signs' kinds and points, the scores, the kind of sender and a one-way code for the campaign: no text, address or domain), as long as Settings → Policy → Answers kept for Proposed weights says. Longer gives steadier weights; but older answers may describe tricks no longer used. ${leftText}` }),
                    h('li', { text: `The fit: a logistic regression on each sign (there or not) and the kind of sender, with an L2 penalty that pulls weak evidence towards today's points (0.6.257; before, towards 0, so a sign with few answers drifted to "lower"), and Phishing and Safe weighted equally however many of each there are. As the policy uses them: it moves on the points or on the AI's score, never adding the two, so the points are learned on the answered emails the AI's score alone doesn't move (${num((p.aiDecided || {}).phishing || 0)} Phishing and ${num((p.aiDecided || {}).safe || 0)} Safe it moves are left out of the fit, not of the expected effect), without the AI's score beside them.` }),
                    p.todayPoints ? h('li', { text: `Today's points: an answer keeps the points its signs had when the email was judged. A sign whose points changed since is read with its points at checks level ${p.todayPoints.level} (${num(p.todayPoints.remapped)} answered email${p.todayPoints.remapped === 1 ? '' : 's'} corrected); a sign with several levels of evidence keeps each email's own, and each of its levels is fitted on its own ("at 5 points")${p.todayPoints.varies.length ? ` (${p.todayPoints.varies.slice(0, 8).map(weightLabel).join(', ')})` : ''}. Answers from before checks levels were recorded are read at the points of the levels after them${p.todayPoints.recentLevels ? `; a level of evidence not seen within ${p.todayPoints.recentLevels} checks levels of a sign's newest, or a sign seen only before levels were recorded, has no points known today, and those answers are left out` : ''}.` }) : null,
                    h('li', { text: `The points: a sign's weight is divided by what one of today's points is worth on the same answers (${p.scale.anchor === 'today' ? `${p.scale.todayPointLogOdds} in log-odds, so one point is ${p.scale.pointsPerLogOdds} per unit of log-odds` : 'today\'s points carried almost nothing, so a fixed scale is used: 5 points = odds of 95 to 5'}). One proposed point is the same evidence as one point today, so 3 and 5 keep their meaning. Never below 0; rounded to half a point.` }),
                    h('li', { text: `The minimums: at least ${p.minimums.perAnswer} answered Phishing and ${p.minimums.perAnswer} answered Safe; a sign seen on at least ${p.minimums.perSign}; ${p.minimums.perKind} of each with an AI score for a sender kind's line.` }),
                    h('li', { text: 'What it can\'t know: only emails the checks recorded get answered. How often a sign is on the rest is read from the combined score\'s sample (one in 20 of the mail left alone, the signs\' kinds and points only), not from answers. Read only from the records, the answers log and that sample: never an email\'s text.' }))),
            foot];
    }
    // (0.6.137) Health → Statistics: every recorded number on one page, side by side by what judged the email (the checks
    // level and the AI model when it arrived), by model, checks level, week or day, to compare one change with the one before
    // it on real mail. Download CSV (the server's) or JSON (this page's numbers). Counts, rates and medians only.
    const STAT_GROUPS = [['cohort', 'Version (checks + AI)'], ['model', 'AI model'], ['checks', 'Checks level'], ['week', 'Week'], ['day', 'Day']];
    const STAT_RANGES = [30, 90, 180, 365];
    // Which way is better, for the change column (counts that grow with the mail aren't judged).
    const STAT_BETTER = { precision: 1, precisionAi: 1, precisionRules: 1, precisionSuspicious: 1, precisionDecided: 1, precisionAiDecided: 1, precisionRulesDecided: 1, precisionSuspiciousDecided: 1, reviewShare: 1, catchRate: 1, aiCatchShare: 1, rulesCatchShare: 1, strongShare: 1, aiPhishMedian: 1,
        falseAlarmPer1000: -1, aiFalseShare: -1, aiSafeMedian: -1, hoursToCatch: -1 };
    function statValue(v, kind) {
        if (v === null || v === undefined) return '–';
        if (kind === 'share') return pct(v, 1);
        if (kind === 'rate1000') return v.toFixed(2);
        if (kind === 'number') return v.toFixed(1);
        return num(v);
    }
    function statChange(a, b, m) {
        if (typeof a !== 'number' || typeof b !== 'number' || m.kind === 'count') return h('td', { class: 'num muted', text: '' });
        const d = b - a;
        const text = m.kind === 'share' ? `${d >= 0 ? '+' : '−'}${(Math.abs(d) * 100).toFixed(1)} pts` : `${d >= 0 ? '+' : '−'}${Math.abs(d).toFixed(m.kind === 'rate1000' ? 2 : 1)}`;
        const dir = STAT_BETTER[m.id] || 0;
        const cls = !dir || Math.abs(d) < 1e-9 ? '' : (d * dir > 0 ? 'stat-better' : 'stat-worse');
        return h('td', { class: `num ${cls}`, text: Math.abs(d) < 1e-9 ? '0' : text });
    }
    // (0.6.265) Health → Answered by day: how many emails were answered each day (on the day the answer was given), what
    // they were answered and who answered them. From the records kept (Settings → Policy, how long records are kept).
    const ANSWERED_RANGES = [7, 14, 30];
    async function answeredPage(params) {
        const want = Number(params.get('days')) || 14;
        const d = await api(`/api/answered?days=${want}`);
        const n = d.n, ranges = [...new Set([...ANSWERED_RANGES.filter(k => k <= d.retentionDays), d.n])].sort((a, b) => a - b);
        const cols = [['phishing', 'Phishing'], ['spam', 'Spam'], ['safe', 'Safe'], ['unclear', 'Not sure']];
        const cell = (v) => h('td', { class: 'num', text: v ? num(v) : '–' });
        const whoOf = (day) => Object.entries(day.people).sort((a, b) => b[1].total - a[1].total).map(([by, c]) => `${by} ${num(c.total)}`).join(', ');
        const daysTable = h('div', { class: 'table-wrap' }, h('table', { class: 'answered-table' },
            h('thead', {}, h('tr', {}, h('th', { text: 'Day' }), h('th', { class: 'num', text: 'Answered' }), cols.map(([, l]) => h('th', { class: 'num', text: l })),
                h('th', { class: 'num', text: 'Automatic', title: 'Answered by themselves: a remembered answer or a near-copy answer (not counted in Answered)' }), h('th', { text: 'Who' }))),
            h('tbody', {}, d.days.map(day => h('tr', { class: day.total ? '' : 'muted' },
                h('th', { scope: 'row', text: day.day }), h('td', { class: 'num' }, h('b', { text: num(day.total) })), cols.map(([k]) => cell(day[k])), cell(day.auto),
                h('td', { class: 'small', text: whoOf(day) || '' }))))));
        const peopleTable = d.people.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'answered-table' },
            h('thead', {}, h('tr', {}, h('th', { text: 'Who' }), h('th', { class: 'num', text: 'Answered' }), cols.map(([, l]) => h('th', { class: 'num', text: l })),
                h('th', { class: 'num', text: 'Days answering' }), h('th', { class: 'num', text: 'A day, on those days' }))),
            h('tbody', {}, d.people.map(p => h('tr', {}, h('th', { scope: 'row', text: p.by }), h('td', { class: 'num' }, h('b', { text: num(p.total) })), cols.map(([k]) => cell(p[k])),
                cell(p.days), h('td', { class: 'num', text: p.days ? String(Math.round(p.total / p.days * 10) / 10) : '–' })))))) : h('div', { class: 'empty', text: 'Nobody answered an email in this period.' });
        return [pageHead('Answered by day', downloads(csvLink(`/api/answered.csv?days=${n}`))),
            h('p', { class: 'sub', text: `How many emails admins and moderators answered each day (Phishing, Spam, Safe or Not sure), counted on the day the answer was given, not the day the email came. Last ${n} days: ${num(d.total)} answered on ${num(d.activeDays)} day${d.activeDays === 1 ? '' : 's'}${d.activeDays ? ` (${d.perActiveDay} a day on those days)` : ''}${d.auto.total ? `; ${num(d.auto.total)} more answered by themselves (remembered or near-copy answers)` : ''}.` }),
            h('nav', { class: 'segmented', 'aria-label': 'Period' }, ranges.map(k => h('a', { href: `#/answered?days=${k}`, 'aria-current': k === n ? 'page' : null, text: `${k} days` }))),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Each day' }), daysTable),
            h('section', { class: 'card spaced' }, h('h2', { text: 'By who answered' }), peopleTable),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Reading it' }), h('ul', { class: 'small' },
                h('li', { text: 'Safe includes an email an admin moved back to the Inbox. An answer changed later counts once, as its last answer, on the day it was changed; an answer undone no longer counts.' }),
                h('li', { text: 'A campaign answered at once counts each of its copies an admin answered. Answers given by themselves (Settings → Sender lists → Remembered answers) are under Automatic, not under anyone.' }),
                h('li', { text: `Read from the emails' records, kept ${d.retentionDays} days (Settings → Policy): download the CSV to keep the counts longer. Health → Statistics counts answers by the day the email came instead.` })))];
    }
    async function statisticsPage(params) {
        const group = STAT_GROUPS.some(([k]) => k === params.get('group')) ? params.get('group') : 'cohort';
        const n = STAT_RANGES.includes(Number(params.get('days'))) ? Number(params.get('days')) : 90;
        const d = await api(`/api/statistics?group=${group}&days=${n}`);
        const link = (g, k) => `#/statistics?group=${g}&days=${k}`;
        const groups = d.groups;
        const compare = (group === 'cohort' || group === 'model' || group === 'checks') && groups.length >= 2;
        const sections = [...new Set(d.metrics.map(m => m.section))];
        // (0.6.141) The Metric column (and each section's title) stays in place while the groups scroll sideways.
        const table = h('div', { class: 'table-wrap stat-wrap' }, h('table', { class: 'stat-table' },
            h('thead', {}, h('tr', {}, h('th', { class: 'stat-label', text: 'Metric' }), groups.map(g => h('th', { class: 'num', title: g.versions ? `Versions: ${g.versions.join(', ')}` : '' },
                h('div', { text: g.label }), g.first ? h('div', { class: 'small muted', text: `${new Date(g.first).toLocaleDateString()} – ${new Date(g.last).toLocaleDateString()}` }) : null)),
                compare ? h('th', { class: 'num', title: 'The newest group minus the one before it; green is better, red worse (rates and shares only).' }, 'Change') : null)),
            sections.map(sec => h('tbody', {},
                h('tr', { class: 'stat-section' }, h('th', { colspan: String(groups.length + 1 + (compare ? 1 : 0)), scope: 'colgroup' }, h('span', { text: sec }))),
                d.metrics.filter(m => m.section === sec).map(m => h('tr', {}, h('th', { scope: 'row', class: 'stat-label', text: m.label }),
                    groups.map(g => h('td', { class: 'num', text: statValue(g.metrics[m.id], m.kind) })),
                    compare ? statChange(groups[groups.length - 2].metrics[m.id], groups[groups.length - 1].metrics[m.id], m) : null))))));
        return [pageHead('Statistics', downloads(csvLink(`/api/statistics.csv?group=${group}&days=${n}`), saveJson(`spruce-statistics-${group}-${new Date().toISOString().slice(0, 10)}.json`, d))),
            h('p', { class: 'sub', text: 'Every number the service records, side by side, to compare a change of the AI model or the checks with the one before it on your own mail. An email counts with the version that judged it when it arrived, even when it was answered or caught later.' }),
            h('div', { class: 'stat-controls' },
                h('nav', { class: 'segmented', 'aria-label': 'Compare by' }, STAT_GROUPS.map(([k, label]) => h('a', { href: link(k, n), 'aria-current': k === group ? 'page' : null, text: label }))),
                h('nav', { class: 'segmented', 'aria-label': 'Period' }, STAT_RANGES.map(k => h('a', { href: link(group, k), 'aria-current': k === n ? 'page' : null, text: `${k} days` })))),
            groups.length ? table : h('div', { class: 'empty', text: 'Nothing recorded in this period yet.' }),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Reading it' }),
                h('ul', { class: 'small' },
                    h('li', { text: `Now: ${d.current.app}, ${d.current.model}; ${d.mode === 'enforce' ? 'enforce mode' : 'monitor mode (would move, not moved)'}. The AI's suspicious line is ${pct(d.lines.aiSuspicious)}, its move line ${pct(d.lines.aiThreshold)}.` }),
                    h('li', { text: 'Two kinds of accuracy. "Answered only" counts only the emails someone answered: answered phishing or spam ÷ every answered email (false alarms included). It is the surer number, but only as good as how much was answered (Review: answered of those to answer). "As decided" counts every email, an unanswered one as the service decided it: all but the false alarms ÷ every email it acted on. It is the best case, as if every email nobody answered was right; the true number lies between the two, and closer to "answered only" the more is answered.' }),
                    h('li', { text: '"Caught on arrival" is phishing caught when it arrived ÷ all phishing known: answered phishing, phishing a re-check found later, and emails their readers reported. The more of those, the more it tells.' }),
                    h('li', { text: '"Change" compares the newest group with the one before it: green is better, red worse. A few emails either way is noise; look for differences that last.' }),
                    h('li', { text: `Emails checked by version are counted from 0.6.137 on, and kept with the daily counts. The emails' own records are kept ${d.retentionDays} days (Settings → Policy), so the answers and the other numbers of an older version are gone after that: download the CSV or JSON before then to keep them.` }),
                    h('li', { text: 'Only counts, rates and medians: no addresses, names or subjects. The JSON holds the same numbers, for a spreadsheet or a script.' })))];
    }
    // Rules and AI together: measured only. Emails from outside senders that scored in between on both
    // (neither alone moves them), and what admins marked them: whether moving such emails would be worth
    // trying. Nothing is moved because of it.
    function togetherCard(d) {
        const t = d.together;
        if (!t) return null;
        const [lo, hi] = t.ai;
        const marked = t.phishing + t.falseAlarms;
        const verdict = !t.count ? 'None in this period.'
            : marked < 10 ? `Too few marked so far to tell (${num(marked)} of ${num(t.count)}): mark them in Review → Suspicious, not moved.`
            : t.phishing >= 0.8 * marked ? `Most of those marked are phishing (${pct(t.phishing / marked)}): moving such emails could be worth trying, in monitor mode first.`
            : t.falseAlarms >= 0.5 * marked ? `Many of those marked are genuine (${pct(t.falseAlarms / marked)}): moving such emails would make false alarms.`
            : `Mixed so far (${pct(t.phishing / marked)} phishing): keep marking them.`;
        return h('section', { class: 'card spaced' }, h('h2', { text: 'Rules and AI together (measured only)' }),
            h('div', { class: 'sub', text: `Emails from outside senders with a rules score of ${t.rules[0]} to under ${t.rules[1]} and an AI score of ${pct(lo)} to under ${pct(hi)}: each in between, so neither alone moves them, and they are recorded as suspicious. Nothing is moved because of this count.` }),
            h('div', { class: 'grid kpis' }, kpi('In between on both', num(t.count), `last ${days} days`), kpi('Marked phishing', num(t.phishing), 'by an admin'),
                kpi('Marked false alarm', num(t.falseAlarms), 'by an admin'), kpi('Not reviewed', num(t.unreviewed), 'yet')),
            h('p', { class: 'small muted', text: verdict }));
    }

    // --- Health → DMARC & reputation (0.6.1): each of your domains' DMARC and SPF records as published, what they
    // say, and what would make them stronger (src/dashboard/dmarc.js), with its reputation beside them.
    const DMARC_TAGS = [['p', 'Policy', (v) => ({ none: 'none: report only, deliver anyway', quarantine: 'quarantine: to spam', reject: 'reject: refuse it' })[String(v).toLowerCase()] || v],
        ['sp', 'Subdomains', (v) => v || null], ['pct', 'Applies to', (v) => `${v}% of failing mail`], ['adkim', 'DKIM alignment', (v) => (String(v).toLowerCase() === 's' ? 'strict' : 'relaxed')],
        ['aspf', 'SPF alignment', (v) => (String(v).toLowerCase() === 's' ? 'strict' : 'relaxed')], ['rua', 'Aggregate reports to', (v) => v], ['ruf', 'Failure reports to', (v) => v]];
    const LEVEL_WORDS = { good: 'Strong', warn: 'Can be stronger', bad: 'Needs attention' };
    // A domain's reputation (src/dashboard/reputation.js): each blocklist service, and the downloaded lists' entries on it.
    const REP_STATE = { clean: ['Clean', 'good'], listed: ['Listed', 'bad'], off: ['Off', 'off'], unknown: ['Not checked', 'warn'] };
    function reputationPart(r, error) {
        const head = (lvl) => h('h3', {}, 'Reputation and blocklists ', lvl ? h('span', { class: `dns-level ${lvl}` }, h('span', { class: 'dot', 'aria-hidden': 'true' }), { good: 'Clean', warn: 'Partly checked', bad: 'Listed' }[lvl]) : null);
        if (!r) return h('div', { class: 'dns-part' }, head(null), h('div', { class: 'small muted', text: error ? `Couldn't check (${error}).` : 'Not checked.' }));
        return h('div', { class: 'dns-part' }, head(r.level),
            h('ul', { class: 'rep-list' }, r.services.map(sv => { const [w, c] = REP_STATE[sv.state] || [sv.state, 'warn'];
                return h('li', {}, h('span', { class: 'rep-name', text: sv.name }), h('span', { class: `dns-level ${c}` }, h('span', { class: 'dot', 'aria-hidden': 'true' }), w), h('span', { class: 'rep-detail small muted', text: sv.detail })); })),
            h('h3', {}, 'In the downloaded phishing lists'),
            r.lists.length ? r.lists.map(l => h('div', { class: 'rep-hit' },
                h('div', {}, h('b', { text: l.list }), ` has ${num(l.count)} ${l.kind === 'address' ? 'sender address' : l.kind === 'url' ? 'link' : 'site'}${l.count === 1 ? '' : 's'} on this domain${l.count > l.entries.length ? ` (the first ${num(l.entries.length)} shown)` : ''}:`),
                l.entries.map(e => h('code', { class: 'rep-entry', text: e }))))
                : h('div', { class: 'small muted', text: r.listsChecked ? `Nothing on this domain or under it in the ${num(r.listsChecked)} lists downloaded (Settings → About).` : `Not checked${r.listsError ? ` (${r.listsError})` : ': the phishing lists are off or not downloaded yet'}.` }),
            r.lists.length ? h('p', { class: 'small muted', text: 'A listed site or link on your own domain usually means a hacked page or a compromised account: find and fix it, then ask the list to remove it. Mail is still judged as before: your own domains count only as exact listed links and addresses, never as a whole site.' }) : null);
    }
    async function dmarcPage(params) {
        const fresh = params.get('fresh') ? '?fresh=1' : '';
        const [d, rep] = await Promise.all([api(`/api/dmarc${fresh}`), api(`/api/reputation${fresh}`).catch(e => ({ error: e.message, domains: [] }))]);
        const repOf = (domain) => (rep.domains || []).find(r => r.domain === domain);
        if (params.get('fresh')) { if (MEMORY) memRoute = '#/dmarc'; else history.replaceState(null, '', '#/dmarc'); }
        const recordBox = (text) => h('div', { class: 'dns-record' }, h('code', { text }), copyButton(text, 'DNS record', 'Copy'));
        const level = (x, what = '') => h('span', { class: `dns-level ${x.level}` }, h('span', { class: 'dot', 'aria-hidden': 'true' }), `${what}${LEVEL_WORDS[x.level] || x.level}`);
        const notes = (list) => (list && list.length ? h('ul', { class: 'dns-notes' }, list.map(n => h('li', { text: n }))) : null);
        const card = (x) => {
            if (x.error) return h('section', { class: 'card dns-card' }, h('div', { class: 'dns-head' }, h('h2', { text: x.domain }), h('span', { class: 'dns-level bad' }, h('span', { class: 'dot', 'aria-hidden': 'true' }), 'Couldn\'t read')),
                h('p', { class: 'small muted', text: `The DNS lookup failed (${x.error}). Check again in a minute.` }));
            const tags = x.dmarc.tags || (x.dmarc.inherited && x.dmarc.inherited.tags);
            return h('section', { class: 'card dns-card' },
                h('div', { class: 'dns-head' }, h('h2', { text: x.domain }), level(x.dmarc, 'DMARC: ')),
                h('div', { class: 'dns-part' },
                    h('h3', {}, 'DMARC ', h('span', { class: 'small muted', text: `_dmarc.${x.domain}` })),
                    h('div', { class: 'dns-words', text: x.dmarc.words }),
                    x.dmarc.records.length ? x.dmarc.records.map(recordBox) : x.dmarc.inherited ? [h('div', { class: 'small muted', text: `Its parent's record (_dmarc.${x.dmarc.inherited.domain}):` }), recordBox(x.dmarc.inherited.record)] : h('div', { class: 'small muted', text: 'No TXT record starting v=DMARC1 was found.' }),
                    tags ? h('dl', { class: 'kv dns-tags' }, DMARC_TAGS.filter(([k]) => tags[k] !== undefined && tags[k] !== '').map(([k, label, show]) => { const v = show(tags[k]); return v ? kvRow(label, v) : null; })) : null,
                    notes(x.dmarc.notes)),
                h('div', { class: 'dns-part' },
                    h('h3', {}, 'SPF ', h('span', { class: 'small muted', text: x.domain }), ' ', level(x.spf)),
                    h('div', { class: 'dns-words', text: x.spf.words }),
                    x.spf.records.length ? x.spf.records.map(recordBox) : h('div', { class: 'small muted', text: 'No TXT record starting v=spf1 was found.' }),
                    notes(x.spf.notes)),
                reputationPart(repOf(x.domain), rep.error),
                h('div', { class: 'small muted', text: `Read ${when(x.checkedAt)}.` }));
        };
        const counts = { good: 0, warn: 0, bad: 0 };
        for (const x of d.domains) counts[x.error ? 'bad' : x.dmarc.level]++;
        const listed = (rep.domains || []).filter(r => r.level === 'bad').length;
        return [h('div', { class: 'page-head' }, h('div', {}, h('h1', { text: 'DMARC & reputation' }),
                h('p', { class: 'sub', text: 'Your domains: their DMARC and SPF records as published in DNS, what they tell other mail servers to do with mail that pretends to come from you, and what would make them stronger; whether a blocklist lists them; and whether the phishing lists the service downloads have anything on them or under them. Only the domain names are sent (to Cloudflare\'s resolver, and to Safe Browsing and Spamhaus when they are on). Changing the records is done where your domains\' DNS is managed.' })),
                h('a', { class: 'btn', href: '#/dmarc?fresh=1' }, 'Check again')),
            h('div', { class: 'kpi-strip' }, h('span', {}, h('b', { text: num(d.domains.length) }), ` domain${d.domains.length === 1 ? '' : 's'}`),
                h('span', {}, 'DMARC: ', h('b', { text: num(counts.good) }), ' strong, ', h('b', { text: num(counts.warn) }), ' can be stronger, ', h('b', { text: num(counts.bad) }), ' need attention'),
                h('span', {}, h('b', { text: num(listed) }), ` listed on a blocklist or in a downloaded list`)),
            d.domains.length ? h('div', { class: 'dns-grid' }, d.domains.map(card)) : h('div', { class: 'empty', text: 'No domains set up yet (for IT: ORG_DOMAINS).' })];
    }
    // --- Health → Retraining examples (0.6.1, its own page; was on Model health): off until an admin allows it in
    // Settings → Retraining.
    async function trainingPage() {
        const d = await api(`/api/health?days=${days}`);
        return [h('h1', { text: 'Retraining examples' }),
            h('p', { class: 'sub' }, 'The emails admins and moderators marked, as training examples for the AI model. Marking emails doesn\'t train the model by itself: this file, checked by hand (docs/RETRAINING.md), does. ',
                h('a', { href: '#/retraining', text: 'Settings → Backup & retraining → Retraining export' }), ' allows or stops it.'),
            trainingCard(d)];
    }
    function trainingCard(d) {
        const title = h('h2', { text: 'Examples for retraining the model' });
        const intro = h('div', { class: 'sub', text: `The emails an admin or moderator confirmed as phishing in the last ${days} days (and, if you tick it, the false alarms), one per campaign, 100 at a time (part 1, then the next 100 as part 2, and so on: 0.6.285), the kinds taking turns (phishing, a false alarm, spam, 0.6.234), and within each kind first the emails the AI got wrong on arrival, then those it was unsure of or the rules disagreed with, then the newest (0.6.236), since those teach the model most. They become training examples for the AI model. Each is read from Gmail when you download, with the people in it taken out. The file is the only copy: nothing is stored, and Activity notes who downloaded it.` });
        const guide = h('p', { class: 'small muted', text: 'Before the file goes anywhere, follow docs/RETRAINING.md: check every example (words marked ⟦like this⟧ may be names), run tools/check-training-file.js, then train.' });
        if (!d.trainingExport) return h('section', { class: 'card spaced' }, title, intro, h('p', { class: 'small muted', text: 'Off. A dashboard admin can allow it in Settings → Backup & retraining → Retraining export.' }));
        if (MEMORY) return h('section', { class: 'card spaced' }, title, intro, h('p', { class: 'small muted', text: 'The clickable mockup has no emails to read: in the real dashboard, the download is here.' }), guide);
        const fa = h('input', { type: 'checkbox', 'aria-label': 'Include false alarms' });
        const warn = h('div', { class: 'alert warning', hidden: true }, h('div', { text: 'False alarms are real people\'s mail: parents, staff, companies. Check each one with care, and leave out any you can\'t make anonymous (anything about a student, health, grades or discipline).' }));
        fa.addEventListener('change', () => { warn.hidden = !fa.checked; });
        const result = h('p', { class: 'small muted', role: 'status' });
        const btn = h('button', { class: 'btn', type: 'button', title: 'The examples as a JSONL file (one per line), for training' }, 'Download JSONL');
        // (0.6.285) Which 100 of the marked campaigns: part 1 is the first 100 in the order above, part 2 the next 100, and so on,
        // so that a few downloads hold every marked email of the period. Download them one after another: an answer given in
        // between moves the order a little (a campaign may then come twice, which training leaves out, or be missed).
        const partIn = h('input', { type: 'number', min: '1', step: '1', value: '1', class: 'part-input', 'aria-label': 'Part' });
        const next = h('button', { class: 'btn', type: 'button', hidden: true, title: 'The next 100 marked campaigns, as their own file' }, 'Download the next 100');
        const run = async (part) => {
            btn.disabled = true; next.disabled = true; btn.textContent = 'Reading the emails (up to a minute)…'; acting++; const bt = busyStart('Reading the emails for the retraining file (up to a minute)…');
            try {
                const hd = await downloadPost('/api/training-export', { days, falseAlarms: fa.checked, part });
                const n = (k) => Number(hd.get(`x-spruce-${k}`) || 0);
                const pl = (k, one, many) => `${num(n(k))} ${n(k) === 1 ? one : many}`;
                const got = n('part') || 1, parts = n('parts') || 1;
                partIn.value = String(got);
                next.hidden = got >= parts;
                next.textContent = `Download the next 100 (part ${got + 1} of ${parts})`;
                result.textContent = [parts > 1 ? `Part ${num(got)} of ${num(parts)} (${num(n('candidates'))} marked campaigns in all${got < parts ? '; the next part holds the next 100' : '; this is the last part'}).` : '',
                    `${pl('examples', 'example', 'examples')} in the file: ${num(n('phishing'))} phishing${fa.checked ? `, ${pl('genuine', 'false alarm', 'false alarms')}` : ''}.`,
                    n('gone') ? `${num(n('gone'))} no longer in a mailbox.` : '', n('failed') ? `${num(n('failed'))} couldn't be read.` : '',
                    n('conflicting') ? `${num(n('conflicting'))} campaigns marked both ways left out.` : '',
                    n('not-english') ? `${num(n('not-english'))} not in English left out (the model reads English only).` : '',
                    n('not-reached') ? `${num(n('not-reached'))} of this part not reached in time: download this part again for them.` : ''].filter(Boolean).join(' ');
                toast('Downloaded. Check it before it goes anywhere.');
            } catch (e) {
                // (0.6.122) A 502/503/504 is the dashboard's server stopping or timing out while it read the emails, not an answer of its.
                result.textContent = /\b(50[234])\b/.test(String(e.message || ''))
                    ? `Couldn't make the file: the dashboard's server stopped while reading the emails (${e.message}): it may have run out of memory or time. Try again; if it happens again, choose a shorter period or leave out the false alarms, and tell whoever maintains the service.`
                    : `Couldn't make the file: ${e.message}`;
            }
            finally { btn.disabled = false; next.disabled = false; btn.textContent = 'Download JSONL'; acting--; busyEnd(bt); }
        };
        btn.addEventListener('click', () => run(Math.max(1, Math.floor(Number(partIn.value)) || 1)));
        next.addEventListener('click', () => run((Math.max(1, Math.floor(Number(partIn.value)) || 1)) + 1));
        fa.addEventListener('change', () => { partIn.value = '1'; next.hidden = true; });
        return h('section', { class: 'card spaced' }, title, intro,
            h('label', { class: 'switch' }, fa, h('span', { text: 'Include false alarms' })), warn,
            h('div', { class: 'actions' }, h('label', { class: 'part-label' }, 'Part ', partIn), btn, next), result, guide);
    }

    // --- Settings, in pages (its own menu beside the page, in four groups: SECTIONS.settings below) ------------
    async function settingsData(query = '') { const d = await api(`/api/settings${query}`); showMode(d.mode); return d; }
    const kvRow = (k, v) => [h('dt', { text: k }), v instanceof Node ? h('dd', {}, v) : h('dd', { text: v })];
    // (0.6.65) Settings → Policy → Skip review: signs that send outside mail straight to Spam, without waiting in Review
    // (policy.js strictWhy; stored as the setting strictSpam). Each item on its own, with what it is and what can go wrong.
    const SKIP_ITEMS = [
        { k: 'forged-headers', title: 'Forged headers',
          what: 'The email\'s own headers were tampered with: a message ID that claims a mail program (Gmail, Outlook, Yahoo, iCloud) it never came through, Received lines copied from other emails, or its From or Subject written twice.',
          warn: 'A few old mail systems and badly built bulk senders write odd headers, and some forwarding services repeat them: their real mail would go to Spam too.' },
        { k: 'spam-headers', title: 'Spam headers',
          what: 'A mail system it passed through already marked it as spam (X-Spam-Flag), or it carries a bulk-mailing tool\'s unfilled placeholders, or its tracking points at the sender\'s own computer (a home-made mailer).',
          warn: 'Another system\'s spam flag can be wrong, and a small organization\'s newsletter tool can leave placeholders: that mail would go to Spam without anyone looking.' },
        { k: 'sender-listed', title: 'Sender on a threat list',
          what: 'The sender\'s address or domain is on a phishing or spam list the service reads (the phishing lists; Spamhaus, abuse.ch and Lumu when they are on), or is blocked.',
          warn: 'A real business whose domain was listed for a while (its own mail was hacked, or a list made a mistake) has all its mail sent to Spam until it comes off the list.' },
        { k: 'dmarc-fail', title: 'Failed sender check',
          what: 'Gmail checks that the From address really belongs to the server that sent the email: the sender\'s domain publishes which servers may send for it (SPF) and signs its mail (DKIM), and DMARC says that one of them must match the From address. Failing means Gmail could not confirm the sender: the From address is forged, or the sender\'s own mail setup is broken.',
          warn: 'Mailing lists, forwarding services and some ticket or survey systems change mail on the way, which can make a real email fail; so can a vendor that set up its mail badly.' },
        { k: 'dmarc-missing', title: 'No sender check (no DMARC)',
          what: 'Gmail looked, but the sender\'s domain has no DMARC policy, so Gmail cannot confirm the sender either way.',
          warn: 'Many small businesses, vendors, nonprofits and families\' mail providers have no DMARC: all of their mail would go to Spam. Try it in monitor mode first, and look at what it would move.' },
        { k: 'dangerous-links', title: 'Dangerous links',
          what: 'A link in it is on a phishing list, blocked by Google Safe Browsing (when it is on), or flagged dangerous by the link checks.',
          warn: 'A real newsletter whose click tracker was listed by mistake goes to Spam too (Settings → Sender lists → Link sites can let a tracker through).' }
    ];
    // (the server sends the list in today's names, in this order: policy.js strictKinds)
    const skipList = (v) => SKIP_ITEMS.map(x => x.k).filter(k => (v || []).includes(k));
    function skipReviewCard(d) {
        const P = d.policy || {};
        const on = skipList((P.strictSpam || {}).value !== undefined ? P.strictSpam.value : d.strictSpam);
        const enforce = ((P.mode || {}).value || d.mode) === 'enforce';
        const rows = SKIP_ITEMS.map(x => {
            const isOn = on.includes(x.k);
            const agree = h('input', { type: 'checkbox' });
            const note = isOn ? null : h('div', {},
                h('label', { class: 'choice' }, agree, h('span', { text: `I agree: send outside mail with ${x.title.toLowerCase()} to Spam without review.` })));
            const next = isOn ? on.filter(k => k !== x.k) : skipList([...on, x.k]);
            const form = !d.projectKnown || isModerator() ? null : confirmForm(isOn ? 'Turn off' : 'Turn on', '/api/policy', () => ({ key: 'strictSpam', value: next, agree: isOn ? false : agree.checked }),
                () => (isOn ? `${x.title}: off. That mail is reviewed as usual again.` : `${x.title}: on. ${enforce ? 'That mail now goes straight to Spam.' : 'Monitor mode: it is recorded as "would move".'}`), note);
            return h('div', { class: 'policy-row' },
                h('div', { class: 'policy-head' }, h('div', { class: 'policy-label' }, h('div', { text: x.title }), h('div', { class: 'pol-badges' }, h('span', { class: `pol-pill ${isOn ? 'on' : 'off'}`, text: isOn ? 'Skip review' : 'Off' }))),
                    h('div', { class: 'policy-value' }, h('div', { text: x.what }), h('div', { class: 'small warn-text' }, h('b', { text: 'Warning: ' }), x.warn))),
                form ? h('div', { class: 'policy-form-slot' }, form) : null);
        });
        return h('section', { class: 'card spaced skip-review' }, h('h2', { text: 'Skip review' }),
            h('div', { class: 'alert warning' }, h('div', {}, h('b', { text: 'These send mail to Spam without anyone looking. ' }),
                `An email from outside your organization with any sign turned on here goes straight to Spam${enforce ? '' : ' (monitor mode: recorded as "would move", nothing moved)'} and never waits in Review, whatever the AI and the other checks find. Its reader can still take it out of Spam. Trusted senders that Gmail confirms and mail from inside your organization are never moved by these; the brake and a campaign's pause still apply. Each is off by default: turn one on only after looking at what it catches (Mail → Messages).`)),
            ...rows);
    }
    // (0.6.264) Settings → Policy → Send to Trash (policy.js trashWhy): moved mail goes to its reader's Trash instead of Spam,
    // for the kinds turned on. Never decides that mail is moved; outside mail only. Each part on its own, agreed to when it
    // sends more mail to the Trash. The AI's line starts at the move line and only goes up from it.
    const TRASH_ITEMS = [
        { k: 'lists', title: 'Threat lists and dangerous links', what: 'Moved mail whose sender is on a phishing or spam list the service reads (or is blocked), or with a link a phishing list, Google Safe Browsing or the link checks flag dangerous.',
          warn: 'A real business whose domain or click tracker was listed for a while would have its mail in the Trash, where it is easy to miss.' },
        { k: 'spam', title: 'Spam', what: 'Mail moved as spam: senders on Spam senders, promotional senders answered Spam, spam learning, list or marketing mail padded with hidden text.',
          warn: 'Readers look in Spam for a newsletter they wanted; fewer look in the Trash.' },
        { k: 'adult', title: 'Sextortion and adult content', what: 'Extortion claiming a recording of its reader, and explicit adult spam, from outside.',
          warn: 'A rare false alarm (a health or safety notice that quotes such a scam) would be in the Trash.' }
    ];
    function trashCard(d) {
        const P = d.policy || {};
        const val = (k) => ((P[k] || {}).value !== undefined ? P[k].value : d[k]);
        const kinds = TRASH_ITEMS.map(x => x.k).filter(k => (val('trashKinds') || []).includes(k));
        const ai = Number(val('trashAi')) || 0, rules = Number(val('trashRules')) || 0, move = Number(val('aiThreshold')) || 0.9;
        const enforce = val('mode') === 'enforce';
        const can = d.projectKnown && !isModerator();
        const agreeLine = (what) => { const c = h('input', { type: 'checkbox' }); return [c, h('label', { class: 'choice' }, c, h('span', { text: `I agree: send ${what} to the Trash instead of Spam.` }))]; };
        const row = (title, pillText, on, what, warn, form) => h('div', { class: 'policy-row' },
            h('div', { class: 'policy-head' }, h('div', { class: 'policy-label' }, h('div', { text: title }), h('div', { class: 'pol-badges' }, h('span', { class: `pol-pill ${on ? 'on' : 'off'}`, text: pillText }))),
                h('div', { class: 'policy-value' }, h('div', { text: what }), warn ? h('div', { class: 'small warn-text' }, h('b', { text: 'Warning: ' }), warn) : null)),
            form ? h('div', { class: 'policy-form-slot' }, form) : null);
        const done = () => `Send to Trash saved. ${enforce ? 'It applies to new mail now.' : 'Monitor mode: recorded as "would be trashed".'}`;
        // The AI's line: from the move line up.
        const aiIn = h('input', { type: 'number', min: String(Math.round(move * 1000) / 10), max: '100', step: '0.5', value: ai ? String(Math.round(Math.max(ai, move) * 1000) / 10) : String(Math.max(99, Math.round(move * 1000) / 10)), 'aria-label': 'The AI\'s Trash line, in percent' });
        const [aiAgree, aiAgreeRow] = agreeLine('moved mail the AI scores this high');
        const aiForm = !can ? null : h('div', {},
            confirmForm(ai ? 'Save' : 'Turn on', '/api/policy', () => ({ key: 'trashAi', value: Number(aiIn.value) / 100, agree: aiAgree.checked }), done,
                h('div', {}, h('label', { class: 'project' }, h('span', { text: `The AI's Trash line, in percent (${pct(move)}, the move line, to 100%)` }), aiIn), aiAgreeRow), ai ? 'Change' : 'Turn on…'),
            ai ? confirmForm('Turn off', '/api/policy', () => ({ key: 'trashAi', value: 0 }), () => 'The AI\'s Trash line is off: that mail goes to Spam again.') : null);
        const aiRow = row('AI score', ai ? `From ${pct(Math.max(ai, move))}` : 'Off', !!ai,
            ai ? `Moved mail the AI scores ${pct(Math.max(ai, move))} or more goes to the Trash${ai < move ? ` (set at ${pct(ai)}; the move line, ${pct(move)}, is higher, so it starts there)` : ''}. Between the move line (${pct(move)}) and that, it goes to Spam.`
                : `Off: mail the AI moves goes to Spam. Turned on, the line starts at the move line (${pct(move)}) and can only be higher: mail the AI scores below the move line isn't moved at all.`,
            'The AI is sometimes very sure and wrong. Keep the line high (99% or more) at first, and watch Mail → Emails.', aiForm);
        // (0.6.264) What the AI's line applies to: phishing, spam, adult content (each with its own AI score); phishing alone at first.
        const AI_KINDS = [['phishing', 'Phishing', 'the AI\'s phishing score'], ['spam', 'Spam', 'the AI\'s spam score'], ['adult', 'Adult content and sextortion', 'the higher of the two']];
        const aiKinds = AI_KINDS.map(x => x[0]).filter(k => (val('trashAiKinds') || ['phishing']).includes(k));
        const kindWords = (l) => AI_KINDS.filter(x => l.includes(x[0])).map(x => x[1].toLowerCase()).join(', ');
        const kBoxes = AI_KINDS.map(([k, label, score]) => { const c = h('input', { type: 'checkbox', value: k }); c.checked = aiKinds.includes(k); return [c, h('label', { class: 'choice' }, c, h('span', { text: `${label} (${score})` }))]; });
        const [akAgree, akAgreeRow] = agreeLine('more kinds of moved mail the AI scores this high');
        const akForm = !can ? null : confirmForm('Save', '/api/policy', () => ({ key: 'trashAiKinds', value: kBoxes.filter(([c]) => c.checked).map(([c]) => c.value), agree: akAgree.checked }),
            () => 'Saved what the AI\'s Trash line applies to.', h('div', {}, ...kBoxes.map(x => x[1]), ai ? akAgreeRow : null), 'Choose…');
        const akRow = row('AI score applies to', aiKinds.length === AI_KINDS.length ? 'All' : `${aiKinds.length} of ${AI_KINDS.length}`, !!ai,
            `${ai ? 'The AI\'s Trash line applies to' : 'When the AI\'s line is on, it applies to'} moved ${kindWords(aiKinds)}, each by its own AI score: phishing by the AI's phishing score, spam by its spam score, adult content and sextortion by the higher of the two. Other moved mail goes to Spam unless another part of Send to Trash takes it.`,
            null, akForm);
        // The rules' score: from 5 (where the rules move mail) up.
        const rIn = h('input', { type: 'number', min: '5', max: '100', step: '1', value: String(rules || 10), 'aria-label': 'The rules\' Trash score' });
        const [rAgree, rAgreeRow] = agreeLine('moved mail the rule checks score this high');
        const rForm = !can ? null : h('div', {},
            confirmForm(rules ? 'Save' : 'Turn on', '/api/policy', () => ({ key: 'trashRules', value: Number(rIn.value), agree: rAgree.checked }), done,
                h('div', {}, h('label', { class: 'project' }, h('span', { text: 'The rules\' Trash score (5, where the rules move mail, to 100)' }), rIn), rAgreeRow), rules ? 'Change' : 'Turn on…'),
            rules ? confirmForm('Turn off', '/api/policy', () => ({ key: 'trashRules', value: 0 }), () => 'The rules\' Trash score is off: that mail goes to Spam again.') : null);
        const rRow = row('Rules, high score', rules ? `From ${num(rules)}` : 'Off', !!rules,
            rules ? `Moved mail the rule checks score ${num(rules)} or more goes to the Trash. From 5 to ${num(rules - 1)}, it goes to Spam.` : 'Off: mail the rules move goes to Spam. Turned on, from a score of 5 (where the rules move mail) or higher.',
            'A real email with many signs at once (a new sender, a failed sender check and a link shortener) can score high too.', rForm);
        const kindRows = TRASH_ITEMS.map(x => {
            const isOn = kinds.includes(x.k), next = isOn ? kinds.filter(k => k !== x.k) : TRASH_ITEMS.map(y => y.k).filter(k => k === x.k || kinds.includes(k));
            const [agree, agreeRow] = agreeLine(`${x.title.toLowerCase()}`);
            const form = !can ? null : confirmForm(isOn ? 'Turn off' : 'Turn on', '/api/policy', () => ({ key: 'trashKinds', value: next, agree: isOn ? false : agree.checked }),
                () => (isOn ? `${x.title}: off. That mail goes to Spam again.` : `${x.title}: on. ${enforce ? 'That mail now goes to the Trash.' : 'Monitor mode: recorded as "would be trashed".'}`), isOn ? null : agreeRow);
            return row(x.title, isOn ? 'Trash' : 'Off', isOn, x.what, x.warn, form);
        });
        return h('section', { class: 'card spaced trash-policy' }, h('h2', { text: 'Send to Trash' }),
            h('div', { class: 'alert warning' }, h('div', {}, h('b', { text: 'Mail in the Trash is easy to miss, and Gmail deletes it after 30 days. ' }),
                `This only changes where moved mail goes: what is moved is decided as before. Mail from inside your organization always goes to Spam. ${enforce ? '' : 'Monitor mode: nothing is moved; each email says whether it would be trashed. '}Release (on an email's page) takes it out of the Trash, back to the Inbox. An admin can also move any email to the Trash by hand (its page, Mail → Emails, a campaign).`)),
            aiRow, akRow, rRow, ...kindRows);
    }
    // (0.6.266) Settings → Policy → Gmail labels (src/labels.js): each label the service can add in its readers' mailboxes,
    // on or off on its own (all off by default). Turning one off takes it out of every watched mailbox (the email keeps where it
    // is: only the label goes). An off label can be taken out again (Remove from mailboxes), as can an old one.
    const LABEL_ITEMS = [
        ['phishing', 'Phishing', 'Moved as phishing, or would be in monitor mode.'],
        ['spam', 'Spam', 'Moved as spam, or would be.'],
        ['adult', 'Adult content', 'Explicit adult mail: moved, would be, or left for review.'],
        ['sextortion', 'Sextortion', 'Extortion claiming a recording of its reader: moved, would be, or left for review.'],
        ['suspicious', 'Suspicious (left for review)', 'Something worth a look, not moved: Review → Suspicious (Unknown). None while Ignore suspicious is on.'],
        ['promotional', 'Promotional', 'Marketing or subscribed mail (never moved for that): Review → Promotional.'],
        ['moved', 'Moved', 'Any email the service moved to Spam or the Trash, with its kind label beside it when that is on.'],
        ['moved-back', 'Moved back', 'An email an admin put back in the Inbox (Release, or answered Safe).']];
    function labelsCard(d) {
        const on = d.labels || [], names = d.labelNames || {}, can = d.projectKnown && !isModerator(), rm = d.labelRemoval;
        const rows = LABEL_ITEMS.map(([k, title, what]) => {
            const isOn = on.includes(k), name = names[k];
            const next = isOn ? on.filter(x => x !== k) : LABEL_ITEMS.map(x => x[0]).filter(x => x === k || on.includes(x));
            const form = !can || !name ? null : h('div', {},
                confirmForm(isOn ? 'Turn off' : 'Turn on', '/api/policy', () => ({ key: 'labels', value: next }),
                    () => (isOn ? `${name}: off. It is being taken out of every watched mailbox.` : `${name}: on. New mail gets it${d.mode === 'enforce' ? '' : ' (in monitor mode too)'}.`),
                    isOn ? h('p', { class: 'small', text: `Turning it off also takes ${name} out of every watched mailbox: Gmail removes the label from every email that has it. The emails stay where they are.` }) : null),
                !isOn ? h('button', { class: 'btn sm', type: 'button', onclick: postButton('/api/labels/remove', () => ({ kind: k }), (o) => (o && o.left ? `Taking ${name} out of the mailboxes: ${num(o.done)} done, ${num(o.left)} to go (the hourly job does the rest).` : `${name} taken out of every watched mailbox.`),
                    `Take ${name} out of every watched mailbox? Gmail removes the label from every email that has it; the emails stay where they are.`) }, 'Remove from mailboxes') : null);
            return h('div', { class: 'policy-row' },
                h('div', { class: 'policy-head' }, h('div', { class: 'policy-label' }, h('div', { text: title }), h('div', { class: 'pol-badges' }, h('span', { class: `pol-pill ${isOn ? 'on' : 'off'}`, text: isOn ? 'On' : 'Off' }))),
                    h('div', { class: 'policy-value' }, h('div', {}, name ? h('code', { class: 'mono', text: name }) : h('i', { text: 'no name set (settings.env)' })), h('div', { class: 'small muted', text: what }))),
                form ? h('div', { class: 'policy-form-slot' }, form) : null);
        });
        const progress = rm ? h('div', { class: `alert ${rm.finishedAt ? 'info' : 'warning'}`, role: 'status' }, h('div', { text: rm.finishedAt
            ? `Last removal, started by ${rm.by} ${when(rm.at)}: done ${when(rm.finishedAt)}, ${num(rm.removed)} label${rm.removed === 1 ? '' : 's'} deleted in ${num(rm.total)} mailbox${rm.total === 1 ? '' : 'es'}${rm.failed ? `; ${num(rm.failed)} couldn't be reached (Remove from mailboxes tries again)` : ''}.`
            : `Taking ${(rm.kinds || []).map(k => names[k]).filter(Boolean).join(', ')} out of the mailboxes (started by ${rm.by} ${when(rm.at)}): ${num(rm.total - rm.left)} of ${num(rm.total)} done; the hourly job does the rest.` })) : null;
        return h('section', { class: 'card spaced gmail-labels' }, h('h2', { text: 'Gmail labels' }),
            h('p', { class: 'sub', text: `Labels the service adds in its readers' Gmail, so they see what it found. Each is off until you turn it on. An email gets one label for what it is (Phishing, Spam, Adult content, Sextortion, Suspicious or Promotional), changed when an admin answers it (Safe takes it off), plus Moved or Moved back for where the service put it. Nothing is moved by a label${d.mode === 'enforce' ? '' : '; in monitor mode, emails that would be moved get their label too'}.` }),
            progress, ...rows);
    }
    // (0.6.211) Policy in groups, like Threat feeds: each a row, closed at first, with its settings' values in the row;
    // open, its settings (each changed as before). A mode or line chosen in a group opens it at its row.
    const POLICY_GROUPS = [
        ['mode', 'Mode', ['mode']],
        ['ai', 'AI', ['aiThreshold', 'aiSuspicious', 'aiScansInside', 'aiMovesInside']],
        ['suspicious', 'Suspicious mail', ['ignoreSuspicious']],
        ['skip', 'Skip review', []],
        ['trash', 'Send to Trash', []],
        ['labels', 'Gmail labels', []],
        ['links', 'Links & web pages', ['followLinks', 'landingPage']],
        ['pictures', 'Pictures', ['pictureChecks', 'adultPictures']],
        ['files', 'Attached files', ['yaraScan']],
        ['senders', 'Senders & look-alikes', ['senderStanding', 'nearCopyAnswers', 'certWatch']],
        ['brake', 'Safety brake', ['brakePerHour']],
        ['records', 'Re-checks & records', ['recheck', 'timeZone', 'retentionDays', 'answersLogDays']],
        ['capacity', 'Worker capacity', []],
        ['decides', 'How it decides', []]];
    // (0.6.261) Settings → Policy → Worker capacity (src/worker-scale.js): emails per instance and the most worker
    // instances, automatic or chosen; Save and apply changes only those on the worker (the update job, about a minute).
    function workerScaleCard(ws, projectKnown) {
        const card = h('section', { class: 'card spaced worker-scale' }, h('h2', { text: 'Worker capacity' }));
        if (!ws) { card.append(h('p', { class: 'empty', text: 'Couldn\'t read the worker capacity. Try again in a moment.' })); return card; }
        const set = ws.setting || {}, run = ws.running || {}, env = ws.env || {};
        const src = (chosen, fromEnv, auto) => (chosen ? ` (chosen by ${set.by})` : fromEnv ? ' (settings.env)' : auto);
        const runWords = run.error ? `Cloud Run couldn't be read (${run.error}).` : run.concurrency || run.maxInstances ? `The worker runs now with ${run.concurrency || '?'} emails per instance, at most ${run.maxInstances || '?'} instances.` : null;
        const applied = ws.applied && ws.applied.at ? `Last applied from here ${when(ws.applied.at)} by ${ws.applied.by}: ${ws.applied.phase === 'done' ? 'done' : 'failed (Health → Activity has why)'}.` : null;
        card.append(h('p', { class: 'sub', text: `How much mail the service checks at once. Emails per instance: how many Gmail notifications one worker instance takes at once; each instance checks at most 12 emails at a time and the others wait inside it, so more than about 16 makes mail wait in busy hours instead of starting another instance. The most instances: how many Cloud Run may run at once in a rush; they cost only while they run. Automatic: ${ws.auto.concurrency} emails per instance, and room for ${num(ws.limits.room)} emails at once or one instance per ${ws.limits.perMailboxes} watched mailboxes, whichever is more (at most ${ws.limits.maxInstances[1]}; below ${Math.ceil(ws.limits.room / ws.limits.maxInstances[1])} emails per instance, ${ws.limits.maxInstances[1]} instances hold fewer than ${num(ws.limits.room)} at once). A value here comes before deploy/settings.env's (WORKER_CONCURRENCY, WORKER_MAX_INSTANCES).` }),
            h('dl', { class: 'kv' },
                kvRow('Emails per instance', `${ws.concurrency}${src(set.concurrency, env.concurrency, ' (automatic)')}`),
                kvRow('The most instances', `${ws.maxInstances}${src(set.maxInstances, env.maxInstances, ` (automatic${ws.watched ? `: ${num(ws.watched)} mailboxes watched${Math.ceil(ws.watched / ws.limits.perMailboxes) > ws.limits.maxInstances[1] ? `, which would call for ${num(Math.ceil(ws.watched / ws.limits.perMailboxes))}; ${ws.limits.maxInstances[1]} is the most` : ''}` : ': the mailboxes watched aren\'t counted yet'})`)}`),
                runWords ? kvRow('Running now', runWords) : null,
                ws.pending ? kvRow('Being applied', 'The update job is changing it (about a minute).') : null,
                applied ? kvRow('Last change', applied) : null));
        if (!projectKnown || isModerator()) return card;
        const conc = h('input', { type: 'number', min: String(ws.limits.concurrency[0]), max: String(ws.limits.concurrency[1]), step: '1', value: set.concurrency ? String(set.concurrency) : '', placeholder: `automatic (${ws.auto.concurrency})`, 'aria-label': 'Emails per instance' });
        const max = h('input', { type: 'number', min: '1', max: String(ws.limits.maxInstances[1]), step: '1', value: set.maxInstances ? String(set.maxInstances) : '', placeholder: `automatic (${ws.auto.maxInstances})`, 'aria-label': 'The most instances' });
        const note = h('div', {},
            h('label', { class: 'project' }, h('span', { text: `Emails per instance (${ws.limits.concurrency[0]} to ${ws.limits.concurrency[1]}; empty: automatic)` }), conc),
            h('label', { class: 'project' }, h('span', { text: `The most instances (1 to ${ws.limits.maxInstances[1]}; empty: automatic)` }), max),
            h('div', { class: 'small muted', text: ws.canApply ? 'Save and apply changes only these two settings on the worker, in about a minute (the update job; the build stays as it is). Every later install and update keeps them.' : 'Saved here, applied at the next update (Settings → Update) or install.' }));
        card.append(confirmForm('Save and apply', '/api/worker-scale', () => ({ concurrency: conc.value.trim() || 'auto', maxInstances: max.value.trim() || 'auto', apply: true }),
            (o) => `Worker capacity: ${o.info.concurrency} emails per instance, at most ${o.info.maxInstances} instances. ${o.applying ? 'Applying it now (about a minute).' : o.note || 'Saved.'}`, note, 'Change capacity…'));
        return card;
    }
    async function settings() {   // Policy
        const d = await settingsData();
        const ws = await api('/api/worker-scale').catch(() => null);
        const allowed = ((d.policy && d.policy.allowDomains && d.policy.allowDomains.value) || d.allowDomains || []).length;
        const addresses = d.policy && d.policy.allowAddresses ? d.policy.allowAddresses.value.length : d.allowAddresses;
        const P = d.policy || {};
        const val = (k) => ((P[k] || {}).value !== undefined ? P[k].value : d[k]);
        const mode = val('mode'), move = val('aiThreshold'), sus = val('aiSuspicious');
        const grouped = new Set(POLICY_GROUPS.flatMap(g => g[2]));
        const groups = POLICY_GROUPS.concat(POLICY_ROWS.some(r => !grouped.has(r.key)) ? [['other', 'Other settings', POLICY_ROWS.filter(r => !grouped.has(r.key)).map(r => r.key)]] : []);
        const cards = {};
        for (const [id, , keys] of groups) if (keys.length) cards[id] = policyCard(d, POLICY_ROWS.filter(r => keys.includes(r.key)), '', '');
        pageBusy = () => Object.values(cards).some(c => c.busy());
        const card = { openRow: (key, pick) => { const g = groups.find(x => x[2].includes(key)); if (!g) return; const row = document.getElementById(`part-pol-${g[0]}`); if (row) row.open = true; cards[g[0]].openRow(key, pick); } };
        const onOff = (v) => (v ? 'on' : 'off');
        const skipOn = skipList((P.strictSpam || {}).value !== undefined ? P.strictSpam.value : d.strictSpam).length;
        // (0.6.212) Each row's line names its settings with the same chips as inside (On filled, Off grey, part-way amber, a
        // value outlined), so what is on shows at a glance instead of in a run of plain text.
        const SHORT = { aiThreshold: 'Moves at', aiSuspicious: 'Suspicious from', aiScansInside: 'Reads staff email', aiMovesInside: 'Moves staff email alone',
            suspiciousLabel: 'Label', ignoreSuspicious: 'Ignore suspicious', followLinks: 'Follow links', landingPage: 'Landing page', pictureChecks: 'Picture checks',
            adultPictures: 'Adult pictures', senderStanding: 'Sender standing', nearCopyAnswers: 'Near-copy answers', certWatch: 'Certificate logs', yaraScan: 'YARA scan',
            recheck: 'Re-check', retentionDays: 'Records kept', timeZone: 'Time zone' };
        const chip = (pv) => (pv ? h('span', { class: `pol-pill ${pv.state}`, text: pv.text }) : null);
        const lineChips = (keys) => keys.flatMap((k, i) => {
            const v = k === 'aiScansInside' ? !!(val(k) || val('aiMovesInside')) : val(k);
            return [i ? h('span', { class: 'line-sep', 'aria-hidden': 'true', text: '·' }) : null, h('span', { class: 'line-part' }, `${SHORT[k] || k} `, chip(pillOf(k, v) || { text: String(v == null ? 'UTC' : v), state: 'value' }))];
        });
        const brakeN = val('brakePerHour');
        const lines = {
            mode: [chip(pillOf('mode', mode)), mode === 'enforce' ? ' flagged mail is moved to Spam' : ' nothing is moved, only recorded'],
            ai: lineChips(['aiThreshold', 'aiSuspicious', 'aiScansInside', 'aiMovesInside']),
            suspicious: lineChips(['ignoreSuspicious']),
            labels: (() => { const n = (d.labels || []).length; return n ? [chip({ text: `${n} on`, state: 'on' }), ` ${(d.labels || []).map(k => (LABEL_ITEMS.find(x => x[0] === k) || [k, k])[1]).join(', ')}`] : [chip({ text: 'Off', state: 'off' }), ' no labels in readers\' mailboxes']; })(),
            skip: skipOn ? [chip({ text: 'On', state: 'on' }), ` ${num(skipOn)} sign${skipOn === 1 ? '' : 's'} sent straight to Spam`] : [chip({ text: 'Off', state: 'off' }), ' everything flagged is reviewed'],
            links: lineChips(['followLinks', 'landingPage']),
            pictures: lineChips(['pictureChecks', 'adultPictures']),
            files: lineChips(['yaraScan']),
            senders: lineChips(['senderStanding', 'nearCopyAnswers', 'certWatch']),
            // No number set is the automatic brake (the safe default). (0.6.222) Off (-1): who turned it off and when.
            brake: brakeN === -1 ? [chip(pillOf('brakePerHour', brakeN)), ` ${d.brakeOff && d.brakeOff.at ? `since ${new Date(d.brakeOff.at).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}${d.brakeOff.by ? `, by ${d.brakeOff.by}` : ''} · ` : d.brakeOff && d.brakeOff.env ? 'in settings.env (BRAKE_PER_HOUR=off) · ' : ''}you are alerted at ${num(d.brakeLimit)} moves an hour, nothing stops`]
                : [chip(pillOf('brakePerHour', brakeN)), brakeN ? ' then moving stops' : ` ${num(d.brakeLimit)} moves an hour now, then moving stops`],
            records: lineChips(['recheck', 'retentionDays', 'timeZone']),
            trash: (() => {
                const t = Number(val('trashAi')) || 0, r = Number(val('trashRules')) || 0, k = (val('trashKinds') || []).length;
                const on = [t ? `AI from ${pct(Math.max(t, move))} (${(val('trashAiKinds') || ['phishing']).join(', ')})` : '', r ? `rules from ${num(r)}` : '', k ? `${num(k)} kind${k === 1 ? '' : 's'}` : ''].filter(Boolean);
                return on.length ? [chip({ text: 'On', state: 'on' }), ` ${on.join(' · ')}`] : [chip({ text: 'Off', state: 'off' }), ' moved mail goes to Spam'];
            })(),
            capacity: ws ? [h('span', { class: 'line-part' }, 'Emails per instance ', chip({ text: String(ws.concurrency), state: 'value' })), h('span', { class: 'line-sep', 'aria-hidden': 'true', text: '·' }),
                h('span', { class: 'line-part' }, 'Most instances ', chip({ text: String(ws.maxInstances), state: 'value' })), ` ${ws.setting ? 'chosen' : ws.env && (ws.env.concurrency || ws.env.maxInstances) ? 'settings.env' : 'automatic'}`] : 'How much mail is checked at once',
            decides: 'What is moved, what is only marked, and what is never moved',
            other: 'Settings not in a group above'
        };
        const modeOption = (m, title, text) => h('button', { class: `mode-option${mode === m ? ' current' : ''}`, type: 'button', 'aria-pressed': String(mode === m), disabled: !d.projectKnown && mode !== m,
            onclick: () => { if (mode !== m) card.openRow('mode', m); } },
            h('span', { class: 'mode-option-title' }, title, m === 'monitor' ? h('span', { class: 'safe-badge', text: 'Safe default' }) : null, mode === m ? h('span', { class: 'pol-pill on', text: 'In force' }) : null),
            h('span', { class: 'small', text }));
        const scale = h('div', { class: 'ai-scale', 'aria-hidden': 'true' }, h('span', { class: 'ai-zone sus' }), h('span', { class: 'ai-zone move' }), h('span', { class: 'ai-mark sus' }), h('span', { class: 'ai-mark move' }));
        scale.style.setProperty('--sus', pct(sus, 1)); scale.style.setProperty('--move', pct(move, 1));
        const labels = h('div', { class: 'ai-labels' }, h('span', { class: 'ai-label sus' }, h('b', { text: pct(sus) }), ' the suspicious line'), h('span', { class: 'ai-label move' }, h('b', { text: pct(move) }), ' the move line'));
        const bodyOf = {
            mode: () => [h('section', { class: 'card' }, h('div', { class: 'sub', text: 'Start in Monitor, and switch when Readiness says false alarms are rare. Switching needs the project ID and I agree.' }),
                h('div', { class: 'mode-options', role: 'group', 'aria-label': 'Mode' },
                    modeOption('monitor', 'Monitor', 'Check and record. Nothing is moved.'),
                    modeOption('enforce', 'Enforce', 'Move the mail the policy flags to Spam.'))), cards.mode],
            ai: () => [h('section', { class: 'card' }, h('h3', { text: 'How sure the AI must be' }), scale, labels), cards.ai],
            skip: () => [skipReviewCard(d)],
            trash: () => [trashCard(d)],
            labels: () => [labelsCard(d)],
            capacity: () => [workerScaleCard(ws, d.projectKnown)],
            decides: () => [h('section', { class: 'card' }, h('dl', { class: 'kv' },
                kvRow('Moved: sender outside', d.moveOnRules ? `either one is enough: the AI scores ${pct(d.aiThreshold)} or more, or the rules flag it (a rules score of 5 or more). The AI score needs no rule, link check or other sign to agree.`
                    : `when the AI scores ${pct(d.aiThreshold)} or more (moving on the rule checks is off: the rules alone don't move mail).`),
                kvRow('Moved: sender is staff (inside)', d.aiMovesInside ? (d.moveOnRules ? `as for outside senders, either one is enough: the AI scores ${pct(d.aiThreshold)} or more, or the rules flag it (5 or more). "Let the AI alone move staff email" is on (Settings → Policy): the AI score alone moves a colleague's email too.`
                        : `when the AI scores ${pct(d.aiThreshold)} or more ("Let the AI alone move staff email" is on; MOVE_ON_RULES is off: the rules alone don't move mail).`)
                    : d.moveOnRules ? `only when the rules flag it (a rules score of 5 or more: its links, its headers and the rest), as they do for a staff account taken over. ${d.aiScansInside ? `The AI reads it too (Settings → Policy), but its score alone doesn't move it, even at ${pct(d.aiThreshold)} or more ("Let the AI alone move staff email" is off): it is recorded as suspicious.` : 'The AI doesn\'t read it (Settings → Policy, "AI reads staff email": off).'}`
                    : 'never (the AI score alone doesn\'t move inside mail: "Let the AI alone move staff email" is off; and moving on the rule checks is off).'),
                kvRow('Inside or outside', `inside: the From address is in your own domains (${(d.orgDomains || []).join(', ') || 'none set up yet'}) and Gmail confirmed the sender is real (DMARC) for it. Anything else is outside, a forged staff address too. DMARC only decides this (and whether a Trusted sender counts): an outside sender doesn't have to pass or fail it. A failed DMARC check is also one of the rules' signs (2 or 3 points), never required.`),
                kvRow('Suspicious, not moved', `a rules score of 3 or more (from a sender Gmail confirmed, only when the AI also scores it ${pct(d.aiSuspicious || 0.65)} or more), or an AI score of ${pct(d.aiSuspicious || 0.65)} or more, that doesn't move it${d.aiMovesInside ? '' : ' (an inside sender\'s high AI score included)'}: recorded for review (Review → Suspicious, not moved).`),
                kvRow('Moved as spam', `${d.moveOnRules ? '' : '(moving on the rule checks is off, so nothing is moved as spam) '}list or marketing mail padded with hidden text, or (with an AI model that has a spam answer) mail the AI is ${pct(d.aiThreshold)} or more sure is a business's bulk marketing, from an outside sender Gmail couldn't confirm (DMARC), not in Gmail's Promotions tab, with nothing else suspicious. Never mail from inside. Marketing from a sender Gmail confirmed is never moved for that: it is listed in Review → Promotional, and an admin's Spam answer moves that company's later mail.`),
                kvRow('The rules', 'the rule checks add up signs: dangerous or brand-new links, a look-alike or impersonated sender, forged headers, a failed sender check, requests for passwords, codes or money, a new outside sender. Suspicious from 3, moved from 5. The AI score is separate.'),
                kvRow('Campaign pause', `After ${num(d.campaignHoldAfter)} copies of one campaign are moved on weaker evidence, moving its other copies pauses until you confirm it as phishing or dismiss it as a false alarm; until then they stay in the Inbox, like any email not moved. Strong evidence never pauses (CAMPAIGN_HOLD_AFTER)`),
                kvRow('Alerts', d.alertEmail ? `Emailed to ${d.alertEmail} by Cloud Monitoring` : 'Shown in Health → Activity; not emailed (ALERT_EMAIL, deploy/install.sh)'),
                kvRow('Never moved', allowed || addresses ? `Trusted senders: ${num(allowed)} domain${allowed === 1 ? '' : 's'} and ${num(addresses)} address${addresses === 1 ? '' : 'es'} (Settings → Sender lists)` : 'nobody on Trusted senders (Settings → Sender lists)'),
                kvRow('Label on moved mail', d.movedLabel)))]
        };
        const out = [h('h1', { text: 'Policy' }), h('p', { class: 'sub', text: 'What is moved to Spam, and when, in groups. Open one to see and change its settings; each change is confirmed with the Google Cloud project ID and noted in Health → Activity. The rest is set when the service is deployed (deploy/settings.env).' })];
        for (const [id, label] of groups) {
            const key = `pol-${id}`;
            const body = h('div', { class: 'join-body' });
            const row = h('details', { class: 'card join-row', id: `part-${key}` }, h('summary', {}, h('span', { class: 'join-name', text: label }), h('span', { class: 'join-line small muted' }, ...[].concat(lines[id] || '').filter(Boolean))), body);
            let loaded = false;
            const load = () => { if (loaded) return; loaded = true; body.replaceChildren(...(bodyOf[id] ? bodyOf[id]() : [cards[id]]).filter(Boolean)); };
            row.addEventListener('toggle', () => { if (row.open) { joinedOpen.add(key); load(); } else joinedOpen.delete(key); });
            if (joinedOpen.has(key)) { row.open = true; load(); }
            out.push(row);
        }
        return out;
    }

    // (0.6.26) Spam people took back: when someone moves mail the service moved as spam back out of Spam, that sender's
    // spam isn't moved for them again (6 months); when 3 or more people did, for no one, until an admin keeps moving it.
    async function spamRescuedCard() {
        let list = [];
        try { list = (await api('/api/spam-rescued')).list || []; } catch (e) { return null; }
        const card = h('section', { class: 'card spaced' }, h('h2', { text: 'Spam people took back' }),
            h('p', { class: 'sub', text: 'When someone moves mail the service moved as spam back out of Spam, that sender\'s spam isn\'t moved for them again for 6 months (only from a sender Gmail verified; phishing is never affected: it is still checked and moved). When 3 or more people took back the same sender\'s, it isn\'t moved as spam for anyone; it is listed here. If it is mail your district wants, add it to Trusted senders above; if it is spam after all, keep moving it (each person who took some back still keeps theirs).' }));
        if (!list.length) { card.append(h('p', { class: 'empty', text: 'No sender yet: nobody\'s spam has been taken back by 3 or more people.' })); return card; }
        const draw = (rows) => {
            card.querySelectorAll('table').forEach(t => t.remove());
            card.append(h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Sender', 'People who took it back', 'Last', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, rows.map(r => h('tr', {}, h('td', { text: r.sender }), h('td', { 'data-sort': String(r.people), text: num(r.people) }), h('td', { 'data-sort': String(r.last || 0), text: dayOf(r.last) }),
                    h('td', {}, isModerator() ? null : h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                        e.target.disabled = true;
                        try { const out = await api('/api/spam-rescued', { method: 'POST', body: { sender: r.sender, keep: !r.keep } }); toast(r.keep ? `Spam from ${r.sender} is no longer moved for anyone.` : `Spam from ${r.sender} is moved to Spam again.`); draw(out.list || []); }
                        catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, r.keep ? 'Stop moving it' : 'Keep moving it'),
                        r.keep ? h('span', { class: 'small muted', text: ` Moved again${r.keepBy ? ` (${r.keepBy})` : ''}` }) : null))))));
        };
        draw(list);
        return card;
    }
    // (0.6.52) Promotional senders kept: companies an admin answered Keep in Review → Promotional; an admin removes one (its
    // promotional mail is listed again). (0.6.90) Promotional senders sent to Spam, the same way: companies answered Spam there.
    // (0.6.221) extra: { head, get(row) }, a column after the first (Accounts that send under staff names: Names allowed).
    async function promoCompanyCard({ api: path, title, sub, byHead, removed, nameHead = 'Company', empty = 'No company yet.', extra = null }) {
        let list = [];
        try { list = (await api(path)).list || []; } catch (e) { return null; }
        const card = h('section', { class: 'card spaced' }, h('h2', { text: title }), h('p', { class: 'sub', text: sub }));
        const draw = (rows) => {
            card.querySelectorAll('table, p.empty').forEach(t => t.remove());
            if (!rows.length) { card.append(h('p', { class: 'empty', text: empty })); return; }
            card.append(h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, [nameHead, ...(extra ? [extra.head] : []), byHead, 'Since', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, rows.map(r => h('tr', {}, h('td', { text: r.company }), extra ? h('td', { text: extra.get(r) }) : null, h('td', { text: r.from === 'earlier' ? `${r.by || ''} (an earlier answer)` : (r.by || '') }), h('td', { 'data-sort': String(r.at || 0), text: dayOf(r.at) }),
                    h('td', {}, isModerator() ? null : h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                        e.target.disabled = true;
                        try { const out = await api(path, { method: 'POST', body: { company: r.company } }); toast(removed(r.company)); draw(out.list || []); }
                        catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Remove')))))));
        };
        draw(list);
        return card;
    }
    const promoKeptCard = () => promoCompanyCard({ api: '/api/promotional-kept', title: 'Promotional senders kept', byHead: 'Kept by',
        sub: 'Companies whose promotional mail an admin chose to keep (Review → Promotional → Keep). Each is the sender\'s own domain, never the platform it sends through.',
        removed: (c) => `${c}'s promotional mail is listed in Review again.` });
    // (0.6.94) Accounts in your domains an admin allowed to send under other staff members' names (a Safe (false alarm) on such an email).
    // (0.6.221) Each allowance covers the names it was marked safe for (Names allowed); one from before 0.6.221 covers every name.
    const staffSendersCard = () => promoCompanyCard({ api: '/api/staff-name-senders', title: 'Accounts that send under staff names', byHead: 'Allowed by', nameHead: 'Account', empty: 'No account yet.',
        extra: { head: 'Names allowed', get: (r) => (r.names == null ? 'Every name (allowed before 0.6.221)' : `${r.names} name${r.names === 1 ? '' : 's'} (${r.names === 1 ? 'marked safe' : 'latest'} ${when(r.namesAt)})`) },
        sub: 'Accounts in your domains whose mail is signed with other staff members\' names on purpose: a school system, a merge tool or a shared office account. An admin marked such an email safe. Since 0.6.221 that covers only the names it was marked safe for: the same account signing as someone else is checked again. Remove an account to check it for every name again.',
        removed: (c) => `${c}'s mail is checked for another staff member's name again.` });
    const promoSpamCard = () => promoCompanyCard({ api: '/api/promotional-spam', title: 'Promotional senders sent to Spam', byHead: 'Answered Spam by',
        sub: 'Companies whose promotional mail an admin answered Spam (Review → Promotional, with "also send future mail straight to Spam"): their later promotional mail goes straight to Spam, from any of their addresses or mailing subdomains. Their receipts and other mail are checked as usual. A person who takes its mail back out of Spam keeps getting it.',
        removed: (c) => `${c}'s promotional mail is listed in Review again (addresses on Spam senders still go to Spam).` });
    // (0.6.199) Known phone numbers: numbers whose owner your admins know (a vendor's support line, your own offices). A "call
    // this number" email that gives only known numbers isn't counted as the callback scam (src/engine/phones.js). Admins only.
    const phoneShown = (n) => `${n.slice(0, 3)}-${n.slice(3, 6)}-${n.slice(6)}`;
    // (0.6.199) On an email's page: the numbers a "call this number" email gives (its callback-numbers sign), to add one to
    // Known phone numbers once an admin has checked it on the company's own website. Folded away: it must be deliberate.
    function knownPhoneOffer(m) {
        if (isModerator() || !m || !Array.isArray(m.signals)) return null;
        const sg = m.signals.find(x => x && x.kind === 'callback-numbers' && Array.isArray(x.phones) && x.phones.length);
        if (!sg) return null;
        const domain = (m.sender && m.sender.domain) || '';
        const pick = h('select', { 'aria-label': 'The number' }, sg.phones.map(n => h('option', { value: n, text: phoneShown(n) })));
        const label = h('input', { type: 'text', value: domain ? `${domain} support` : '', maxlength: '80', 'aria-label': 'Whose number it is' });
        const add = h('button', { class: 'btn', type: 'button', onclick: async () => {
            try { await api('/api/known-phones', { method: 'POST', body: { number: pick.value, label: label.value } }); toast(`${phoneShown(pick.value)} is now a known number: a "call this number" email that gives only known numbers isn't counted as the scam. Use Check again on this email to see it judged that way.`); }
            catch (e) { toast(e.message, { error: true }); }
        } }, 'Add to Known phone numbers');
        return h('details', { class: 'known-phone-opt' }, h('summary', { class: 'small', text: 'Is a number it gives the company\'s real one? Add it to Known phone numbers' }),
            h('p', { class: 'small muted', text: 'Only after checking it on the company\'s own website or in your own records: the scam types its own number into a real invoice, and a scammer\'s number added here would hide the next one.' }),
            h('div', { class: 'actions' }, pick, label, add));
    }
    async function knownPhonesCard() {
        if (isModerator()) return null;
        let d;
        try { d = await api('/api/known-phones'); } catch (e) { return null; }
        const number = h('input', { type: 'tel', placeholder: '800-555-0100', 'aria-label': 'Phone number', autocomplete: 'off' });
        const label = h('input', { type: 'text', placeholder: 'Whose: the company or office it reaches', 'aria-label': 'Whose number it is', maxlength: '80', autocomplete: 'off' });
        const add = h('button', { class: 'btn', type: 'button', onclick: async () => {
            try { await api('/api/known-phones', { method: 'POST', body: { number: number.value, label: label.value } }); toast('Added to Known phone numbers.'); render(); }
            catch (e) { toast(e.message, { error: true }); }
        } }, 'Add');
        const remove = (n) => async () => {
            if (!window.confirm(`Remove ${phoneShown(n)} from Known phone numbers? "Call this number" emails that give it are counted again.`)) return;
            try { await api('/api/known-phones', { method: 'POST', body: { remove: n } }); toast('Removed.'); render(); } catch (e) { toast(e.message, { error: true }); }
        };
        return h('section', { class: 'card spaced' }, h('h2', { text: 'Known phone numbers' }),
            h('p', { class: 'sub', text: 'Numbers whose owner you know: a vendor\'s or payment service\'s support line, your own offices. The "call this number" scam types its own number into a real invoice or bill; an email whose only numbers are on this list (or the built-in ones below) isn\'t counted as that scam, as calling them reaches who they say. Add a number only from the company\'s own website or your own records, never from the email itself. An email\'s page also offers to add the numbers a flagged email gives, once you have checked them.' }),
            d.list.length ? h('div', { class: 'table-wrap row-cards' }, h('table', {}, h('thead', {}, h('tr', {}, ['Number', 'Whose', 'Added by', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, d.list.map(x => h('tr', {}, h('td', { 'data-label': 'Number', text: phoneShown(x.number) }), h('td', { 'data-label': 'Whose', text: x.label }),
                    h('td', { 'data-label': 'Added by', class: 'small', text: `${x.by || ''}${x.at ? `, ${when(x.at)}` : ''}` }),
                    h('td', {}, h('button', { class: 'btn sm', type: 'button', onclick: remove(x.number) }, 'Remove')))))))
                : h('p', { class: 'muted', text: 'None added yet.' }),
            h('div', { class: 'actions' }, number, label, add),
            h('h3', { text: 'Learned' }),
            h('p', { class: 'small muted', text: 'Toll-free numbers learned as a company\'s own, two ways: from a "call this number" email marked safe, and (since 0.6.267) from the company\'s own mail, when the same number is in its clean mail on 3 different days at least a week apart and nothing from it was flagged in between. Only from a company\'s own domain that Gmail confirmed; each counts only in that company\'s own confirmed mail, never in anyone else\'s. Never from personal accounts, payment services or platforms where someone else writes part of the email, mail from inside, or a number reported to the FTC or FCC; local numbers are never learned (add them above). A Phishing or Spam answer on that company\'s email takes its numbers off (and stops learning from its mail for 30 days); Undo or Remove takes one off, and a number removed isn\'t learned from that company\'s mail again.' }),
            (d.learned || []).length ? h('div', { class: 'table-wrap row-cards' }, h('table', {}, h('thead', {}, h('tr', {}, ['Number', 'Company domain', 'Learned', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, d.learned.map(x => h('tr', {}, h('td', { 'data-label': 'Number', text: phoneShown(x.number) }), h('td', { 'data-label': 'Company domain', text: x.domain }),
                    h('td', { 'data-label': 'Learned', class: 'small' }, x.from === 'mail' ? `from its own mail${x.days ? ` (on ${x.days} days)` : ''}${x.at ? `, ${when(x.at)}` : ''}` : `${x.by || ''}${x.at ? `, ${when(x.at)}` : ''}${x.key ? ' ' : ''}`, x.key ? h('a', { href: `#/message?${q({ key: x.key })}`, text: '(the email)' }) : null),
                    h('td', {}, h('button', { class: 'btn sm', type: 'button', onclick: async () => {
                        if (!window.confirm(`Remove ${phoneShown(x.number)} (${x.domain})? Its "call this number" emails are counted again.`)) return;
                        try { await api('/api/known-phones', { method: 'POST', body: { forget: x.id } }); toast('Removed.'); render(); } catch (e) { toast(e.message, { error: true }); }
                    } }, 'Remove')))))))
                : h('p', { class: 'muted small', text: 'None learned yet.' }),
            h('details', {}, h('summary', { class: 'small', text: `Built in (${num(d.builtIn.length)}): read from each company's own website` }),
                h('ul', { class: 'small plain-list' }, d.builtIn.map(x => h('li', { text: `${phoneShown(x.number)}: ${x.label}` })))));
    }
    // (0.6.56) Remembered Not phishing answers: identical emails an admin answered Not phishing (src/remember.js); an admin
    // removes one (its later copies are judged as usual again); moderators see the list.
    async function rememberedCard() {
        let list = [];
        try { list = (await api('/api/remembered')).list || []; } catch (e) { return null; }
        const card = h('section', { class: 'card spaced' }, h('h2', { text: 'Remembered answers' }),
            h('p', { class: 'sub', text: 'Emails marked safe (not phishing or spam) in Review, an email\'s page or Mail: their identical copies are marked safe too. And answers for near copies (Settings → Policy → Near-copy answers): an email answered Safe, Phishing or Spam answers the same email written again with other numbers, dates or names, from the same sender organization, Gmail confirming the sender. "Was" shows what the service had taken the email for. Each is kept as a one-way hash of the email, with its sender and subject line for this list.' }));
        const draw = (rows) => {
            card.querySelectorAll('div.table-wrap, table, p.empty').forEach(t => t.remove());
            if (!rows.length) { card.append(h('p', { class: 'empty', text: 'No answer remembered yet.' })); return; }
            // (0.6.64) Inside the card: long addresses and subjects wrap; a narrow card scrolls the table sideways.
            card.append(h('div', { class: 'table-wrap' }, h('table', { class: 'tbl fit remembered' },
                h('thead', {}, h('tr', {}, ['Sender', 'Subject', 'Covers', 'Was', 'Answered by', 'Copies since', 'Until', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, rows.map(r => h('tr', {}, h('td', { text: r.sender }), h('td', { text: r.label || '–' }),
                    h('td', { text: `${r.kind === 'near' ? `Near copies from ${r.org || 'the sender'}` : 'Identical copies'}: ${({ safe: 'Safe', phishing: 'Phishing', spam: 'Spam' })[r.answer] || 'Safe'}` }), h('td', {}, r.was ? h('span', { class: `kind-tag ${/^Phishing/.test(r.was) ? 'needs' : ''}`, text: r.was }) : h('span', { class: 'muted', title: 'Marked safe before 0.6.59, which began keeping what the service had taken it for', text: '–' })), h('td', { text: r.by || '' }),
                    h('td', { 'data-sort': String(r.hits || 0), text: `${num(r.hits || 0)}${r.last && r.hits ? ` (last ${dayOf(r.last)})` : ''}` }), h('td', { 'data-sort': String(r.until || 0), text: dayOf(r.until) }),
                    h('td', {}, isModerator() ? null : h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                        e.target.disabled = true;
                        try { const out = await api('/api/remembered', { method: 'POST', body: { id: r.id } }); toast(r.kind === 'near' ? 'Removed: its near copies are judged as usual again.' : 'Removed: its later copies are judged as usual again.'); draw(out.list || []); }
                        catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Remove'))))))));
        };
        draw(list);
        return card;
    }
    // (0.6.29) Brand senders the reviewers confirmed: a "False alarm" on an email whose only sign was a brand's name from
    // another verified domain. An admin removes one; moderators see the list.
    async function brandSendersCard() {
        let list = [], missed = [];
        try { const d = await api('/api/brand-senders'); list = d.list || []; missed = d.missed || []; } catch (e) { return null; }
        const card = h('section', { class: 'card spaced' }, h('h2', { text: 'Brand senders' }),
            h('p', { class: 'sub', text: 'A company that sends for a brand from its own domain (Walmart\'s invoices from TreviPay, a bank\'s mail about the card it issues in a store\'s name) gets "the sender\'s name says the brand, but the address isn\'t the brand\'s". When a reviewer answers False alarm on such an email, and that was its only sign and Gmail confirmed the sender is real, the brand and the domain are listed here: from then on its verified mail under that brand\'s name isn\'t counted as an imitation, and the AI is told it is the brand\'s sender. Every other check still applies, and a forged copy is judged as before. Remove one to undo it.' }));
        // (0.6.81) False alarms with a brand's name that weren't added, and why: the list learns from one case only.
        const missedPart = missed.length ? h('div', { class: 'missed-brands' }, h('h3', { text: 'Marked safe, with a brand\'s name, but not added' }),
            h('p', { class: 'small muted', text: 'The last 90 days. This list only learns from an email whose one warning was "the sender\'s name says the brand, but the address isn\'t the brand\'s", from a sender Gmail confirmed. These weren\'t added, for the reason given; Remembered answers and sender standing (Settings → Policy) still learn from them.' }),
            h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Brand', 'Sender domain', 'Emails', 'Why not added'].map(t => h('th', { text: t })))),
                h('tbody', {}, missed.map(m => h('tr', {}, h('td', { text: m.brand }), h('td', { text: m.domain }), h('td', { class: 'num', text: num(m.count) }), h('td', { class: 'small', text: m.why })))))) : null;
        if (!list.length) { card.append(h('p', { class: 'empty', text: missed.length ? 'None added yet.' : 'None yet: no false alarm of this kind has been answered.' })); if (missedPart) card.append(missedPart); return card; }
        const draw = (rows) => {
            card.querySelectorAll(':scope > table, :scope > p.empty').forEach(t => t.remove());
            if (!rows.length) { card.append(h('p', { class: 'empty', text: 'None left.' })); return; }
            card.append(h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Brand', 'Sender domain', 'Confirmed by', 'Last', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, rows.map(r => h('tr', {}, h('td', { text: r.brand }), h('td', { text: r.domain }), h('td', { text: `${r.by || '–'}${r.count > 1 ? ` (${num(r.count)} emails)` : ''}` }), h('td', { 'data-sort': String(r.last || r.at || 0), text: dayOf(r.last || r.at) }),
                    h('td', {}, isModerator() ? null : h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                        e.target.disabled = true;
                        try { const out = await api('/api/brand-senders', { method: 'POST', body: { key: r.key } }); toast(`${r.domain} is no longer a confirmed sender for ${r.brand}.`); draw(out.list || []); }
                        catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Remove')))))));
        };
        draw(list);
        if (missedPart) card.append(missedPart);
        return card;
    }
    // (0.6.30) The allow lists' 30-day check: the domains whose registration or reputation changed. A suspended one isn't
    // trusted until an admin answers "Still trusted" (with the project ID), which can also release the emails it got
    // while suspended (answered as false alarms: those in Spam go back to the Inbox).
    async function allowReviewCard() {
        let d;
        try { d = await api('/api/allow-watch'); } catch (e) { return null; }
        const rows = d.review || [];
        const card = h('section', { class: 'card spaced' + (rows.length ? ' allow-review' : '') }, h('h2', { text: rows.length ? `Needs review: ${num(rows.length)}` : 'The 30-day check' }),
            h('p', { class: 'sub', text: `Every domain on these lists (${num(d.watched || 0)} now) is looked up every 30 days: its registration (when it was registered, when it expires, its registrar and name servers) and its reputation (Cloudflare, the phishing lists, Spamhaus). If it was registered again, expired, or is now blocked or listed, it may have lapsed and been taken by someone else: it is suspended, not trusted until you answer, and its emails are checked like anyone's. A new registrar or new name servers only flag it. Each one found is also emailed to the admins.` }));
        if (!rows.length) { card.append(h('p', { class: 'empty', text: 'Nothing to review: no domain on the lists has changed.' })); return card; }
        // (0.6.39) Each domain's own answer, its project ID (for a suspended one) beside the button it confirms.
        const answer = (r, release, idBox) => async (e) => {
            e.target.disabled = true;
            try {
                const out = await api('/api/allow-watch', { method: 'POST', body: { domain: r.domain, release, projectId: idBox ? idBox.value.trim() : '' } });
                toast(`${r.domain} stays on its list${r.suspended ? ' and is no longer suspended' : ''}${release ? `: ${num(out.answered)} email${out.answered === 1 ? '' : 's'} marked safe, ${num(out.released)} moved back to the Inbox` : ''}.`);
                render();
            } catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; }
        };
        for (const r of rows) {
            const idBox = r.suspended && !isModerator() ? h('input', { type: 'text', class: 'project-input', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': `Google Cloud project ID, to keep ${r.domain} on its list` }) : null;
            card.append(h('div', { class: `review-row ${r.suspended ? 'suspended' : ''}` },
                h('div', { class: 'review-head' }, h('b', { text: r.domain }), h('span', { class: `kind-tag ${r.suspended ? 'needs' : 'changed'}`, text: r.suspended ? 'Suspended' : 'Changed' }),
                    h('span', { class: 'small muted', text: ` on ${r.lists.join(', ')} · found ${when(r.at)}` })),
                h('ul', { class: 'small' }, r.changes.map(c => h('li', { text: `${c.text[0].toUpperCase()}${c.text.slice(1)}.` }))),
                r.emails ? h('p', { class: 'small' }, `${num(r.emails)} email${r.emails === 1 ? '' : 's'} from it ${r.suspended ? 'were checked like anyone\'s while it was suspended' : 'were recorded since'}${r.moved ? ` (${num(r.moved)} moved to the Spam folder)` : ''}: `, h('a', { href: `#/messages?${q({ q: `@${r.domain}` })}`, text: 'see them' }), '.') : null,
                isModerator() ? null : h('div', { class: 'review-actions' },
                    idBox ? h('label', { class: 'project inline' }, h('span', { text: 'Project ID, to confirm' }), idBox) : null,
                    h('button', { class: 'btn', type: 'button', onclick: answer(r, false, idBox) }, 'Keep it on the list'),
                    r.emails ? h('button', { class: 'btn', type: 'button', onclick: answer(r, true, idBox) }, `Keep it, and mark its ${num(r.emails)} email${r.emails === 1 ? '' : 's'} safe`) : null,
                    h('span', { class: 'small muted', text: ' Not wanted any more? Remove it from its list below.' }))));
        }
        return card;
    }
    // (0.6.35) Settings → Sender lists (was Allowlist): one card per list, each with a label for what it does.
    const LIST_LABELS = {
        trusted: ['Never moved', 'trusted', 'Its mail is never moved or marked suspicious, whatever the checks find, as long as Gmail confirms the sender is real (DMARC) for it (a forged address is judged like any other).'],
        spam: ['Always to Spam', 'spam', 'Its verified mail goes straight to Spam, as spam, whatever the other checks find (monitor mode: recorded as "would move"). A forged copy, mail from inside, and a person who took its spam back are judged as usual.'],
        brand: ['Brand\'s own sender', 'brand', 'Its verified mail under the brand\'s name isn\'t counted as an imitation; every other check still applies.'],
        link: ['Link site allowed', 'link', 'Not a sender: a phishing list\'s listing of the whole domain doesn\'t flag links to it, nor is it called a brand\'s look-alike (the other link checks still apply).'],
        kept: ['Not moved for some people', 'kept', 'People took its spam back out of Spam: not moved as spam for them (for anyone once 3 did).'],
        staffNames: ['Sends under staff names', 'kept', 'Its mail signed with another staff member\'s name isn\'t counted as posing as a colleague; every other check still applies.'],
        promoSpam: ['Promotional, to Spam', 'spam', 'An admin answered Spam in Review → Promotional: its promotional mail goes straight to Spam, from any of its addresses (monitor mode: recorded as "would move"). Its other mail, a forged copy, and a person who took its spam back are judged as usual.'],
        promo: ['Promotional, kept', 'promo-kept', 'An admin answered Keep in Review → Promotional: its promotional mail isn\'t listed there again. It is still checked as usual, and moved if it is phishing or spam.'],
        remembered: ['Marked safe', 'remembered', 'An identical email (the same sender, subject, text, links and attachments) was marked safe (not phishing or spam): its later copies to anyone are answered the same way and left alone, for 90 days, when Gmail confirms the sender (DMARC) and nothing outside the email says otherwise. An answer for near copies (Safe, Phishing or Spam) covers the same email written again with other numbers, dates or names, from the same sender organization. Only a hash of the email is kept.'],
        company: ['A company\'s own domain', 'company', 'Its mail under the company\'s name isn\'t counted as an imitation, and links between it and the company\'s other domains aren\'t counted as disguised; every other check still applies.']
    };
    const listHead = (k) => h('div', { class: 'list-head' }, h('span', { class: `list-label ${LIST_LABELS[k][1]}`, text: LIST_LABELS[k][0] }), h('span', { class: 'small muted', text: LIST_LABELS[k][2] }));
    // (0.6.130) Settings → Sender lists → DMARC exceptions: made from an email (Review or its page), removed here.
    async function dmarcExceptionsCard() {
        let list = [];
        try { list = (await api('/api/dmarc-exceptions')).list || []; } catch (e) { return null; }
        const card = h('section', { class: 'card spaced', id: 'dmarc-exceptions' }, h('h2', { text: 'DMARC exceptions' }),
            h('p', { class: 'sub', text: 'Single addresses whose mail fails Gmail\'s DMARC check, counted as verified when it carries the proof the email they were made from carried (a DKIM signature by one domain, or SPF passing for one). A forged copy without it is judged as unverified, and every other check still runs. Made from an email (Review, or the email\'s page: "Make a DMARC exception") by an admin or a moderator, or below by hand, with a warning (by hand, also the project ID). One a moderator made waits for an admin to keep or remove it. One on a shared sending service never makes the address a Trusted sender.' }));
        const draw = (rows) => {
            card.querySelectorAll('table, p.empty').forEach(t => t.remove());
            // (0.6.206) Who made it and as what, when, and from which email; one a moderator made can be kept (it leaves Today) or removed.
            const keep = (r) => h('button', { class: 'btn primary', type: 'button', onclick: async (e) => {
                e.target.disabled = true;
                try { const out = await api('/api/dmarc-exceptions', { method: 'POST', body: { address: r.address, keep: true } }); toast(`Kept: the DMARC exception for ${r.address}.`); draw(out.list || []); }
                catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Keep it');
            card.append(rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'tbl fit words' }, h('thead', {}, h('tr', {}, ['Address', 'Proof it needs', 'Made by', 'When', 'From the email'].map(t => h('th', { text: t })), h('th', { class: 'sr-th' }, h('span', { class: 'sr-only', text: 'Keep or remove' })))),
                h('tbody', {}, rows.map(r => h('tr', { id: `dmarc-${r.address}`, class: r.toCheck ? 'row-alert' : '' }, h('td', {}, h('span', { class: 'list-label small-label', text: 'DMARC exception' }), ' ', h('b', {}, breakable(r.address)),
                        r.toCheck ? h('div', { class: 'small', text: 'Made by a moderator: keep it, or remove it.' }) : null),
                    h('td', {}, `${r.kind === 'dkim' ? 'DKIM signature by' : 'SPF passing for'} `, breakable(r.domain), r.shared ? ' (a shared sending service: weaker; never trusted)' : ''),
                    h('td', {}, r.by ? breakable(r.by) : '–', h('div', { class: 'small muted', text: r.byRole === 'moderator' ? 'moderator' : 'administrator' }), r.checkedBy ? h('div', { class: 'small muted', text: `kept by ${r.checkedBy}` }) : null),
                    h('td', { class: 'nowrap', 'data-sort': String(r.at || 0), text: r.at ? when(r.at) : '–' }),
                    h('td', {}, r.email && r.email.key ? h('a', { href: `#/message?${q({ key: r.email.key })}`, text: r.email.subject || 'the email' })
                        : r.email && r.email.subject ? h('span', { text: r.email.subject }) : h('span', { class: 'muted', text: r.from === 'typed' || r.from === 'record' ? 'typed on this page' : '–' })),
                    h('td', {}, h('div', { class: 'btn-stack' }, r.toCheck && !isModerator() ? keep(r) : null, isModerator() ? null : h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                        e.target.disabled = true;
                        try { const out = await api('/api/dmarc-exceptions', { method: 'POST', body: { address: r.address, remove: true } }); toast(`${r.address} is judged by Gmail's DMARC check again.`); draw(out.list || []); }
                        catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Remove'))))))))
                : h('p', { class: 'empty', text: 'None.' }));
        };
        draw(list);
        // (0.6.131) A typed entry: one address; its proof found on a recorded email, or typed from Gmail's "Show original". The
        // same warning, "I understand" box and project ID as from an email.
        if (!isModerator()) card.append(dmarcExceptionForm((rows) => { draw(rows); card.append(card.querySelector('.dmarc-exc-add')); }));
        return card;
    }
    function dmarcExceptionForm(redraw) {
        const addr = h('input', { type: 'text', placeholder: 'noreply@vendor.example', 'aria-label': 'Address for a DMARC exception', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' });
        const find = h('button', { class: 'btn', type: 'button' }, 'Find its proof');
        const step2 = h('div', { class: 'dmarc-exc-step2' });
        const form = h('details', { class: 'dmarc-exc-add spaced' }, h('summary', { text: 'Add an address by hand…' }),
            h('p', { class: 'small muted', text: 'One exact address only. Its proof is taken from the newest email recorded from it, or typed by you from one of its emails.' }),
            h('div', { class: 'row' }, addr, ' ', find), step2);
        const kindSel = h('select', { 'aria-label': 'Which proof' }, h('option', { value: 'dkim', text: 'DKIM signing domain' }), h('option', { value: 'spf', text: 'SPF envelope domain' }));
        const domainIn = h('input', { type: 'text', placeholder: 'mail.vendor.example', 'aria-label': 'Proof domain', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' });
        const show = (address, pin, note) => {
            const understood = h('input', { type: 'checkbox' });
            const proj = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
            const go = h('button', { class: 'btn danger', type: 'button', disabled: true }, 'Make the DMARC exception');
            const typed = !pin;
            const proofText = () => { const k = typed ? kindSel.value : pin.kind, d = typed ? domainIn.value.trim().toLowerCase() : pin.domain; return d ? (k === 'dkim' ? `a DKIM signature by ${d}` : `SPF passing for ${d}`) : 'the proof you type'; };
            const label = h('span');
            const ready = () => { label.textContent = `I understand: mail from ${address} carrying ${proofText()} will count as verified, though Gmail's DMARC check fails.`; go.disabled = !(understood.checked && proj.value.trim() && (!typed || domainIn.value.trim())); };
            for (const el of [understood, proj, domainIn, kindSel]) { el.addEventListener('input', ready); el.addEventListener('change', ready); }
            go.addEventListener('click', async () => {
                go.disabled = true;
                try {
                    const out = await api('/api/dmarc-exceptions', { method: 'POST', body: Object.assign({ address, understood: true, projectId: proj.value.trim() }, typed ? { kind: kindSel.value, domain: domainIn.value.trim() } : {}) });
                    toast(`DMARC exception made for ${out.address}: its mail with ${out.pin.kind === 'dkim' ? `a DKIM signature by ${out.pin.domain}` : `SPF passing for ${out.pin.domain}`} counts as verified from now on.${out.pin.shared ? ' It is a shared sending service: it never makes the address a Trusted sender.' : ''}`);
                    addr.value = ''; step2.replaceChildren(); form.open = false; redraw(out.list || []);
                } catch (e) { toast(`Couldn't make the exception: ${e.message}`, { error: true }); ready(); }
            });
            step2.replaceChildren(
                note ? h('p', { class: 'small', text: note }) : null,
                typed ? h('div', {},
                    h('p', { class: 'small muted', text: 'In Gmail, open one of its emails, then ⋮ → Show original. In the Authentication-Results line, "dkim=pass header.i=@…" (or header.d=…) names the DKIM signing domain; "spf=pass … smtp.mailfrom=…@…" names the SPF envelope domain (the part after @). Prefer DKIM. If neither says pass, no exception is possible: ask the sender to fix its mail.' }),
                    h('div', { class: 'row' }, kindSel, ' ', domainIn)) : h('p', { class: 'small', text: `Found on a recorded email: ${pin.kind === 'dkim' ? `a DKIM signature by ${pin.domain}` : `SPF passing for ${pin.domain}`}.` }),
                h('div', { class: 'alert warning' }, h('div', {},
                    h('b', { text: 'Only for a sender you know and expect, and only this one address. ' }),
                    `Its mail fails Gmail's DMARC check, so Gmail can't confirm it is real. The exception counts its mail as verified when it carries the proof above; a forged copy without it is still judged as unverified, and every other check still runs. A Trusted senders entry for the address then applies to that mail (never through a shared sending service: SendGrid, Amazon SES and the like, whose proof anyone with an account there can produce). If the sender can fix its DMARC, that is better: ask them.`)),
                h('label', { class: 'choice' }, understood, label),
                h('div', { class: 'row' }, h('label', { class: 'small', text: 'Google Cloud project ID ' }), proj, ' ', go));
            ready();
        };
        find.addEventListener('click', async () => {
            const a = addr.value.trim().toLowerCase();
            if (!a) return;
            find.disabled = true;
            try {
                const r = await api(`/api/dmarc-exception-find?address=${encodeURIComponent(a)}`);
                if (r.pin) show(a, r.pin, r.pin.shared ? `${r.pin.domain} is a shared sending service: anyone with an account there can produce that proof, so this exception is weaker, and it never makes the address a Trusted sender.` : '');
                else if (r.needsProof) show(a, null, r.note);
                else step2.replaceChildren(h('p', { class: 'small', text: `No exception is possible: ${r.refused || 'no answer'}` }));
            } catch (e) { step2.replaceChildren(h('p', { class: 'small', text: `Couldn't look it up: ${e.message}` })); }
            finally { find.disabled = false; }
        });
        return form;
    }
    // (0.6.49) Settings → Sender lists → Company domains: the domains public records proved a company's (learned by the
    // service, read-only here), and those an admin confirmed from a registry's own web page, for registries the service
    // can't read (EURid's .eu). A confirmed one needs where it was checked; it can be removed.
    async function companyDomainsCard() {
        let d;
        try { d = await api('/api/company-domains'); } catch (e) { return null; }
        const card = h('section', { class: 'card spaced' }, h('h2', { text: 'Company domains' }), listHead('company'),
            h('p', { class: 'sub', text: 'The service proves which domains belong to a well-known company from public records (name servers, DMARC reporting, the registrant in RDAP or WHOIS, a corporate registrar) and keeps the answers for 60 days. Some registries show the owner only on their own website, which the service can\'t read (EURid\'s, for .eu). When you have checked such a page yourself, confirm the domain here and say where you checked it.' }));
        const draw = (data) => {
            card.querySelectorAll('table, p.empty').forEach(t => t.remove());
            const at = card.querySelector('.company-add');
            const rows = [...(data.confirmed || []), ...(data.proven || [])];
            const tbl = rows.length ? h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Domain', 'Company', 'How it is known', 'When', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, rows.map(r => h('tr', {}, h('td', {}, h('b', { text: r.domain })), h('td', { text: r.name }),
                    h('td', {}, r.by ? h('span', { class: 'kind-tag changed', text: 'Confirmed' }) : r.state === 'likely' ? h('span', { class: 'kind-tag needs', text: 'Likely' }) : h('span', { class: 'kind-tag', text: 'Proven' }), ' ', h('span', { class: 'small', text: r.by ? `${r.note} · by ${r.by}` : r.how || (r.state === 'likely' ? 'a corporate registrar and a link to the company (counts for links only)' : '') })),
                    h('td', { class: 'nowrap', 'data-sort': String(r.at || 0), text: dayOf(r.at) }),
                    h('td', {}, r.by && !isModerator() ? h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                        e.target.disabled = true;
                        try { const out = await api('/api/company-domains', { method: 'POST', body: { domain: r.domain, remove: true } }); toast(`${r.domain} is no longer confirmed: public records decide again.`); draw(out); }
                        catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Remove') : null))))) : h('p', { class: 'empty', text: 'None yet: domains appear here as the service proves them.' });
            card.insertBefore(tbl, at);
        };
        if (!isModerator()) {
            const domain = h('input', { type: 'text', class: 'project-input', placeholder: 'amzn.eu', 'aria-label': 'Domain to confirm', autocomplete: 'off', spellcheck: 'false' });
            const name = h('select', { 'aria-label': 'The company it belongs to' }, h('option', { value: '', text: 'Company…' }), (d.brands || []).map(b => h('option', { value: b, text: b })));
            const note = h('input', { type: 'text', class: 'project-input wide', placeholder: 'Where you checked it, and what it showed (EURid WHOIS page: Amazon Europe Core S.à r.l.)', 'aria-label': 'Where you checked it', autocomplete: 'off' });
            const add = h('button', { class: 'btn', type: 'button' }, 'Confirm');
            add.addEventListener('click', async () => {
                add.disabled = true;
                try {
                    const out = await api('/api/company-domains', { method: 'POST', body: { domain: domain.value.trim(), name: name.value, note: note.value.trim() } });
                    toast(`${out.domain} is confirmed as ${name.value}'s.`); domain.value = ''; note.value = ''; name.value = ''; draw(out);
                } catch (err) { toast(`Couldn't confirm it: ${err.message}`, { error: true }); }
                finally { add.disabled = false; }
            });
            card.append(h('div', { class: 'company-add toolbar' }, domain, name, note, add));
        } else card.append(h('div', { class: 'company-add' }));
        draw(d);
        return card;
    }
    // (0.6.59) Spam learning: for the days an admin chooses, promotional mail and mail the AI is sure is spam, from senders Gmail
    // confirms, go to Spam and the senders to Spam senders; someone taking its mail back out of Spam trusts a sender again.
    async function spamLearningCard() {
        let info = null;
        try { info = (await api('/api/spam-learning')).info; } catch (e) { return null; }
        const card = h('section', { class: 'card spaced' }, h('h2', { text: 'Spam learning' }),
            h('p', { class: 'sub', text: 'For the days you choose, promotional mail (Gmail\'s Promotions tab, a one-click unsubscribe, the AI\'s spam answer) and mail the AI is at least 99% sure is spam, from senders Gmail confirms (DMARC) outside your organization, go to Spam, and each sender is added to Spam senders ("by Spam learning"), so its later mail goes there too. A sender stays trusted only when someone takes its mail back out of Spam: for that person at once, for everyone once 3 people did. Never mail from inside, Trusted senders, a platform\'s notification, an email an admin marked safe, or a sender an admin took off Spam senders. Monitor mode: recorded as "would move", nothing moved, and nothing added to Spam senders (the card counts what would have been).' }));
        const body = h('div');
        card.append(body);
        const draw = (i) => {
            body.textContent = '';
            const status = !i || !i.startedAt ? 'Never run.'
                : i.active ? `Running: started ${dayOf(i.startedAt)} by ${i.by}, ends ${dayOf(i.endsAt)} (${num(i.days)} day${i.days === 1 ? '' : 's'}). ${num(i.learned)} sender${i.learned === 1 ? '' : 's'} learned so far${i.wouldLearn ? `; in monitor mode, ${num(i.wouldLearn)} more would have been (not added to Spam senders)` : ''}.`
                : `Last ran ${dayOf(i.startedAt)} to ${dayOf(i.endedAt)}${i.stoppedBy ? ` (stopped early by ${i.stoppedBy})` : ''}, started by ${i.by}: ${num(i.learned)} sender${i.learned === 1 ? '' : 's'} learned${i.wouldLearn ? `; in monitor mode, ${num(i.wouldLearn)} more would have been (not added)` : ''}.`;
            body.append(h('p', {}, h('span', { class: `pol-pill ${i && i.active ? 'on' : 'off'}`, text: i && i.active ? 'On' : 'Off' }), ' ', status));
            if (isModerator()) return;
            if (i && i.active) {
                body.append(h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                    e.target.disabled = true;
                    try { const out = await api('/api/spam-learning', { method: 'POST', body: { stop: true } }); toast('Spam learning stopped. The senders it learned stay on Spam senders.'); draw(out.info); }
                    catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Stop now'));
                return;
            }
            const days = h('input', { type: 'number', min: 1, max: (i && i.maxDays) || 30, step: 1, value: '7', class: 'num-input', 'aria-label': 'Days to run' });
            const agree = h('input', { type: 'checkbox' });
            // (0.6.66; confirmForm since 0.6.67) Confirmed with the project ID, as every setting that moves mail is; the server
            // also refuses it without the agreement.
            body.append(h('div', { class: 'inline-form' }, h('label', { class: 'inline' }, h('span', { text: 'Run for ' }), days, h('span', { text: ` days (1 to ${(i && i.maxDays) || 30})` }))),
                confirmForm('Start', '/api/spam-learning', () => ({ days: Number(days.value), agree: agree.checked }), (out) => `Spam learning runs until ${dayOf(out.info.endsAt)}.`,
                    h('label', { class: 'choice' }, agree, h('span', { text: 'I agree: promotional mail, including newsletters people signed up for, will be moved to Spam until they take it back out.' }))));
        };
        draw(info);
        return card;
    }
    async function spamSendersCard() {
        let list = [];
        try { list = (await api('/api/spam-senders')).list || []; } catch (e) { return null; }
        const card = h('section', { class: 'card spaced' }, h('h2', { text: 'Spam senders' }), listHead('spam'),
            h('p', { class: 'sub', text: 'Add one when answering Spam ("also send future mail … straight to Spam"), or here. A Spam answer adds the sending subdomain when the mail comes from one (em.store.example: a company\'s mailing host), else the address itself (deals@store.example: the company\'s main domain also sends receipts and support replies, which stay checked as usual). Here you can also add a whole domain (store.example), which covers all its addresses and subdomains. The 30-day check looks at each domain too.' }));
        const draw = (rows) => {
            card.querySelectorAll('table, p.empty').forEach(t => t.remove());
            const at = card.querySelector('.spam-add');
            const tbl = rows.length ? h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Sender', 'Added', 'By', ''].map(t => h('th', { text: t })))),
                h('tbody', {}, rows.map(r => h('tr', {}, h('td', {}, r.platform ? h('span', { class: 'list-label small-label', text: 'Not used', title: 'A platform\'s notification domain (Google Classroom, shares, signature requests): it sends everyone\'s notifications, so it is never used as a spam sender (0.6.124). Remove it.' }) : h('span', { class: 'list-label spam small-label', text: r.match === 'unverified' ? 'Unverified mail to Spam' : 'Always to Spam', title: r.match === 'unverified' ? 'Added with "Add it anyway" for a sender Gmail couldn\'t verify: only its mail Gmail can\'t confirm (DMARC) goes to Spam; mail Gmail confirms from it is checked as usual.' : r.match === 'both' ? 'Its mail goes to Spam whether or not Gmail confirms the sender (added both ways).' : 'Its mail Gmail confirms (DMARC) goes to Spam.' }), ' ', h('b', { text: r.key }), r.match === 'both' ? h('span', { class: 'small muted', text: ' (verified and unverified mail)' }) : null),
                    h('td', { 'data-sort': String(r.at || 0), text: `${dayOf(r.at)}${r.from === 'review' ? ', from a Spam answer' : r.from === 'learning' ? ', by Spam learning' : ''}` }), h('td', { text: r.by || '–' }),
                    h('td', {}, isModerator() ? null : h('button', { class: 'btn', type: 'button', onclick: async (e) => {
                        e.target.disabled = true;
                        try { const out = await api('/api/spam-senders', { method: 'POST', body: { key: r.key, remove: true } }); toast(`${r.key} is checked as usual again.`); draw(out.list || []); }
                        catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); e.target.disabled = false; } } }, 'Remove')))))) : h('p', { class: 'empty', text: 'None yet.' });
            card.insertBefore(tbl, at);
        };
        const input = h('input', { type: 'text', placeholder: 'newsletter.example', 'aria-label': 'Spam sender to add', autocomplete: 'off', spellcheck: 'false' });
        const add = h('button', { class: 'btn', type: 'button' }, 'Add');
        add.addEventListener('click', async () => {
            if (!input.value.trim()) return;
            add.disabled = true;
            try { const out = await api('/api/spam-senders', { method: 'POST', body: { sender: input.value.trim() } }); toast(`${out.key} added: its verified mail goes straight to Spam.`); input.value = ''; draw(out.list || []); }
            catch (err) { toast(`Couldn't add it: ${err.message}`); }
            finally { add.disabled = false; }
        });
        card.append(isModerator() ? h('div', { class: 'spam-add' }) : h('div', { class: 'spam-add toolbar' }, input, add));
        draw(list);
        return card;
    }
    // (0.6.36) Each list's own search and sorting (a table's headers sort by their column; a list of entries A–Z or as
    // kept), and the page's search across every list. Rows are found again whenever a list is drawn again.
    // (0.6.45) How many entries a Sender list shows on the page; the rest open in a popup (Show all).
    const LIST_ROWS = 8;
    function listTools(card, name) {
        if (!card) return null;
        // (0.6.45) On the page, a list shows its first LIST_ROWS entries (or matches); "Show all" opens the whole list, the
        // same card with its search, sorting and buttons, in a popup over the page (full), and puts it back on close.
        const st = { q: '', col: -1, dir: 1, az: 0, full: false };
        const input = h('input', { type: 'search', class: 'list-search', placeholder: `Search ${name}`, 'aria-label': `Search ${name}`, autocomplete: 'off', spellcheck: 'false' });
        const count = h('span', { class: 'small muted list-count', 'aria-live': 'polite' });
        const az = h('button', { class: 'btn small-btn', type: 'button', title: 'Sort the entries' }, 'Sort A–Z');
        const all = h('button', { class: 'linkbtn list-all', type: 'button', hidden: true });
        const bar = h('div', { class: 'list-tools' }, input, card.querySelector('ul.entries') ? az : null, count, all);
        all.addEventListener('click', () => {
            const here = document.createComment('list');
            card.before(here);
            st.full = true; apply();
            const title = (card.querySelector('h2') || {}).textContent || name;
            const dlg = popup(title, card);
            dlg.classList.add('popup-wide');
            dlg.addEventListener('close', () => { here.replaceWith(card); st.full = false; apply(); });
            setTimeout(() => input.focus(), 0);
        });
        (card.querySelector('.list-head') || card.querySelector('h2')).after(bar);
        const sortKey = (td) => { const v = td && (td.dataset.sort !== undefined ? td.dataset.sort : td.textContent.trim().toLowerCase()); return v !== '' && !isNaN(Number(v)) ? Number(v) : v || ''; };
        const cmp = (a, b) => (typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b)));
        let busy = false;
        const apply = () => {
            busy = true;
            const q = st.q.trim().toLowerCase();
            // (0.6.51) The limit is each list's own: a card with two lists (Trusted senders' domains and addresses) shows
            // the first entries of each (before, the first list's filled it and the second showed none).
            let shown = 0, total = 0, visible = 0, here = 0;
            const room = () => st.full || here < LIST_ROWS;
            for (const tb of card.querySelectorAll('table tbody')) {
                here = 0;
                const rows = [...tb.children];
                if (st.col >= 0) rows.sort((a, b) => st.dir * cmp(sortKey(a.children[st.col]), sortKey(b.children[st.col]))).forEach(r => tb.append(r));
                for (const r of rows) { total++; const ok = !q || r.textContent.toLowerCase().includes(q); const show = ok && room(); r.hidden = !show; if (ok) shown++; if (show) { visible++; here++; } }
            }
            for (const ul of card.querySelectorAll('ul.entries')) {
                const lis = [...ul.children];
                if (!ul.dataset.order) lis.forEach((li, i) => { li.dataset.i = String(i); });
                ul.dataset.order = '1';
                lis.sort((a, b) => (st.az ? st.az * a.textContent.localeCompare(b.textContent) : Number(a.dataset.i) - Number(b.dataset.i))).forEach(li => ul.append(li));
                here = 0;
                [...ul.children].forEach((li) => { total++; const ok = !q || li.textContent.toLowerCase().includes(q); const show = ok && room(); li.hidden = !show; if (ok) shown++; if (show) { visible++; here++; } });
            }
            card.querySelectorAll('.entries-more').forEach(m => { m.hidden = true; });
            all.hidden = st.full || shown <= visible;
            all.textContent = q ? `Show all ${num(shown)} matches` : `Show all ${num(total)}`;
            card.querySelectorAll('table thead th').forEach((th, i) => { if (th.textContent.trim()) th.setAttribute('aria-sort', i === st.col ? (st.dir > 0 ? 'ascending' : 'descending') : 'none'); });
            count.textContent = (q ? `${num(shown)} of ${num(total)} match` : `${num(total)} entr${total === 1 ? 'y' : 'ies'}`) + (shown > visible ? ` · ${num(visible)} shown here` : '');
            card.classList.toggle('no-match', !!q && !shown);
            // (0.6.39) Nothing to search in an empty list: no search box.
            bar.hidden = !total && !q;
            if (observer) observer.takeRecords();   // (its own moves of rows are no new rows: never applied again for them)
            busy = false;
            return shown;
        };
        let observer = null;
        input.addEventListener('input', () => { st.q = input.value; apply(); });
        az.addEventListener('click', () => { st.az = st.az === 1 ? -1 : st.az === -1 ? 0 : 1; az.textContent = st.az === 1 ? 'Sort Z–A' : st.az === -1 ? 'As kept' : 'Sort A–Z'; apply(); });
        card.addEventListener('click', (e) => {
            const th = e.target.closest('thead th');
            if (!th || !th.textContent.trim() || !card.contains(th)) return;
            const i = [...th.parentElement.children].indexOf(th);
            st.dir = st.col === i ? -st.dir : 1; st.col = i;
            apply();
        });
        observer = new MutationObserver(() => { if (!busy) apply(); });
        observer.observe(card, { childList: true, subtree: true });
        apply();
        return { name, card, query(q) { input.value = q; st.q = q; return apply(); } };
    }
    async function allowlist(params) {
        const d = await settingsData();
        // (0.6.206) #/allowlist?show=dmarc (Today's "Look at it"): straight to the DMARC exceptions.
        if (params && params.get('show') === 'dmarc') setTimeout(() => { const c = document.getElementById('dmarc-exceptions'); if (c) c.scrollIntoView({ block: 'start' }); }, 80);
        const TRUSTED_ROWS = ALLOW_ROWS.filter(r => r.key !== 'allowLinkDomains'), LINK_ROWS = ALLOW_ROWS.filter(r => r.key === 'allowLinkDomains');
        const brand = await brandSendersCard(), kept = await spamRescuedCard(), promoKept = await promoKeptCard(), promoSpam = await promoSpamCard(), staffSenders = await staffSendersCard(), remembered = await rememberedCard(), knownPhones = await knownPhonesCard();
        if (remembered) remembered.insertBefore(listHead('remembered'), remembered.children[1]);
        if (brand) brand.insertBefore(listHead('brand'), brand.children[1]);
        if (kept) kept.insertBefore(listHead('kept'), kept.children[1]);
        if (promoKept) promoKept.insertBefore(listHead('promo'), promoKept.children[1]);
        if (promoSpam) promoSpam.insertBefore(listHead('promoSpam'), promoSpam.children[1]);
        if (staffSenders) staffSenders.insertBefore(listHead('staffNames'), staffSenders.children[1]);
        const trusted = policyCard(d, TRUSTED_ROWS, 'Trusted senders', 'A change needs the Google Cloud project ID, applies within 30 seconds and is noted in Health → Activity. When deploy/settings.env (ALLOW_DOMAINS, ALLOW_ADDRESSES) says something else, deploy/install.sh asks which to keep, and writes the answer into settings.env.');
        const linkPrev = pageBusy;
        const links = policyCard(d, LINK_ROWS, 'Link sites', 'For a link site a phishing list flagged by mistake (a newsletter\'s click tracker, a big site listed whole). A list naming the exact page, or another of its subdomains, still flags it. Its links aren\'t called a well-known brand\'s look-alike either: a Safe (false alarm) answer on an email with a link called one adds that link\'s domain here (Undo on the email takes it off). Emails already checked keep their verdict: Use Check again on one to judge it again. ALLOW_LINK_DOMAINS only in the services\' environment.');
        const linkBusy = pageBusy; pageBusy = () => linkPrev() || linkBusy();
        for (const [card, k] of [[trusted, 'trusted'], [links, 'link']]) { const h2 = card.querySelector('h2'); if (h2) h2.after(listHead(k)); }
        const spam = await spamSendersCard();
        const learning = await spamLearningCard();
        const companies = await companyDomainsCard();
        const dmarcExc = await dmarcExceptionsCard();   // (0.6.130)
        const tools = [[trusted, 'Trusted senders'], [spam, 'Spam senders'], [brand, 'Brand senders'], [companies, 'Company domains'], [dmarcExc, 'DMARC exceptions'], [links, 'Link sites'], [kept, 'Spam people took back'], [remembered, 'Remembered answers'], [staffSenders, 'Accounts that send under staff names'], [promoSpam, 'Promotional senders sent to Spam'], [promoKept, 'Promotional senders kept']]
            .map(([c, n]) => listTools(c, n)).filter(Boolean);
        // (0.6.36) One search across every list: each list shows its matches; a list with none is hidden meanwhile.
        const all = h('input', { type: 'search', class: 'list-search global', placeholder: 'Search every sender list (a domain, an address, a brand)', 'aria-label': 'Search every sender list', autocomplete: 'off', spellcheck: 'false' });
        const found = h('div', { class: 'small muted', 'aria-live': 'polite' });
        all.addEventListener('input', () => {
            const q = all.value.trim();
            const hits = tools.map(t => [t, t.query(q)]);
            for (const [t, n] of hits) t.card.classList.toggle('search-hidden', !!q && !n);
            const where = hits.filter(([, n]) => n);
            found.textContent = !q ? '' : where.length ? `Found in ${where.map(([t, n]) => `${t.name} (${num(n)})`).join(', ')}.` : 'On no list.';
        });
        return [h('h1', { text: 'Sender lists' }), h('p', { class: 'sub', text: 'The senders and sites the checks treat differently, each list labeled with what it does. Every domain on them is checked again every 30 days. Changes are noted in Health → Activity → What admins did.' }),
            h('div', { class: 'card list-search-card' }, all, found),
            h('div', { class: 'alert warning' }, h('div', {}, h('b', { text: 'Add only senders you trust to Trusted senders. ' }), 'If one of their accounts is taken over, the phishing it sends isn\'t caught. Your own domains can\'t be added: a staff account taken over would never be moved. Single addresses in them can.')),
            ...foldCards('lists', [await allowReviewCard(), trusted, spam, learning, brand, companies, dmarcExc, links, kept, remembered, staffSenders, knownPhones, promoSpam, promoKept])];
    }
    // (0.6.211) Cards as folded rows, like Threat feeds: the card's title in the row with how many entries it holds; a card that
    // needs someone (Needs review) stays open.
    const FOLD_LINES = { 'Trusted senders': 'Never moved', 'Spam senders': 'Always sent to Spam', 'Spam learning': 'Promotional mail learned as spam',
        'Brand senders': 'The real senders behind a brand\'s name', 'Company domains': 'One company\'s several domains', 'DMARC exceptions': 'Senders whose failed DMARC check is forgiven',
        'Link sites': 'Link sites a phishing list or the look-alike check flagged by mistake', 'Accounts that send under staff names': 'Staff accounts that sign with other staff names', 'Known phone numbers': 'Numbers whose owner you know',
        'Promotional senders sent to Spam': 'Companies whose promotions go to Spam', 'Spam people took back': 'Senders whose spam people moved back to their Inbox', 'Remembered answers': 'Emails marked safe, remembered for their copies', 'Promotional senders kept': 'Companies whose promotions are kept' };
    function foldCards(page, cards) {
        return cards.filter(Boolean).map(card => {
            const h2 = card.querySelector(':scope > h2, :scope > .card-head h2');
            if (!h2 || card.classList.contains('allow-review')) return card;
            const key = `${page}-${h2.textContent.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
            const n = card.querySelectorAll('tbody tr').length || card.querySelectorAll('ul.entries > li, .entry-list > li').length;
            const sub = card.querySelector(':scope > .sub, :scope > p.sub, :scope > .card-head .sub');
            const name = h2.textContent.trim();
            const what = FOLD_LINES[name] || (sub ? sub.textContent.trim().split(/(?<=[.:])\s/)[0].replace(/[:.]$/, '') : '');
            const line = [what, n ? `${num(n)} entr${n === 1 ? 'y' : 'ies'}` : ''].filter(Boolean).join(' · ');
            h2.remove();
            card.classList.remove('spaced');
            const row = h('details', { class: 'card join-row', id: `part-${key}` }, h('summary', {}, h('span', { class: 'join-name', text: name }), h('span', { class: 'join-line small muted', text: line })), h('div', { class: 'join-body' }, card));
            row.addEventListener('toggle', () => { if (row.open) joinedOpen.add(key); else joinedOpen.delete(key); });
            if (joinedOpen.has(key)) row.open = true;
            return row;
        });
    }
    // Settings → Mailboxes (0.5.53): who is checked (the pilot, the default, or the whole domain, switched here with
    // a ticked box, the project ID and the admin's own address), and the mailboxes watched, a page of 100 at a time
    // with a search by address (a whole district has 10,000).
    async function mailboxes() {
        const d = await settingsData();
        const first = await api('/api/mailboxes');
        const domainScope = d.watchScope === 'domain';
        const pilotWhat = [...(d.pilotGroups || []).map(g => `group ${g}`), d.pilotOu ? `unit ${d.pilotOu}` : '', d.pilotUsers ? `${num(d.pilotUsers)} address${d.pilotUsers === 1 ? '' : 'es'} from PILOT_USERS` : ''].filter(Boolean).join(', ') || 'nothing set (deploy/settings.env)';
        const domains = (d.orgDomains || []).join(', ') || 'your domains';
        return [h('h1', { text: 'Mailboxes' }),
            h('p', { class: 'sub', text: 'Who is checked, and whether Gmail\'s notifications arrive for each mailbox. The service starts with the pilot; it checks the whole domain only once an admin switches it here.' }),
            h('section', { class: 'card' }, h('h2', { text: 'Who is checked' }), h('dl', { class: 'kv' },
                kvRow('Organization', domains),
                kvRow('Now', domainScope ? `The whole domain: every active mailbox of ${domains}` : `The pilot: ${pilotWhat}`),
                kvRow('Mailboxes watched', `${num(first.watched)}${first.left ? `; ${num(first.left)} more being ${domainScope ? 'added' : 'stopped or added'} over the next hours (each hourly run continues)` : ''}`),
                kvRow('Watches ending within a day', first.ending == null ? '–' : `${num(first.ending)} (each is renewed before it ends; a watch lasts 7 days)`)),
                scopeForm(d, domainScope, pilotWhat, domains)),
            mailboxList(first, d)];
    }
    function scopeForm(d, domainScope, pilotWhat, domains) {
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'watch-scope', value: v, checked: (v === 'domain') === domainScope }), h('span', { text: label }));
        const choices = h('div', { class: 'choices' }, radio('pilot', `The pilot (the default): ${pilotWhat}`), radio('domain', `The whole domain: every active mailbox of ${domains}`));
        const counts = h('div', { class: 'small muted', text: 'Reading the directory…' });
        const warn = h('div', { class: 'alert warning', hidden: true });
        const agree = h('input', { type: 'checkbox' });
        const agreeText = h('span');
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const email = h('input', { type: 'email', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'you@district', 'aria-label': 'Your admin address' });
        const go = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Switch');
        let preview = null;
        const choice = () => choices.querySelector('input:checked').value;
        const update = () => {
            const v = choice(), changing = (v === 'domain') !== domainScope;
            warn.hidden = !changing;
            warn.textContent = '';
            if (changing && v === 'domain') warn.append(h('div', {}, h('b', { text: `Every active mailbox of ${domains} will be checked${preview && preview.domain != null ? `: ${num(preview.domain)} mailboxes` : ''}. ` }),
                `They are watched from the directory's next read (started when you switch; a large domain takes a few hours), and checked in ${d.mode === 'enforce' ? 'enforce mode: emails the policy flags are moved to Spam' : 'monitor mode: nothing is moved, only recorded'}, with the brake. Processing and Firestore costs grow with the number of mailboxes (Help → Costs).`));
            if (changing && v === 'pilot') warn.append(h('div', {}, h('b', { text: `Only the pilot will be checked${preview && preview.pilot != null ? ` (${num(preview.pilot)} mailboxes)` : ''}. ` }), 'The other mailboxes\' watches are stopped from the directory\'s next read (started when you switch): their mail is no longer checked or moved.'));
            agreeText.textContent = v === 'domain' ? `I understand: every active mailbox of ${domains}${preview && preview.domain != null ? ` (${num(preview.domain)})` : ''} will be checked.` : 'I understand: only the pilot\'s mailboxes will be checked from now on.';
            go.disabled = !changing || !agree.checked || !project.value.trim() || !email.value.trim() || (v === 'domain' && preview && preview.domain === null && !preview.demo);
        };
        [agree, project, email].forEach(e => e.addEventListener('input', update));
        agree.addEventListener('change', update);
        choices.addEventListener('change', () => { agree.checked = false; update(); });
        const box = h('div', { class: 'policy-form sb-form', hidden: true }, choices, counts, warn,
            h('label', { class: 'choice' }, agree, agreeText),
            h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project),
            h('label', { class: 'project' }, h('span', { text: 'Your admin address (the one you are signed in with), to confirm' }), email),
            d.demo ? h('div', { class: 'small muted', text: 'Demo mode: the project ID is demo-project, and you are signed in as demo-admin@example.org.' }) : null,
            h('div', { class: 'actions' }, go, h('button', { class: 'btn', type: 'button', onclick: () => { box.hidden = true; opener.hidden = false; } }, 'Cancel')), err);
        const opener = h('button', { class: 'btn', type: 'button', onclick: async () => {
            box.hidden = false; opener.hidden = true; update();
            try {
                preview = await api('/api/scope-preview');
                counts.textContent = `The directory now: the pilot, ${preview.pilot != null ? `${num(preview.pilot)} mailboxes` : `couldn't be read (${preview.pilotError})`}; the whole domain, ${preview.domain != null ? `${num(preview.domain)} active mailboxes` : `couldn't be read: ${preview.domainError}`}. Watched now: ${num(preview.watched)}.`;
            } catch (e) { counts.textContent = `Couldn't read the directory: ${e.message}`; }
            update();
        } }, 'Change who is checked');
        go.addEventListener('click', async () => {
            err.textContent = ''; go.disabled = true; acting++; const bt = busyStart();
            try {
                const v = choice();
                await api('/api/policy', { method: 'POST', body: { key: 'watchScope', value: v, projectId: project.value, adminEmail: email.value, agree: agree.checked } });
                toast(v === 'domain' ? 'Switched to the whole domain: the directory is being read again; mailboxes are added over the next hours.' : 'Switched to the pilot: the other mailboxes\' watches are being stopped.');
                render();
            } catch (e) { err.textContent = e.message; update(); }
            finally { acting--; busyEnd(bt); }
        });
        return h('div', { class: 'spaced' }, opener, box);
    }
    function mailboxList(first, d) {
        const body = h('div');
        const search = h('input', { type: 'search', placeholder: 'Search by address (its beginning)', 'aria-label': 'Search mailboxes by address', class: 'mailbox-search' });
        const back = [];                            // the cursors of the pages before
        let cur = '', timer = null;
        const draw = (r) => {
            body.textContent = '';
            if (!r.mailboxes.length) { body.append(h('div', { class: 'empty', text: search.value.trim() ? 'No watched mailbox starts with that.' : 'None: run the spruce-renew-watches job (docs/INSTALL.md, step 7).' })); return; }
            body.append(dataTable([{ name: 'Mailbox', get: m => m.email }, { name: 'Last notification', get: m => (m.lastNotification ? when(m.lastNotification) : 'None yet') }, { name: 'Watch renews by', get: m => (m.watchExpiration ? when(m.watchExpiration) : '–') }], r.mailboxes),
                h('div', { class: 'actions pager' },
                    back.length ? h('button', { class: 'btn', type: 'button', onclick: () => load(back.pop(), false) }, `Previous ${r.mailboxes.length}`) : null,
                    h('span', { class: 'small muted', text: `${num(back.length * 100 + 1)}–${num(back.length * 100 + r.mailboxes.length)}${search.value.trim() ? '' : ` of ${num(r.watched)}`}` }),
                    r.next ? h('button', { class: 'btn', type: 'button', onclick: () => { back.push(cur); load(r.next, false); } }, 'Next 100') : null));
        };
        const load = async (after, reset = true) => {
            if (reset) back.length = 0;
            cur = after || '';
            try { draw(await api(`/api/mailboxes?after=${encodeURIComponent(cur)}&q=${encodeURIComponent(search.value.trim().toLowerCase())}`)); }
            catch (e) { body.textContent = `Couldn't read the mailboxes: ${e.message}`; }
        };
        search.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => load(''), 300); });
        draw(first);
        return h('section', { class: 'card spaced' }, h('h2', { text: 'Mailboxes watched' }),
            renewBar(d.renew),
            h('div', { class: 'sub', text: 'When Gmail last said each mailbox changed, 100 at a time, by address. "None yet" for a mailbox that does get mail means its notifications don\'t arrive. Health → Activity says, after each read of the directory, how many were found and why any were left out.' }),
            search, body);
    }
    async function summary() {
        const d = await settingsData();
        const on = !!(d.digest && d.digest.enabled);
        return [serviceTitle('Weekly summary', on ? 'on' : 'off', on ? 'emailed every week' : 'not sent'), digestCard(d)];
    }
    async function retraining() {
        const d = await settingsData();
        const on = !!(d.trainingExport && d.trainingExport.enabled);
        return [serviceTitle('Retraining export', on ? 'info' : 'off', on ? 'examples can be downloaded (Health → Retraining examples)' : 'nothing can be downloaded'), trainingSettingCard(d)];
    }
    // --- Settings → Safe Browsing (0.5.23): the API key (tested, kept in Secret Manager, never shown again),
    // and on or off. Each change needs the project ID, as the policy does.
    // A small form under a button (on every Settings page that turns something on or off): the project ID, then
    // confirm; posts body() with it to path.
    // openLabel: the button that opens the form, when it should say more than the one that confirms (0.6.262: a form
    // whose fields are inside it, as Worker capacity's, opens with "Change capacity…", not with its "Save and apply").
    function confirmForm(label, path, body, done, note = null, openLabel = null) {
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const go = h('button', { class: 'btn primary', type: 'button', disabled: true }, label);
        const box = h('div', { class: 'policy-form sb-form', hidden: true }, note,
            h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project),
            h('div', { class: 'actions' }, go, h('button', { class: 'btn', type: 'button', onclick: () => show(false) }, 'Cancel')), err);
        // (0.6.262) The opener hidden with display too: .btn's display won over the hidden attribute, so it stayed beside its form.
        const opener = h('button', { class: 'btn', type: 'button', onclick: () => { show(true); project.focus(); } }, openLabel || label);
        const show = (open) => { box.hidden = !open; opener.hidden = open; opener.style.display = open ? 'none' : ''; };
        project.addEventListener('input', () => { go.disabled = !project.value.trim(); });
        go.addEventListener('click', async () => {
            err.textContent = ''; go.disabled = true; acting++; const bt = busyStart();
            try { const out = await api(path, { method: 'POST', body: Object.assign(body(), { projectId: project.value }) }); toast(done(out)); render(); }
            catch (e) { err.textContent = e.message; go.disabled = false; }
            finally { acting--; busyEnd(bt); }
        });
        return h('div', {}, opener, box);
    }
    const SB_LIST_WORDS = { SOCIAL_ENGINEERING: 'phishing', MALWARE: 'malware', UNWANTED_SOFTWARE: 'unwanted software', POTENTIALLY_HARMFUL_APPLICATION: 'harmful apps' };
    async function safeBrowsingPage() {
        const d = await settingsData();
        const sb = d.safeBrowsing || {};
        const hl = sb.health;
        const keyText = sb.saved ? `Saved by ${sb.saved.by}, ${when(sb.saved.at)}. It is kept in Secret Manager and never shown here again.`
            : !sb.available ? (sb.envKey ? 'From the service\'s settings (SAFE_BROWSING_KEY). Upgrade from Cloud Shell once (bash deploy/update.sh (or, from an unzipped new version, bash deploy/upgrade.sh)) to manage the key here instead.' : 'Can\'t be saved here yet: upgrade from Cloud Shell once (bash deploy/update.sh (or, from an unzipped new version, bash deploy/upgrade.sh)); it sets up Secret Manager for the key.')
            : sb.envKey ? 'None saved here; the key from the service\'s settings (SAFE_BROWSING_KEY) is used.' : 'None saved.';
        const lookups = !sb.on ? 'Off: links aren\'t sent to Google.'
            : !sb.working ? 'On, but no key can be used: links aren\'t looked up with Google.'
            : hl && !hl.ok ? `Google refused the last lookup (${when(hl.at)}): ${hl.error}. Links aren't looked up with Google until the key works again.`
            : hl ? `Working: Google answered at ${when(hl.at)}.` : 'On: no lookup yet.';
        const bad = sb.on && (!sb.working || (hl && !hl.ok));
        // (0.6.140) Google's lists, kept here: how links are checked while they can be used.
        const gl = sb.lists || null;
        const listsText = !gl ? null
            : gl.usable ? `In use: ${gl.entries.toLocaleString('en-US')} entries in ${gl.lists.length} lists (${gl.lists.map(l => SB_LIST_WORDS[l.threatType] || l.threatType).join(', ')}), updated ${when(gl.okAt)}. Links are checked against them here; Google is asked only when one matches the first bytes of a listed address's hash, and then only for those bytes.`
            : gl.okAt ? `Not in use: ${gl.error ? `the last update failed (${gl.error})` : 'not updated for over 6 hours'}${gl.okAt ? `; last updated ${when(gl.okAt)}` : ''}. Links are looked up one by one meanwhile (the Lookup API), and the update is tried again every 30 minutes.`
            : gl.error ? `Not downloaded yet: ${gl.error}. Links are looked up one by one meanwhile (the Lookup API); tried again every 30 minutes.`
            : 'Not downloaded yet: the hourly job (or the next email) downloads them. Links are looked up one by one meanwhile (the Lookup API).';
        const switchForm = sb.on
            ? confirmForm('Turn off', '/api/policy', () => ({ key: 'safeBrowsing', value: false }), () => 'Safe Browsing is off: links are no longer sent to Google (within 30 seconds everywhere).')
            : sb.saved || sb.envKey ? confirmForm('Turn on', '/api/policy', () => ({ key: 'safeBrowsing', value: true }), () => 'Safe Browsing is on: links are looked up with Google too (within 30 seconds everywhere).') : h('div', { class: 'small muted', text: 'Save a key below first.' });
        // The key: a password field (never kept, never shown back); tested with Google, then saved.
        const keyInput = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'AIza…', 'aria-label': 'Safe Browsing API key', 'data-lpignore': 'true', 'data-1p-ignore': 'true' });
        const turnOn = h('input', { type: 'checkbox', checked: !sb.on });
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const save = h('button', { class: 'btn primary', type: 'button', disabled: true }, sb.saved ? 'Test and replace the key' : 'Test and save the key');
        const ready = () => { save.disabled = !keyInput.value.trim() || !project.value.trim(); };
        keyInput.addEventListener('input', ready); project.addEventListener('input', ready);
        save.addEventListener('click', async () => {
            err.textContent = ''; save.disabled = true; acting++; const bt = busyStart();
            const apiKey = keyInput.value;
            keyInput.value = '';                                  // (not left in the page)
            try {
                const out = await api('/api/safe-browsing/key', { method: 'POST', body: { apiKey, projectId: project.value, turnOn: !sb.on && turnOn.checked } });
                toast(`${out.tested ? 'Google accepted the key. ' : ''}It is saved in Secret Manager${out.turnedOn ? ', and Safe Browsing is on' : ''}.`);
                render();
            } catch (e) { err.textContent = e.message; ready(); }
            finally { acting--; busyEnd(bt); }
        });
        const keyCard = sb.available ? h('section', { class: 'card spaced' }, h('h2', { text: sb.saved ? 'Replace the API key' : 'Add the API key' }),
            h('div', { class: 'sub', text: 'Paste the key. It is tried with Google first (a lookup of Google\'s own test address, nothing from anyone\'s mail); only a key that works is saved, in Secret Manager. It is never kept in the dashboard\'s records, shown here again, or written to the logs. Saving a new key destroys the old one.' }),
            h('div', { class: 'policy-form sb-form' },
                h('label', { class: 'project' }, h('span', { text: 'API key' }), keyInput),
                sb.on ? null : h('label', { class: 'choice' }, turnOn, h('span', { text: 'Turn Safe Browsing on once the key works' })),
                h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project),
                d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}; any well-formed key is accepted, and nothing is sent to Google.` }) : null,
                h('div', { class: 'actions' }, save), err),
            sb.saved ? h('div', { class: 'spaced-top' }, h('h3', { text: 'Remove the key' }),
                h('div', { class: 'small muted', text: 'Turns Safe Browsing off and destroys every copy of the key in Secret Manager. Delete the key in the Google Cloud console too (APIs & Services → Credentials) if it isn\'t used anywhere else.' }),
                confirmForm('Remove the key', '/api/safe-browsing/remove', () => ({}), () => 'The key was removed, and Safe Browsing is off.')) : null) : null;
        const link = (text, href) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', text });
        const sbState = safeBrowsingState(d);
        return [serviceTitle('Google Safe Browsing', sbState, SERVICE_WORDS[sbState]),
            h('p', { class: 'sub', text: 'An extra check of the links in each email against Google\'s list of phishing, malware and unwanted-software pages, the list Chrome and Gmail use. Off by default. It needs a free API key from your Google Cloud project.' }),
            bad ? h('div', { class: 'alert critical', role: 'alert' }, alertIcon('Alert'), h('div', { class: 'grow' }, h('b', { text: 'Safe Browsing is on, but it isn\'t working. ' }), lookups)) : null,
            // Optional, and what it adds (0.5.23).
            h('section', { class: 'card optional-note' }, h('h2', { text: 'Optional: the service works without it' }),
                h('div', { class: 'sub', text: 'S.P.R.U.C.E doesn\'t need Safe Browsing to protect your mail. Without it, every email still gets the rule checks, the AI model, Cloudflare\'s security check of each link\'s site and the sender\'s domain, the five phishing lists downloaded daily, and the site-age check. Turned on, it adds:' }),
                h('ul', { class: 'benefits' },
                    h('li', {}, h('b', { text: 'Google\'s own list. ' }), 'The phishing, malware and unwanted-software pages Chrome and Gmail warn about, updated continuously by Google, far larger than the free lists.'),
                    h('li', {}, h('b', { text: 'Single pages on good sites. ' }), 'It checks each link\'s full address, so it can flag one phishing page on a hacked school or business website, or on a free page builder (Google Sites, Weebly, Firebase…), without condemning the whole site. A check of the site alone can\'t do that.'),
                    h('li', {}, h('b', { text: 'Malware downloads. ' }), 'Links to infected files and fake updates, which the phishing lists mostly don\'t cover.'),
                    h('li', {}, h('b', { text: 'A second opinion. ' }), 'A link Google lists is dangerous (it counts toward moving the email); when Cloudflare and the lists miss a brand-new page, Google may already have it.')),
                h('div', { class: 'small muted', text: 'What it doesn\'t change: phishing through real Google Docs, Drive, Classroom or DocuSign links, which the sender, Reply-To and directory checks catch. Costs: none (free for non-commercial use); each link\'s address is sent to Google (below).' })),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Status' }), h('dl', { class: 'kv' },
                kvRow('Safe Browsing', sb.on ? 'On: the links in each email are also looked up with Google' : 'Off'),
                kvRow('API key', keyText),
                kvRow('Lookups', lookups),
                listsText ? kvRow('Google\'s lists', listsText) : null,
                kvRow('Changes', 'Each needs the Google Cloud project ID, applies everywhere within 30 seconds, and is noted in Health → Activity → What admins did. Google refusing the key is an alert: the admins are emailed.')),
                h('div', { class: 'actions' }, switchForm)),
            keyCard,
            h('section', { class: 'card spaced' }, h('h2', { text: 'Getting a key' }),
                h('ol', { class: 'steps' },
                    h('li', {}, 'In the ', link('Google Cloud console', 'https://console.cloud.google.com/'), ', choose this service\'s project (the project ID you type here).'),
                    h('li', {}, 'Enable the ', link('Safe Browsing API', 'https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com'), ' (deploy/install.sh does it from 0.5.23 on).'),
                    h('li', {}, 'In ', link('APIs & Services → Credentials', 'https://console.cloud.google.com/apis/credentials'), ', click Create credentials → API key.'),
                    h('li', {}, 'Edit the new key: name it "SPRUCE Safe Browsing"; Application restrictions: None (the service has no fixed address); API restrictions: Restrict key → Safe Browsing API. Save.'),
                    h('li', {}, 'Click Show key, copy it, and paste it above.'))),
            h('section', { class: 'card spaced' }, h('h2', { text: 'What is sent to Google' }), h('dl', { class: 'kv' },
                kvRow('Sent', 'Since 0.6.140, normally nothing about a link: Google\'s lists (the first bytes of the hash of each listed address) are downloaded every 30 minutes and links are checked against them here. Only when a link\'s hash starts like a listed one is Google asked, with those first 4 bytes, never the link. While the lists can\'t be used (not downloaded yet, or an update failing for hours): the address of each link (up to 500 per lookup), without the part after "#"; for one-time links (password resets, sign-in and unsubscribe links), without the query either, so their codes never leave the district.'),
                kvRow('Not sent', 'The email\'s text, subject, sender, recipients or attachments, and nothing about who received it.'),
                kvRow('Remembered', 'Google\'s lists, in the service\'s own database. Answers from the one-by-one lookups: 2 hours for a clean link and a day for a listed one, so a campaign\'s copies cost one lookup. Google\'s quota: the lists cost about 50 requests a day, whatever the district\'s size.'),
                kvRow('What it decides', 'A link Google lists is dangerous. One it doesn\'t list isn\'t "safe" by that alone, and a lookup that fails leaves the link "not checked", never safe.'),
                kvRow('Terms', 'The Safe Browsing API (v4 Update and Lookup) is free for non-commercial use, as a school district protecting its own mail is. Google\'s terms apply to the key\'s project.')))];
    }
    async function about(q) {
        const d = await settingsData();
        const yes = (b) => (b ? 'Yes' : 'No');
        const lists0 = d.lists || [];
        const missed = lists0.filter(l => l.missed);
        // (0.6.244) MalwareBazaar's recent files are shown with its lookups (below), unless the download needs attention.
        const mbList = lists0.find(l => l.id === 'malwarebazaar') || null;
        const lists = lists0.filter(l => l.id !== 'malwarebazaar' || l.missed);
        // (0.6.211) The other downloaded feeds, beside the lists: Google Safe Browsing's lists, the FTC's and the FCC's numbers.
        const sbl = d.safeBrowsing && d.safeBrowsing.lists, opt = d.optional || {}, ftc = opt.ftc || {};
        const others = [
            sbl ? { name: 'Google Safe Browsing', kindWords: 'dangerous links (Google)', count: sbl.entries, updated: sbl.okAt, lastAttempt: sbl.lastAttempt, error: sbl.error, every: 'every 30 minutes' }
                : { name: 'Google Safe Browsing', kindWords: 'dangerous links (Google)', off: true, offLink: ['#/safebrowsing', 'Off (Settings → Safe Browsing)'] },
            ftc.saved && ftc.data ? { name: 'FTC reported numbers', kindWords: 'scam phone numbers', count: ftc.data.numbers, updated: ftc.data.at || null, lastAttempt: ftc.data.at || null, daysWords: `${num(ftc.data.complete)} of ${num(ftc.data.days)} days` }
                : { name: 'FTC reported numbers', kindWords: 'scam phone numbers', off: true, offLink: ['#/ftc', 'No key (Settings → Reported numbers)'] },
            ftc.fcc && (ftc.fcc.at || ftc.fcc.triedAt) ? { name: 'FCC complaints', kindWords: 'scam phone numbers', count: ftc.fcc.numbers, updated: ftc.fcc.at, lastAttempt: ftc.fcc.triedAt, error: ftc.fcc.error }
                : { name: 'FCC complaints', kindWords: 'scam phone numbers', updated: null },
            // (0.6.238) The Tranco list: the most visited sites, so a popular shop never counts as a new storefront.
            opt.tranco && (opt.tranco.at || opt.tranco.triedAt) ? { name: 'Tranco top sites', kindWords: 'most visited sites (never a new shop)', count: opt.tranco.domains, updated: opt.tranco.at, lastAttempt: opt.tranco.triedAt, error: opt.tranco.error }
                : { name: 'Tranco top sites', kindWords: 'most visited sites (never a new shop)', updated: null }];
        // Looked up as needed, never downloaded: what is sent, how long answers are remembered, and how many are
        // remembered right now (the shared cache every copy of the service reads).
        const rem = opt.remembered || {};
        const lookups = [
            ['Cloudflare Security', 'per email: each link site\'s and the sender\'s domain', 'as Cloudflare\'s answer allows (up to a day)', null, rem.cloudflare],
            ['Spamhaus', 'per email, when on: the sender\'s domain and up to 5 link sites', 'an hour, by a one-way hash of the domain (a re-check after an update may use it for up to 6 hours)', '#/spamhaus', rem.spamhaus],
            // (0.6.244) Each service in one place: Google Safe Browsing with the downloads (its lists are kept here; see the note
            // below the table), MalwareBazaar here (every attachment is asked about; its recent files, downloaded, are matched first).
            ['MalwareBazaar (abuse.ch)', h('div', {}, 'per email, with abuse.ch\'s key saved: each attached file\'s SHA-256 (at most 30 new ones a minute), and when an admin inspects an email\'s attachments',
                mbList ? h('div', { class: 'small muted', text: mbList.off ? 'Its list of recent files isn\'t downloaded (abuse.ch is off).' : `First matched against its recent files, downloaded daily (${num(mbList.count || 0)} fingerprints${mbList.updated ? `, ${when(mbList.updated)}` : ''}): nothing is asked for those.` }) : null),
                '30 days for a known file, an hour for one not known, by fingerprint', '#/abusech', rem.malwareBazaar],
            ['AlienVault OTX', 'per email, with an OTX key saved: each attached file\'s SHA-256 (at most 30 new ones a minute), and when an admin inspects an email\'s attachments', '30 days for a known file, an hour for one not known, by fingerprint', '#/otx', rem.otx]];
        // A list's name, with the red alert icon and what happened when it missed its download.
        const listName = (l) => {
            // (0.6.231) a list downloaded in parts (URLhaus) says how far it has got
            if (!l.missed && l.progress) return h('div', {}, h('b', { text: l.name }), h('div', { class: 'small muted', text: `Not complete yet: ${l.progress}.` }));
            if (!l.missed) return l.name;
            const what = l.missed === 'failed'
                ? `Missed its download${l.failures > 1 ? ` ${num(l.failures)} times` : ''} since ${when(l.failedSince)}: ${l.error}. ${l.updated ? `The copy from ${when(l.updated)} is still used.` : 'It has no copy yet, so it isn\'t used.'}`
                // (0.6.240) a list still downloading in parts says so, rather than that its download isn't happening
                : l.progress ? `Not updated since ${when(l.updated)}: its download isn't complete yet (${l.progress}). Its copy is still used.`
                : `Not updated since ${when(l.updated)}: the daily download isn't happening (Health → Service status shows the hourly job). Its copy is still used.`;
            return h('div', {}, h('div', { class: 'list-name' }, alertIcon(`Alert: ${l.name} missed its download`), h('b', { text: l.name })), h('div', { class: 'small list-problem', text: what }));
        };
        const recheck = h('button', { class: missed.length ? 'btn primary' : 'btn', type: 'button',
            onclick: postButton('/api/lists/recheck', () => ({}), (o) => {
                const f = o.feeds || [], got = f.filter(r => r.count != null).length, bad = f.filter(r => r.error);
                return bad.length ? `Still missing: ${bad.map(r => `${r.name} (${r.error})`).join('; ')}.` : got ? `Downloaded ${num(got)} list${got === 1 ? '' : 's'}; every list is up to date.` : 'Every list is up to date (downloaded within the day).';
            }) }, 'Download the lists again');
        const listsCard = h('section', { class: `card spaced${missed.length ? ' has-alert' : ''}`, id: 'lists' },
            h('div', { class: 'card-head' }, h('div', {}, h('h2', { text: 'Threat feed downloads' }),
                h('div', { class: 'sub', text: 'Downloaded for the whole organization, kept in the service\'s own database and matched here; nothing about an email is sent. The lists are downloaded once a day (Safe Browsing\'s every 30 minutes); one that misses its download keeps its previous copy and is tried again every 3 hours.' })), d.checks && d.checks.phishingLists ? recheck : null),
            missed.length ? h('div', { class: 'alert critical', role: 'alert' }, alertIcon('Alert'), h('div', { class: 'grow' }, h('b', { text: `${missed.length === 1 ? '1 list' : `${num(missed.length)} lists`} missed ${missed.length === 1 ? 'its' : 'their'} download (highlighted below).` }),
                ' Re-check downloads them again now; the alert was emailed to the admins.')) : null,
            lists.length ? dataTable([{ name: 'Feed', get: listName }, { name: 'Kind', get: l => l.kindWords || ((({ url: 'phishing links', domain: 'phishing sites', address: 'scam senders', ip: 'server addresses', hash: 'malware files (fingerprints)' })[l.kind] || l.kind) + (l.confidence === 'report' ? ' (reports: a caution)' : '')) },
                { name: 'Entries', num: true, get: l => (l.off ? '–' : l.count == null ? '—' : num(l.count)) }, { name: 'Updated', get: l => (l.off ? 'not used' : l.updated ? when(l.updated) : 'not yet') },
                // (abuse.ch's lists, 0.5.37: used only when turned on with a key)
                { name: 'Last download', get: l => (l.off ? (l.offLink ? h('a', { href: l.offLink[0], text: l.offLink[1] }) : l.optionalId === 'lumu' ? h('a', { href: '#/lumu', text: 'Off (Settings → Lumu)' }) : h('a', { href: '#/abusech', text: 'Off (Settings → abuse.ch)' })) : l.progressAt && (!l.lastAttempt || l.progressAt > l.lastAttempt) ? `${when(l.progressAt)}: in progress` : l.lastAttempt ? `${when(l.lastAttempt)}: ${l.error ? 'failed' : 'OK'}` : '—') }], lists.concat(others), l => (l.missed ? 'row-alert' : ''))
                : h('div', { class: 'empty', text: d.checks && d.checks.phishingLists ? 'Not downloaded yet: the hourly job downloads them within the hour.' : 'The phishing lists are off (PHISHING_LISTS=off).' }),
            h('h3', { class: 'spaced', text: 'Looked up, not downloaded' }),
            h('div', { class: 'sub', text: 'Asked one item at a time, only what is listed here. Each answer is remembered in the service\'s own database for the time given, so a campaign\'s copies cost one lookup.' }),
            dataTable([{ name: 'Service', get: r => (r[3] ? h('a', { href: r[3], text: r[0] }) : r[0]) }, { name: 'What is sent, and when', get: r => r[1] }, { name: 'Answers remembered', get: r => r[2] },
                { name: 'Remembered now', num: true, get: r => (r[4] == null ? '—' : r[4] > 2000 ? '2,000+' : num(r[4])) }], lookups),
            // (0.6.244) Google Safe Browsing is with the downloads: what it asks Google, and the answers kept.
            h('p', { class: 'small muted', text: `Google Safe Browsing (with the downloads above) checks every link against Google's lists kept here. Only for a link whose fingerprint starts like a listed one is Google asked, for that start only (never the link); its answer is kept in the database as long as Google says${rem.safeBrowsing ? ` (${rem.safeBrowsing > 2000 ? '2,000+' : num(rem.safeBrowsing)} kept now)` : ''}. Only while the lists can't be used is a link itself asked about (a clean one kept 2 hours, a listed one a day).` }));
        if (q && q.get && q.get('show') === 'lists') setTimeout(() => { if (listsCard.isConnected) listsCard.scrollIntoView({ block: 'start' }); }, 0);
        return [h('h1', { text: 'About' }), h('p', { class: 'sub', text: 'What this service runs, what it keeps, and what it looks up.' }),
            h('section', { class: 'card' }, h('h2', { text: 'Version and records' }), h('dl', { class: 'kv' },
                kvRow('Version', d.version || ''),
                kvRow('Model', `${d.model.name} ${d.model.version}`),
                kvRow('Engine', d.engine && d.engine.extensionVersion ? `S.P.R.U.C.E+ ${d.engine.extensionVersion} (${d.engine.commit || ''})` : 'bundled'),
                kvRow('Records kept', `${d.retentionDays} days`),
                kvRow('Subjects stored', yes(d.storeSubjects)),
                kvRow('AI quotes stored', yes(d.storeAiQuotes)))),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Network checks' }), h('div', { class: 'sub', text: 'Lookups made for every email, besides the offline checks. A lookup that fails leaves a link "not checked", never "safe".' }),
                h('dl', { class: 'kv' },
                    kvRow('Cloudflare Security', d.checks && d.checks.cloudflare ? 'On: link sites and sender domains' : 'Off'),
                    kvRow('Google Safe Browsing', h('span', {}, d.checks && d.checks.safeBrowsing ? 'On: links (no #part; one-time links without their query)' : d.safeBrowsing && d.safeBrowsing.on ? 'On, but no key can be used' : 'Off', ' (', h('a', { href: '#/safebrowsing', text: 'Settings → Safe Browsing' }), ')')),
                    kvRow('Threat feed downloads', d.checks && d.checks.phishingLists ? (missed.length ? h('span', {}, alertIcon('Alert'), ` On; ${num(missed.length)} missed ${missed.length === 1 ? 'its' : 'their'} download (below)`) : 'On: downloaded once a day, matched here (below)') : 'Off'),
                    kvRow('Site age', d.checks && d.checks.siteAge ? 'On: up to 3 unfamiliar link sites and the sender\'s domain' : 'Off'),
                    // (0.6.112) Settings → Policy → Follow links (0.6.111): what the service follows itself, if anything.
                    kvRow('Following links', h('span', {}, ((m) => (m === 'all' ? 'All links: each link in an outside email is followed through its redirects by the service itself, as a click would (headers, and the text of a web page at the end, never run, for a redirect written in it), and where it ends is checked'
                        : m === 'short' ? 'Short links only: the short-link service (bit.ly, tinyurl…) is asked where each short link in an outside email leads, and the destination is checked; the page at the end isn\'t opened'
                        : 'Off: a link is judged by its own host and what decodes offline; nothing is followed'))(d.checks && d.checks.followLinks), ' (', h('a', { href: '#/settings', text: 'Settings → Policy → Follow links' }), ')')),
                    // (0.6.161) Settings → Policy → Landing page: the pages followed links end on, read as text, never run.
                    kvRow('Landing pages', h('span', {}, d.checks && d.checks.landingPage ? `On: the page a followed link ends on is read once as text (never run) for a password field, a sign-in form sending elsewhere, the brand it names and a parked page; ${num(d.checks.landingToday || 0)} read today${d.checks.followLinks === 'off' ? ' (Follow links is off, so none are read)' : ''}` : 'Off: no page a link leads to is read', ' (', h('a', { href: '#/settings', text: 'Settings → Policy → Landing page' }), ')')))),
            listsCard];
    }

    // --- Keeping the page up to date --------------------------------------------------------------
    // While the tab is visible, the page shown is fetched again every LIVE_MS (liveTick looks every 5 s), quietly. A round is skipped
    // while someone is using the page (typing in a field, focus on something in it, a tooltip open, text
    // selected, an action under way), and taken as soon as they stop. Pausing is remembered per browser.
    const LIVE_MS = Number(window.SPRUCE_LIVE_MS) || 60000;   // (a test page may set it shorter; 0.6.189: 60 s, was 30 s)
    let live = true, updatedAt = 0, liveError = null, acting = 0;
    // (0.6.7) Pages whose content changes only when someone changes it (Help, Settings but Mailboxes, About,
    // Update): updated every STILL_MS, not every LIVE_MS. And after IDLE_MS with no key, click, touch or scroll,
    // nothing is fetched (a dashboard left open on a screen or overnight) until the person is back.
    const STILL_MS = 5 * 60 * 1000, IDLE_MS = 10 * 60 * 1000;   // (0.6.189: idle after 10 minutes, was 15)
    const STILL_PAGES = /^#\/?(help\w*|credits|about|update|settings|allowlist|safebrowsing|spamhaus|abusech|lumu|summary|clicks|phishtraining|classroom|retraining|backup)(\?|$)/;
    let lastInput = Date.now();
    const away = () => Date.now() - lastInput > IDLE_MS;
    for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
        window.addEventListener(ev, () => {
            const was = away();
            lastInput = Date.now();
            if (was && live && !document.hidden) { wakeVeil(); showLive(); refreshPending(); if (!inUse() && !/^#\/?(check|review)/.test(currentHash())) render({ quiet: true }).finally(hideVeil); else hideVeil(); }
        }, { passive: true, capture: true });
    }
    try { live = localStorage.getItem('spruce.live') !== 'off'; } catch (e) { /* storage blocked */ }
    const clock = (ms) => new Date(ms).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' });
    function inUse() {
        const v = view(), a = document.activeElement, sel = window.getSelection && window.getSelection();
        return acting > 0 || pageBusy() || popupOpen() || !tip().hidden || (a && a !== v && v.contains(a))
            || [...v.querySelectorAll('input, textarea')].some(i => i.value !== i.defaultValue)
            || !!(sel && !sel.isCollapsed && sel.anchorNode && v.contains(sel.anchorNode));
    }
    function showLive() {
        const box = $('#live');
        if (!box) return;
        box.classList.toggle('paused', !live);
        box.classList.toggle('stale', live && !!liveError);
        $('#liveState').textContent = !live ? 'Updates paused'
            : away() ? 'Updates paused while you are away: back as soon as you click or press a key'
            : liveError ? `Couldn't update (${liveError.message}); trying again`
            : updatedAt ? `Live · updated ${clock(updatedAt)}` : 'Live';
        const b = $('#liveToggle');
        b.textContent = live ? 'Pause updates' : 'Resume updates';
        b.setAttribute('aria-pressed', String(live));
    }
    function liveDone(err) { liveError = err; updatedAt = Date.now(); showLive(); }
    // (0.6.70) While the dashboard rests (no click or key for IDLE_MS: nothing is fetched), a veil over the page says so, and
    // that a click or a key brings it up to date; then "Bringing it up to date…" until the page is read again. The page
    // under it is the one last read, so its numbers can't be taken for live ones.
    let veil = null;
    function veilEl() {
        if (!veil) {
            veil = h('div', { class: 'away-veil', role: 'status', 'aria-live': 'polite', hidden: true },
                h('div', { class: 'away-box' }, h('div', { class: 'away-icon', 'aria-hidden': 'true', text: '☾' }), h('b', { class: 'away-title' }), h('div', { class: 'away-text small' })));
            document.body.append(veil);
        }
        return veil;
    }
    function showVeil(title, text) {
        const v = veilEl();
        v.querySelector('.away-title').textContent = title;
        v.querySelector('.away-text').textContent = text;
        v.hidden = false;
    }
    function sleepVeil() {
        if (!live || document.hidden || MEMORY) return;
        showVeil('Resting while you are away', `Nothing was clicked or typed for ${Math.round(IDLE_MS / 60000)} minutes, so the dashboard stopped updating: it doesn't use the service while no one is looking. What you see is from ${clock(updatedAt || Date.now())}. Click anywhere or press a key to bring it up to date.`);
    }
    function wakeVeil() { if (veil && !veil.hidden) showVeil('Bringing it up to date…', 'Reading the latest from the service.'); }
    function hideVeil() { if (veil) veil.hidden = true; }
    function liveTick() {
        // (not on Check an email, whose answer isn't fetched again, nor on Review, which keeps its list while it is
        // answered; the badges and the brake banner still update there)
        if (away()) { showLive(); sleepVeil(); return; }
        if (!document.hidden) refreshPending();
        const every = STILL_PAGES.test(currentHash()) ? STILL_MS : LIVE_MS;
        if (live && !document.hidden && Date.now() - updatedAt >= every && !inUse() && !/^#\/?(check|review)/.test(currentHash())) render({ quiet: true });
    }

    // --- Health → Activity: alerts, what admins did, errors, the watching of mailboxes ------------
    // Activity (0.5.29): its own period, up to how long it is kept (AUDIT_DAYS, a year by default), a kind,
    // words to look for, and all of it as CSV for an audit (recorded under What admins did).
    async function activity(params) {
        const kind = params.get('kind') || '', words = params.get('q') || '';
        const period = Number(params.get('days')) || 30;
        const d = await api(`/api/activity?${q({ days: String(period), kind, q: words })}`);
        const nav = (patch) => go(`#/activity?${q(Object.assign({ days: String(period), kind, q: words }, patch))}`);
        const sel = h('select', { 'aria-label': 'Kind' }, [['', 'Everything'], ['alert', 'Alerts (problems, emailed)'], ['admin', 'What admins did'], ['error', 'Errors and gaps'], ['watch', 'Watching mailboxes']]
            .map(([v, l]) => h('option', { value: v, text: l, selected: v === kind })));
        sel.addEventListener('change', () => nav({ kind: sel.value }));
        const spans = [7, 30, 90, 180, 365, d.maxDays].filter((x, i, a) => x && x <= d.maxDays && a.indexOf(x) === i);
        const per = h('select', { 'aria-label': 'Period' }, spans.map(x => h('option', { value: String(x), text: x === d.maxDays && x !== 365 ? `Last ${x} days (all kept)` : `Last ${x} days`, selected: x === d.days })));
        per.addEventListener('change', () => nav({ days: per.value }));
        const find = h('input', { type: 'search', value: words, placeholder: 'Look for an admin, a mailbox, a word…', 'aria-label': 'Look for', autocomplete: 'off', spellcheck: 'false' });
        find.addEventListener('keydown', (e) => { if (e.key === 'Enter') nav({ q: find.value.trim() }); });
        const csv = csvLink(`/api/activity.csv?${q({ days: String(d.days), kind, q: words })}`, 'Every entry of this period, kind and search (not only the newest shown)');
        return [pageHead('Activity', downloads(csv)), h('p', { class: 'sub', text: `Alerts, what admins did, errors and the watching of mailboxes, newest first. Kept ${d.maxDays} days (AUDIT_DAYS); the email records themselves are kept as long as Settings → Policy says.` }),
            h('div', { class: 'toolbar' }, sel, per, find),
            d.total > d.events.length ? h('div', { class: 'small muted', text: `The newest ${num(d.events.length)} of ${num(d.total)} shown; Download CSV has them all (downloading it is noted under What admins did).` }) : null,
            // An alert (a problem the admins were emailed about) in red; an admin's own change is never one (0.5.28).
            h('section', { class: 'card' }, d.events.length ? h('ul', { class: 'events' }, d.events.map(e => {
                const alerted = e.alert && !e.adminAction;
                return h('li', { class: alerted ? 'alerted' : '' }, h('time', { text: `${when(e.at)}${alerted ? ' · alert, emailed to the admins' : ''}` }), ' ', e.text);
            }))
                : h('div', { class: 'empty', text: 'Nothing in this period.' }))];
    }

    // --- Health → Readiness: ready for enforce mode? ------------------------------------------------
    async function readiness() {
        const { readiness: r } = await api(`/api/readiness?days=${days}`);
        const todo = r.checks.filter(c => !c.ok).length;
        return [h('h1', { text: 'Ready for Enforce?' }),
            h('p', { class: 'sub', text: r.mode === 'enforce' ? 'Enforce mode is on. The checks still show how the policy is doing.'
                : `What monitor mode has shown in the last ${days} days. When every check is green: set MODE=enforce in deploy/settings.env and run deploy/install.sh (docs/INSTALL.md, step 7).` }),
            h('div', { class: `alert ${r.ready ? 'good' : 'warning'}`, role: 'status' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: r.ready ? '✅' : '⏳' }),
                h('div', { class: 'grow' }, h('b', { text: r.ready ? 'Ready.' : `Not yet: ${todo} of ${r.checks.length} checks to look at.` }))),
            h('section', { class: 'card' }, h('ul', { class: 'checks' }, r.checks.map(c => h('li', { class: c.ok ? 'ok' : 'todo' },
                h('span', { class: 'mark', 'aria-hidden': 'true', text: c.ok ? '✓' : '!' }), h('span', { class: 'sr-only', text: c.ok ? 'Done: ' : 'To look at: ' }), h('span', { text: c.text }))))),
            h('div', { class: 'grid kpis' },
                kpi('Would be moved', num(r.wouldMove), r.strongShare === null ? '' : `${pct(r.strongShare)} on strong evidence`),
                kpi('Reviewed', num(r.reviewed), `${num(r.falseAlarms)} false alarms`),
                kpi('Busiest hour', num(r.peakHour), `the brake stops at ${num(r.brakeLimit)}`),
                kpi('Days so far', num(r.monitorDays), 'since the install')),
            r.campaignsOverHold.length ? h('section', { class: 'card spaced' }, h('h2', { text: 'Campaigns whose moving would have paused' }),
                h('div', { class: 'sub', text: `More than ${r.holdAfter} copies on weaker evidence: in enforce mode, moving the rest would pause for your decision (they'd stay in the Inbox meanwhile).` }),
                dataTable([{ name: 'Campaign', get: c => h('a', { href: `#/messages?${q({ campaign: c.campaign })}`, text: c.label }) }, { name: 'Copies', num: true, get: c => num(c.count) }], r.campaignsOverHold)) : null];
    }

    // --- Review (0.6.0): every item in one list; open one to weigh the evidence and answer ----------------------
    // Two queues: moved or "would move" (oldest first), and suspicious emails that weren't moved (newest first:
    // still in the Inbox). Each item is one email with all its copies (a campaign: the same email to many people),
    // answered at once: P phishing, S spam (0.6.26), F false alarm (not phishing), I ignore (unclear: left as it is, out of the
    // queue, never used for retraining), N skip (stays in the queue, undecided), R re-scan. Several items can be
    // ticked and answered together. In enforce mode, Phishing also moves an email still in the Inbox to Spam.
    let reviewStates = {}, reviewKeys = null;
    // (0.6.202) Review's one-letter keys can be turned off (WCAG 2.1.4: speech input or a stray key must not answer an email).
    // On by default, kept in this browser; off hides the key letters too.
    let keysOn = true;
    try { keysOn = localStorage.getItem('spruce.keys') !== 'off'; } catch (e) { /* not kept */ }
    const showKeys = () => document.body.classList.toggle('keys-off', !keysOn);
    const keysToggle = () => {
        const b = h('button', { class: 'linkbtn keys-toggle', type: 'button', 'aria-pressed': String(keysOn) }, keysOn ? 'Keyboard shortcuts: on' : 'Keyboard shortcuts: off');
        b.addEventListener('click', () => {
            keysOn = !keysOn;
            try { localStorage.setItem('spruce.keys', keysOn ? 'on' : 'off'); } catch (e) { /* not kept */ }
            showKeys();
            b.setAttribute('aria-pressed', String(keysOn)); b.textContent = keysOn ? 'Keyboard shortcuts: on' : 'Keyboard shortcuts: off';
        });
        return b;
    };
    // (0.6.70) Emails answered anywhere (an email's own page, which Re-checked and Messages open; Mail's selection; a
    // campaign's box; a Spam answer's other emails from the same address) leave Review's kept lists at once. Before, Review
    // kept showing them until Look again: it reads its list once and keeps it while it is answered.
    function forgetAnswered(keys) {
        const gone = new Set(keys || []);
        if (!gone.size) return;
        for (const st of Object.values(reviewStates)) {
            if (!st) continue;
            if (st.companies) {
                st.companies = st.companies.map(c => (c.keys.some(k => gone.has(k)) ? Object.assign({}, c, { keys: c.keys.filter(k => !gone.has(k)) }) : c)).filter(c => c.keys.length);
                continue;
            }
            if (!st.groups) continue;
            const openGroup = st.groups[st.open];
            const kept = [];
            for (const g of st.groups) {
                if (!g.keys.some(k => gone.has(k))) { kept.push(g); continue; }
                const left = g.keys.filter(k => !gone.has(k));
                if (st.picked) st.picked.delete(g);
                if (left.length) { g.count = Math.max(left.length, (g.count || g.keys.length) - (g.keys.length - left.length)); g.keys = left; kept.push(g); }
            }
            st.groups = kept;
            const at = kept.indexOf(openGroup);
            st.open = at >= 0 ? at : Math.min(Math.max(st.open, 0), kept.length - 1);
        }
    }
    // An answer taken back (Undo): Review's kept lists are read again, so the email is back where it waits.
    const forgetReviewLists = () => { reviewStates = {}; };
    // (0.6.39) R only where the Check again button is shown (not in the demo's clickable mockup).
    const canRescanReview = (g) => !!(g && g.keys && g.keys[0]) && !MEMORY;
    const QUEUES = {
        moved: { label: 'Moved, or would be moved', short: 'Moved', what: 'moved, or would-be-moved, emails', order: 'oldest first' },
        suspicious: { label: 'Suspicious (not moved)', short: 'Suspicious', what: 'suspicious emails (not moved)', order: 'newest first' },
        // (0.6.52) Admins only: its answers change Spam senders and Promotional senders kept.
        promotional: { label: 'Promotional (never moved; one answer per company)', short: 'Promotional', what: 'promotional emails', order: 'most emails first', admin: true },
        // (0.6.60) Settings → User reports: what readers reported with Gmail's own "Report phishing".
        reported: { label: 'Reported by their readers (Gmail\'s Report phishing)', short: 'Reported', what: 'emails their readers reported as phishing', order: 'newest report first' }
    };
    // (0.6.75) No Suspicious tab while Settings → Policy → Ignore suspicious is on: its address shows the moved emails.
    // (0.6.76) While Ignore suspicious is on, the tab shows only when emails sender standing kept from being moved wait there.
    const queueOf = (params) => (['suspicious', 'promotional', 'reported'].includes(params.get('queue')) ? params.get('queue') : 'moved');
    const shownQueues = () => Object.entries(QUEUES).filter(([, x]) => !x.admin || !isModerator());
    // (0.6.39) The four answers, worded the same everywhere (Review, Mail, an email's page, a campaign's box). When the
    // click moves mail (enforce mode), the button says where to.
    const ANSWER = {
        phishing: { label: 'Phishing', moved: 'Phishing: move to the Spam folder', cls: 'phish', help: 'A scam or an attack: it tries to trick the reader.' },
        spam: { label: 'Spam', moved: 'Spam: move to the Spam folder', cls: '', help: 'Unwanted bulk mail (ads, newsletters nobody asked for, political mail): annoying, not dangerous.' },
        'false-alarm': { label: 'Safe (false alarm)', moved: 'Safe (false alarm): move back to the Inbox', cls: 'safe', help: 'Not phishing or spam: a genuine email, nothing wrong with it.' },
        unclear: { label: 'Not sure', moved: 'Not sure', cls: '', help: 'You can\'t tell: it is left as it is, and not used to train the AI.' }
    };
    const answerLabel = (action, moves) => (moves ? ANSWER[action].moved : ANSWER[action].label);
    let currentMode = null;   // (set by showMode)
    // What happened, in one sentence: for one email (o from /api/mark) or several (o from /api/bulk, n emails).
    function answeredText(action, o, n) {
        const one = n === 1, a = ANSWER[action].label;
        let t = one ? `Marked ${a}` : `Marked ${a}: ${num(o.done || 0)} email${o.done === 1 ? '' : 's'}`;
        if (action === 'phishing' || action === 'spam') {
            if (one) t += o.moved === 'moved' ? ', and moved to the Spam folder' : o.moved === 'gone' ? '. It isn\'t in the Inbox any more, so nothing was moved' : '';
            else if (o.moved) t += `, ${num(o.moved)} moved to the Spam folder`;
        }
        if (action === 'false-alarm' && o.released) t += one ? ', and moved back to the Inbox' : `, ${num(o.released)} moved back to the Inbox`;
        if (action === 'unclear') t += one ? ': left as it is, and not used to train the AI' : ', left as they are and not used to train the AI';
        t += '.';
        const added = one ? (o.spamSenderAdded ? [o.spamSenderAdded] : []) : (o.spamSendersAdded || []);
        const unv = one ? (o.spamSenderUnverified ? 1 : 0) : (o.spamSendersUnverified || []).length;
        if (added.length === 1 && unv) t += ` ${added[0]} is now on Spam senders for mail Gmail can't confirm: that mail goes straight to the Spam folder; mail from it that Gmail confirms is still checked as usual.`;
        else if (added.length) t += ` ${added.join(', ')} ${added.length === 1 ? 'is' : 'are'} now on Spam senders: future mail goes straight to the Spam folder.${unv ? ` (${num(unv)} of them for mail Gmail can't confirm only, as "Add it anyway" was ticked.)` : ''}`;
        // (0.6.278) A link that was called a brand's look-alike: its domain now on the allowed link domains.
        const okLinks = o.linkDomainsAdded || [];
        if (action === 'false-alarm' && okLinks.length) t += ` ${okLinks.join(', ')} ${okLinks.length === 1 ? 'is' : 'are'} now on the allowed link domains (Settings → Sender lists), so ${okLinks.length === 1 ? 'it isn\'t' : 'they aren\'t'} called a look-alike of a well-known brand again. Undo takes ${okLinks.length === 1 ? 'it' : 'them'} off.`;
        // (0.6.109) Why a sender wasn't put on Spam senders (before, nothing was said, however often it was answered Spam).
        const notAdded = one ? (o.spamSenderNotAdded ? { [o.spamSenderNotAdded]: 1 } : {}) : (o.spamSendersNotAdded || {});
        const sendersNot = (k) => (one ? 'The sender wasn\'t' : `${num(notAdded[k])} sender${notAdded[k] === 1 ? ' wasn\'t' : 's weren\'t'}`);
        if (notAdded.full) t += ` ${sendersNot('full')} added to Spam senders: the list is full. Remove some in Settings → Sender lists → Spam senders.`;
        if (notAdded.unverified) t += ` ${sendersNot('unverified')} added to Spam senders: Gmail's sender check (DMARC) didn't pass, so the address could be anyone's. To add ${one ? 'it' : 'one'} anyway (for its unverified mail only), tick "Add it anyway" under the email in Review before answering Spam; a domain can also be added by hand in Settings → Sender lists → Spam senders.`;
        if (notAdded.refused) t += ` ${sendersNot('refused')} added to Spam senders: it can't go on the list (your own domain, or a personal mail provider's whole domain).`;
        if (notAdded.inside) t += ` ${sendersNot('inside')} added to Spam senders: mail from inside your organization never goes on it.`;
        if (notAdded.platform) t += ` ${sendersNot('platform')} added to Spam senders: a platform's notifications (Google Classroom, shares, signature requests) come from one address for everyone.`;
        // (0.6.40) A Spam answer also answers the same address's other emails waiting for review.
        const same = o.sameSender;
        if (same && same.done) t += ` Also answered Spam: ${num(same.done)} other email${same.done === 1 ? '' : 's'} from the same address waiting for review${same.moved ? ` (${num(same.moved)} moved to the Spam folder)` : ''}.`;
        if (!one && o.failed) t += ` ${num(o.failed)} couldn't be saved (Gmail didn't answer in time, or they changed meanwhile): answer them again.`;
        if (!one && o.skipped) t += ` ${num(o.skipped)} weren't found.`;
        return t;
    }
    // Answers emails (one: its own call, so Activity names it; several: in batches of 500), asking first when it is many
    // or moves several back to the Inbox. Returns { text, keys } for the message and its Undo, or null when cancelled.
    // (0.6.264) An admin's Move to Trash (POST /api/trash: admins only) and Restore, asked first; the toast says what happened.
    async function trashKeys(body, what) {
        if (!window.confirm(`Move ${what} to the Trash? It goes to each reader's Trash, wherever it is now${currentMode === 'enforce' ? '' : ' (in monitor mode too: this is you acting, as Release is)'}. Gmail deletes it after 30 days; until then Restore on its page brings it back.`)) return false;
        acting++; const bt = busyStart('Moving to the Trash…');
        try {
            const o = await api('/api/trash', { method: 'POST', body });
            toast(`Moved to the Trash: ${num(o.trashed)} email${o.trashed === 1 ? '' : 's'} in ${num(o.mailboxes)} mailbox${o.mailboxes === 1 ? '' : 'es'}${o.already ? `; ${num(o.already)} already there` : ''}${o.failed ? `; ${num(o.failed)} couldn't be moved (Health → Activity)` : ''}.`, o.failed ? { error: true } : {});
            render(); return true;
        } catch (e) { toast(`Couldn't move it to the Trash: ${e.message}`, { error: true }); return false; } finally { acting--; busyEnd(bt); }
    }
    async function restoreKey(key) {
        acting++; const bt = busyStart('Taking it out of the Trash…');
        try { await api('/api/trash/restore', { method: 'POST', body: { key } }); toast('Taken out of the Trash.'); render(); }
        catch (e) { toast(`Couldn't take it out of the Trash: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
    }
    async function answerKeys(keys, action, { addSender = action === 'spam' && spamAddSender && !isModerator(), addUnverified = action === 'spam' && keys.length > 0 && keys.every(k => spamUnverifiedKeys.has(k)) && !isModerator(), forget = true,
        takeover = action === 'phishing' && keys.length > 0 && keys.every(k => takeoverKeys.has(k)) } = {}) {
        const n = keys.length;
        if (!n) return null;
        keys.forEach(k => { spamUnverifiedKeys.delete(k); takeoverKeys.delete(k); });   // (0.6.129, 0.6.198) one answer's choice
        const enforce = currentMode === 'enforce';
        if (n > 50 || (n > 1 && action === 'false-alarm' && enforce)) {
            const effect = !enforce ? '' : action === 'false-alarm' ? ' Those in the Spam folder go back to the Inbox.' : action === 'unclear' ? '' : ' Those still in the Inbox are moved to the Spam folder.';
            if (!window.confirm(`Mark ${num(n)} emails ${ANSWER[action].label}?${effect} You can undo it for an hour.`)) return null;
        }
        let o;
        if (n === 1) {
            o = action === 'unclear' ? await api('/api/unclear', { method: 'POST', body: { key: keys[0] } })
                : await api('/api/mark', { method: 'POST', body: { key: keys[0], falseAlarm: action === 'false-alarm', spam: action === 'spam', move: (action === 'phishing' || action === 'spam') && enforce, addSender, addUnverified, takeover } });
        } else {
            o = { done: 0, moved: 0, released: 0, failed: 0, skipped: 0, spamSendersAdded: [], sameSender: { done: 0, moved: 0, keys: [] } };
            // (0.6.44) In batches of 50, saying how far it got: a long wait shows progress, and a slow batch delays only itself.
            let ticket = null;
            try {
            for (let i = 0; i < n; i += 50) {
                if (n > 50) { if (ticket) busyEnd(ticket); ticket = busyStart(`Saving your answers: ${num(i)} of ${num(n)} done…`); }
                const r = await api('/api/bulk', { method: 'POST', body: { keys: keys.slice(i, i + 50), action, addSender, addUnverified, takeover } });
                for (const k of ['done', 'moved', 'released', 'failed', 'skipped']) o[k] += r[k] || 0;
                for (const x of r.spamSendersAdded || []) if (!o.spamSendersAdded.includes(x)) o.spamSendersAdded.push(x);
                for (const x of r.spamSendersUnverified || []) { o.spamSendersUnverified = o.spamSendersUnverified || []; if (!o.spamSendersUnverified.includes(x)) o.spamSendersUnverified.push(x); }   // (0.6.129)
                for (const [k, c] of Object.entries(r.spamSendersNotAdded || {})) { o.spamSendersNotAdded = o.spamSendersNotAdded || {}; o.spamSendersNotAdded[k] = (o.spamSendersNotAdded[k] || 0) + c; }
                if (r.sameSender) { o.sameSender.done += r.sameSender.done || 0; o.sameSender.moved += r.sameSender.moved || 0; o.sameSender.keys.push(...(r.sameSender.keys || [])); }
            }
            } finally { if (ticket) busyEnd(ticket); }
        }
        const done = { text: answeredText(action, o, n) + (takeover ? ' Noted as a real account that was taken over (Health → Combined score counts these apart).' : ''), keys: keys.concat((o.sameSender && o.sameSender.keys) || []) };
        if (forget) forgetAnswered(done.keys);
        return done;
    }
    // Undo, in batches of 500.
    const undoKeys = (keys) => async () => {
        try {
            if (keys.length === 1) return await api('/api/undo', { method: 'POST', body: { key: keys[0] } });
            for (let i = 0; i < keys.length; i += 500) await api('/api/undo', { method: 'POST', body: { keys: keys.slice(i, i + 500) } });
        } finally { forgetReviewLists(); }
    };
    // (0.6.42) A sign as a heat box, like a heat index: its points inside (the AI's score for the AI), its color how strong
    // it is: pale yellow (weak) to red (strong) for phishing or spam, pale to deep blue for safe.
    const heatLevel = (w) => { const a = Math.abs(w); return a >= 5 ? 5 : a >= 3 ? 4 : a >= 2 ? 3 : a >= 1 ? 2 : 1; };
    const HEAT_WORDS = ['', 'Very weak', 'Weak', 'Medium', 'Strong', 'Very strong'];
    // The key under the evidence: what a box's number and color mean.
    function heatLegend() {
        return h('div', { class: 'heat-legend small muted' }, 'Each box: the sign\'s points toward the rules score (the AI\'s own score for the AI). Color: how strong ',
            h('span', { class: 'heat-scale', 'aria-hidden': 'true' }, [1, 2, 3, 4, 5].map(n => h('span', { class: `heat hot h${n} mini` }))), ' weak to strong; blue points to safe.');
    }
    function heatBox(w, tone, label) {
        const n = heatLevel(w);
        return h('span', { class: `heat ${tone === 'safe' ? 'cool' : 'hot'} h${n}`, role: 'img', 'aria-label': `${HEAT_WORDS[n]} sign${label ? `, ${label}` : ''}` }, label || '');
    }
    // (0.6.35) "Also send future mail from this sender straight to Spam", under Review's buttons: ticked by default for
    // admins, remembered while the page is open; a Spam answer adds the sender (verified, outside) to Spam senders.
    let spamAddSender = true;
    // (0.6.129) "Add it anyway", for a sender Gmail couldn't verify (DMARC): ticked for the emails it sits under only (their
    // keys), unticked when shown again and after their answer, as it is a choice about that one sender. A Spam answer then
    // puts the sender on Spam senders for its unverified mail only (mail Gmail verifies from it, the real sender's, stays
    // checked as usual).
    const spamUnverifiedKeys = new Set();
    // (0.6.198) "A real account, taken over", for a Phishing answer: a sender Gmail confirmed (DMARC) or one of your own people.
    // Ticked for the emails it sits under only, and unticked after their answer, like "Add it anyway". The answer is Phishing
    // in every way; the record also says the account was taken over, so Health → Combined score can show how such emails
    // are caught (the sender checks pass for them: only a change in how the sender writes, or the AI, can find them).
    const takeoverKeys = new Set();
    const takeoverOpt = (m, keys = [m && m.key]) => {
        if (!m || !m.sender || !m.sender.address || m.platformNote || m.classroomInside) return null;
        if (!(m.inside || (m.auth && m.auth.dmarc === 'pass'))) return null;
        const ks = keys.filter(Boolean);
        ks.forEach(k => takeoverKeys.delete(k));
        const box = h('input', { type: 'checkbox', checked: false });
        box.addEventListener('change', () => { ks.forEach(k => (box.checked ? takeoverKeys.add(k) : takeoverKeys.delete(k))); });
        return h('label', { class: 'choice takeover-opt', title: 'The sender\'s address is genuine (Gmail confirmed it, or it is one of your people), but someone else wrote this: the account was taken over.' }, box,
            h('span', {}, 'With Phishing: from a real account that was taken over (', h('b', { text: m.sender.address }), m.inside ? ', one of your people' : '', '). Counted apart in Health → Combined score.'));
    };
    // Why an unverified sender isn't added by itself, and the box that adds it anyway (null when it doesn't apply).
    const unverifiedSenderOpt = (m, keys = [m && m.key]) => {
        if (isModerator() || !m || !m.sender || !m.sender.address || m.inside || m.classroomInside || m.platformNote) return null;
        if (m.auth && m.auth.dmarc === 'pass') return null;
        const ks = keys.filter(Boolean);
        ks.forEach(k => spamUnverifiedKeys.delete(k));
        const who = m.spamKey || m.sender.address, dm = (m.auth && m.auth.dmarc) || 'none';
        const box = h('input', { type: 'checkbox', checked: false });
        box.addEventListener('change', () => { ks.forEach(k => (box.checked ? spamUnverifiedKeys.add(k) : spamUnverifiedKeys.delete(k))); });
        return h('div', { class: 'spam-sender-opt spam-unverified' },
            h('p', { class: 'small muted', text: `Not added to Spam senders by itself: Gmail couldn't confirm this sender is real (DMARC ${dm}), so the From address may be forged, and adding it as usual could send someone else's mail to Spam.` }),
            h('label', { class: 'choice' }, box, h('span', {}, 'Add it anyway: with Spam, send future mail from ', h('b', { text: who }), ' that Gmail can\'t confirm straight to Spam. Mail from it that Gmail confirms (the real sender\'s) is still checked as usual.')));
    };
    // (0.6.130) A DMARC exception for this exact address (Settings → Sender lists → DMARC exceptions): for a service you know
    // whose mail fails Gmail's DMARC check. Folded away, with its warning and an "I understand" box: it must be deliberate.
    // (0.6.206) Moderators too, and without the project ID (moderators don't know it): Activity says who made it, as what, and
    // from which email, and one a moderator made waits on the admins' Today until one keeps or removes it.
    // What the exception would be pinned to is asked of the server when it is opened.
    const dmarcExceptionOpt = (m) => {
        if (!m || !m.key || !m.sender || !m.sender.address || m.inside || m.classroomInside || m.platformNote) return null;
        if (m.auth && m.auth.dmarc === 'pass') return null;
        const body = h('div', { class: 'dmarc-exc-body' }, h('p', { class: 'small muted', text: 'Checking what this email proves…' }));
        const box = h('details', { class: 'dmarc-exc spam-sender-opt' }, h('summary', { class: 'small', text: 'A service you know whose mail fails DMARC? Make a DMARC exception for this address…' }), body);
        let asked = false;
        box.addEventListener('toggle', async () => {
            if (!box.open || asked) return;
            asked = true;
            let plan;
            try { plan = await api(`/api/dmarc-exception-plan?key=${encodeURIComponent(m.key)}`); } catch (e) { plan = { error: e.message }; }
            body.replaceChildren();
            if (!plan || plan.error) { body.append(h('p', { class: 'small', text: `No exception is possible: ${plan ? plan.error : 'no answer'}` })); return; }
            const pin = plan.pin, proof = pin.kind === 'dkim' ? `a DKIM signature by ${pin.domain}` : `SPF passing for ${pin.domain} (the server it sends from)`;
            const understood = h('input', { type: 'checkbox' });
            const go = h('button', { class: 'btn danger', type: 'button', disabled: true }, 'Make the DMARC exception');
            const ready = () => { go.disabled = !understood.checked; };
            understood.addEventListener('change', ready);
            go.addEventListener('click', async () => {
                go.disabled = true;
                try {
                    const out = await api('/api/dmarc-exceptions', { method: 'POST', body: { key: m.key, understood: true } });
                    toast(`DMARC exception made for ${out.address}: its mail with ${proof} counts as verified from now on. Use Check again on this email to judge it again.`);
                    body.replaceChildren(h('p', { class: 'small', text: isModerator() ? `Done: ${out.address} has a DMARC exception. The administrators are asked on Today to keep or remove it; Activity notes that you made it, and from this email.`
                        : `Done: ${out.address} has a DMARC exception (Settings → Sender lists → DMARC exceptions, where it can be removed).` }));
                } catch (e) { toast(`Couldn't make the exception: ${e.message}`, { error: true }); ready(); }
            });
            body.append(
                h('div', { class: 'alert warning' }, h('div', {},
                    h('b', { text: 'Only for a sender you know and expect, and only this one address. ' }),
                    `Gmail couldn't confirm ${m.sender.address} is real (DMARC ${(m.auth && m.auth.dmarc) || 'none'}): its sender never set up DMARC for this mail. The exception counts its later mail as verified when it carries the same proof this email does: ${proof}. A forged copy without that proof is still judged as unverified, and every other check (the rules, the AI, links, threat lists) still runs. If ${m.sender.address.split('@')[1]} can fix its DMARC, that is better: ask them.`,
                    pin.shared ? h('p', { class: 'small', text: `${pin.domain} is a shared sending service: anyone with an account there can produce that proof, so this exception is weaker, and it never makes the address a Trusted sender.` }) : null)),
                h('label', { class: 'choice' }, understood, h('span', { text: `I understand: mail from ${m.sender.address} carrying ${proof} will count as verified, though Gmail's DMARC check fails.` })),
                h('p', { class: 'small muted', text: `It is noted in Activity with your name, the time and this email${isModerator() ? ', and the administrators are asked on Today to keep or remove it' : ''}.` }),
                h('div', { class: 'row' }, go));
        });
        return box;
    };
    // (0.6.37) The same choice where several emails are answered at once (Mail's selection, a campaign's copies).
    const spamSenderBox = (whose) => {
        if (isModerator()) return null;
        const box = h('input', { type: 'checkbox', checked: spamAddSender });
        box.addEventListener('change', () => { spamAddSender = box.checked; });
        return h('label', { class: 'small spam-sender-opt', title: 'Only senders Gmail verified, from outside, are added (Settings → Sender lists → Spam senders); it skips the other checks for them.' },
            box, ` with Spam, also send ${whose} future mail straight to Spam`);
    };
    // Answers every copy of the items given (one copy: its own endpoint, so Activity names it; more: in batches of 500).
    async function answerGroups(st, groups, action) {
        const keys = groups.flatMap(g => g.keys);
        const done = await answerKeys(keys, action, { forget: false });
        if (!done) return null;
        const openGroup = st.groups[st.open];
        st.groups = st.groups.filter(g => !groups.includes(g));
        for (const g of groups) st.picked.delete(g);
        st.done += keys.length;
        // The item that was open stays open unless it was answered; then the next one opens. (0.6.208) With none open (the
        // list starts closed; ticked items answered together), none opens.
        if (openGroup && !groups.includes(openGroup)) st.open = st.groups.indexOf(openGroup);
        else st.open = Math.min(st.open, st.groups.length - 1);
        // (0.6.70) And the other emails the answer covered (a Spam answer's same address), here and in the other tabs.
        forgetAnswered(done.keys);
        return done;
    }
    // The tabs above Review's lists, each with how many emails it holds (left: the queue's count).
    // (0.6.61) Reported only while Settings → User reports is on, or while reports from before still wait (or it is open).
    const reviewTabs = (queue, left) => h('nav', { class: 'segmented', 'aria-label': 'Which emails to review' }, shownQueues().filter(([k]) => (k !== 'reported' || reportedOn || left(k) > 0 || queue === k) && (k !== 'suspicious' || !suspiciousOff || left(k) > 0 || queue === k)).map(([k, x]) =>
        h('a', { href: k === 'moved' ? '#/review' : `#/review?queue=${k}`, 'aria-current': k === queue ? 'page' : null, title: x.label }, `${x.short} · ${num(left(k))}`)));
    // (0.6.52) Review → Promotional: marketing and subscribed mail (Gmail's Promotions category, or a one-click unsubscribe the
    // sender signed) from senders Gmail verified, that the checks found nothing wrong with. Never moved for that. One row per
    // company (the From address's organization, never the platform that sent it), answered once: Spam (each waiting email
    // answered Spam, moved to the Spam folder in enforce mode; with the box ticked, its senders on Spam senders) or Keep
    // (left in the Inbox; the company on Promotional senders kept, so its later mail isn't listed). Each answer can be undone.
    async function promotionalReview(params) {
        const plain = '#/review?queue=promotional';
        let st = reviewStates.promotional;
        if (!st || params.get('restart') || st.days !== days) {
            const d = await api(`/api/review?${q({ days: String(days), queue: 'promotional' })}`);
            st = reviewStates.promotional = { queue: 'promotional', companies: d.companies || [], days, counts: d.counts || {}, mode: d.mode, done: 0, shown: 50 };
            for (const [k, other] of Object.entries(reviewStates)) if (k !== 'promotional' && other && other.days === days && d.counts) other.counts = d.counts;
            if (params.get('restart')) { if (MEMORY) memRoute = plain; else history.replaceState(null, '', plain); }
        }
        reviewKeys = null;
        const emails = (o) => (o.companies || o.groups || []).reduce((a, g) => a + g.keys.length, 0);
        // (0.6.92) Each tab counts items (one per email, whatever its copies; one per company in Promotional), as the list shows them.
        const left = (k) => { const o = reviewStates[k]; return o && o.days === days && (o.companies || o.groups) ? (o.companies || o.groups).length : (st.counts[k] || 0); };
        const enforce = st.mode === 'enforce';
        const answer = async (c, what) => {
            acting++; const bt = busyStart();
            try {
                const n = c.keys.length;
                const o = await api('/api/promotional', { method: 'POST', body: { company: c.company, answer: what, addSender: what === 'spam' && spamAddSender && !isModerator() } });
                st.companies = st.companies.filter(x => x !== c);
                st.done += n;
                const text = what === 'spam' ? answeredText('spam', o, Math.max(2, n))
                    : `Kept ${c.company}: ${num(o.done || 0)} email${o.done === 1 ? '' : 's'} left in the Inbox. Its later promotional mail isn't listed here (Settings → Sender lists → Promotional senders kept).`;
                const undo = what === 'spam' ? async () => { await undoKeys(o.keys || [])(); if (o.promoSpamAdded) await api('/api/promotional', { method: 'POST', body: { company: c.company, undo: 'spam' } }); }
                    : () => api('/api/promotional', { method: 'POST', body: { company: c.company, undo: 'keep', keys: o.keys || [] } });
                toast(text, { undo: async () => { await undo(); reviewStates.promotional = null; pendingAt = 0; refreshPending(); render(); } });
                render(); pendingAt = 0; refreshPending();
            } catch (e) { toast(`Couldn't save your answer: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
        };
        const head = [h('div', { class: 'page-head' },
            h('div', {}, h('h1', { text: 'Review' }),
                h('p', { class: 'sub' }, st.companies.length ? [`${num(emails(st))} promotional emails from `, h('b', { text: `${num(st.companies.length)} compan${st.companies.length === 1 ? 'y' : 'ies'}` }), `, last ${days} days, most emails first. One answer covers all of a company's waiting emails.`]
                    : `No promotional email from the last ${days} days is waiting for an answer.`)),
            h('span', { class: 'mode-note', text: enforce ? 'Enforce mode: Spam moves the company\'s waiting emails to the Spam folder; Keep leaves them in the Inbox. Each answer can be undone.' : 'Monitor mode: answers move nothing' })),
            h('div', { class: 'review-tools' }, reviewTabs('promotional', left)),
            h('p', { class: 'sub', text: 'Promotional: marketing and subscribed mail from senders Gmail verified, that the checks found nothing wrong with. It is told by what Gmail and the sender say (Gmail put it in its Promotions category, or the sender signed a one-click unsubscribe, which bulk senders must add to marketing mail), not by a list of platforms, and it is never moved for that. Each row is one company (the sender\'s own domain, never the platform it was sent through). Mail from your own domains and Trusted senders is never listed.' })];
        if (isModerator()) return [...head, h('div', { class: 'alert', role: 'status' }, h('div', { class: 'grow', text: 'Only admins answer promotional mail: its answers change Settings → Sender lists.' }))];
        if (!st.companies.length) {
            return [...head, h('div', { class: 'alert good', role: 'status' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '✓' }),
                h('div', { class: 'grow' }, h('b', { text: 'Nothing left to review.' }), st.done ? ` ${num(st.done)} answered just now.` : '')),
                h('div', { class: 'actions' }, h('a', { class: 'btn', href: '#/review?queue=promotional&restart=1' }, 'Look again'))];
        }
        const shown = st.companies.slice(0, st.shown);
        const row = (c) => h('section', { class: 'card promo-row' },
            h('div', { class: 'promo-main' },
                h('h2', {}, kindTag('promotional'), c.company),
                h('p', { class: 'small muted', text: `${num(c.count)} email${c.count === 1 ? '' : 's'} to ${num(c.users.length)} ${c.users.length === 1 ? 'person' : 'people'}, ${dayOf(c.firstAt)}${c.lastAt && dayOf(c.lastAt) !== dayOf(c.firstAt) ? ` to ${dayOf(c.lastAt)}` : ''}. From ${c.senders.slice(0, 3).join(', ')}${c.senders.length > 3 ? ` and ${num(c.senders.length - 3)} more` : ''}.` }),
                // (0.6.55) The emails themselves (each opens its page: the whole email as the AI reads it, under "…show more",
                // read from the mailbox), the sender check, and the AI's answers.
                (c.emails || []).length ? h('ul', { class: 'promo-subjects small' }, c.emails.map(e => h('li', {},
                    h('a', { href: `#/message?${q({ key: e.key })}`, title: 'Open this email: who sent it, the checks, and the whole email as the AI reads it (…show more)', text: e.subject || '(subject not stored)' }),
                    typeof e.spam === 'number' ? h('span', { class: 'muted', text: ` · spam ${pct(e.spam)}` }) : null)))
                    : c.subjects.length ? h('ul', { class: 'promo-subjects small' }, c.subjects.map(t => h('li', { text: t }))) : null,
                h('p', { class: 'small', text: `Sender check: ${c.dmarcPass === c.count ? `Gmail confirmed the sender (DMARC passed) for ${c.count === 1 ? 'it' : `all ${num(c.count)}`}` : `DMARC passed for ${num(c.dmarcPass || 0)} of ${num(c.count)}`}.` }),
                h('p', { class: 'small', text: typeof c.spamMax === 'number' ? `AI: spam ${c.spamMin === c.spamMax ? pct(c.spamMax) : `${pct(c.spamMin)} to ${pct(c.spamMax)}`}${typeof c.phishMax === 'number' ? `, phishing ${c.phishMax < 0.005 ? 'under 1%' : c.count === 1 ? pct(c.phishMax) : `at most ${pct(c.phishMax)}`}` : ''}.`
                    : typeof c.phishMax === 'number' ? `AI: phishing ${c.count === 1 ? pct(c.phishMax) : `at most ${pct(c.phishMax)}`} (this model has no spam answer).` : 'AI: no score.' }),
                h('p', { class: 'small muted', text: `Why: ${c.signs.join('; ')}.` })),
            h('div', { class: 'actions promo-actions' },
                h('button', { class: 'btn', type: 'button', title: ANSWER.spam.help, onclick: () => answer(c, 'spam') }, enforce ? 'Spam: move to the Spam folder' : 'Spam'),
                h('button', { class: 'btn safe', type: 'button', title: 'Wanted mail: leave it in the Inbox, and stop listing this company here.', onclick: () => answer(c, 'keep') }, 'Keep: not spam')));
        return [...head, h('div', { class: 'card promo-opts' }, spamSenderBox('its senders\'')),
            ...shown.map(row),
            st.companies.length > shown.length ? h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => { st.shown += 50; render(); } }, `Show ${num(Math.min(50, st.companies.length - shown.length))} more companies`)) : null,
            h('div', { class: 'actions' }, h('a', { class: 'btn', href: '#/review?queue=promotional&restart=1' }, 'Look again'))];
    }
    async function review(params) {
        if (queueOf(params) === 'promotional') return promotionalReview(params);
        const queue = queueOf(params), Q = QUEUES[queue];
        const plain = queue === 'moved' ? '#/review' : `#/review?queue=${queue}`;
        // A queue is read once and kept while it is answered (answered items leave it here; live updates skip
        // Review); read again for Look again (restart) or another period.
        let st = reviewStates[queue];
        if (!st || params.get('restart') || st.days !== days) {
            const d = await api(`/api/review?${q({ days: String(days), queue })}`);
            // (0.6.75) Review → Suspicious opened while Ignore suspicious is on (an old link, before the page knew): the moved emails.
            if (queue === 'suspicious' && d.suspiciousOff && !d.total) { if (MEMORY) memRoute = '#/review'; else history.replaceState(null, '', '#/review'); return review(new URLSearchParams()); }
            const groups = d.groups || (d.keys || []).map(k => ({ keys: [k], users: [], senders: [], count: 1 }));
            st = reviewStates[queue] = { queue, groups, open: -1, done: 0, days, counts: d.counts || {}, mode: d.mode, picked: new Set(), shown: 100 };
            for (const [k, other] of Object.entries(reviewStates)) if (k !== queue && other && other.days === days && d.counts) other.counts = d.counts;
            if (params.get('restart')) { if (MEMORY) memRoute = plain; else history.replaceState(null, '', plain); }
        }
        else if (Date.now() - reviewSyncedAt > 5000) setTimeout(reviewArrived, 0);   // (0.6.70) a kept list: checked against the service
        reviewKeys = null;
        const emails = (o) => (o.companies || o.groups).reduce((a, g) => a + g.keys.length, 0);
        // (0.6.92) Each tab counts items (one per email, whatever its copies; one per company in Promotional), as the list shows them.
        const left = (k) => { const o = reviewStates[k]; return o && o.days === days && (o.companies || o.groups) ? (o.companies || o.groups).length : (st.counts[k] || 0); };
        const act = async (groups, action) => {
            acting++; const bt = busyStart();
            try {
                const done = await answerGroups(st, groups, action);
                if (done) {
                    toast(done.text, { undo: async () => { await undoKeys(done.keys)(); reviewStates[queue] = null; pendingAt = 0; refreshPending(); } });
                    // (0.6.204) The next email opens by itself: brought into view, its title focused (for the keyboard and screen readers).
                    const one = groups.length === 1;
                    Promise.resolve(render()).then(() => {
                        if (!one) return;
                        const t = document.querySelector('.rv-item.open .rv-title');
                        if (!t) return;
                        t.focus({ preventScroll: true });
                        t.closest('.rv-item').scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
                    });
                    pendingAt = 0; refreshPending();
                }
            } catch (e) { toast(`Couldn't save your answer: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
        };
        const head = [h('div', { class: 'page-head' },
            h('div', {}, h('h1', { text: 'Review' }),
                h('p', { class: 'sub' }, st.groups.length ? [`${num(emails(st))} ${Q.what} in `, h('b', { text: `${num(st.groups.length)} item${st.groups.length === 1 ? '' : 's'}` }), `, last ${days} days, ${Q.order}. One answer covers every copy of an email. Open one to weigh the evidence.`] : `Every email in this tab from the last ${days} days has an answer.`)),
            // (0.6.39) What an answer moves, said once above the list (the quick buttons are short).
            h('span', { class: 'mode-note', text: st.mode !== 'enforce' ? 'Monitor mode: answers move nothing' : 'Enforce mode: Phishing and Spam move emails to the Spam folder; Safe (false alarm) moves them back to the Inbox. Each answer can be undone.' })),
            h('div', { class: 'review-tools' },
                reviewTabs(queue, left),
                h('span', { class: 'keys-hint' }, h('span', { class: 'keys-list' }, h('kbd', { text: 'P' }), ' phishing ', h('kbd', { text: 'S' }), ' spam ', h('kbd', { text: 'F' }), ' safe (false alarm) ', h('kbd', { text: 'I' }), ' not sure ', h('kbd', { text: 'N' }), ' skip ', h('kbd', { text: 'R' }), ' check again', ' (the open email) '), keysToggle())),
            queue === 'reported' ? h('p', { class: 'sub', text: 'Reported: someone clicked Gmail\'s own "Report phishing" on it (Settings → User reports). Gmail already moved it out of their Inbox, so no answer here moves it: Phishing or Spam confirms the report (and trains the AI); Safe (false alarm) records a false report and leaves the email where its reader put it (tell them if they need it back). The why says what the checks had made of it.' }) : null,
            queue === 'suspicious' ? h('p', { class: 'sub', text: 'Suspicious: the checks found signs (a rules score of 3 or more; from a sender Gmail confirmed, only when the AI agrees) or the AI scored it at least the suspicious line, but not enough to move it, so it is still in the Inbox. Marking them is the best way to see what the move rules miss, and what retraining needs (Health → Model health).' }) : null];
        if (!st.groups.length) {
            return [...head, h('div', { class: 'alert good', role: 'status' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '✓' }),
                h('div', { class: 'grow' }, h('b', { text: 'Nothing left to review.' }), ` ${st.done ? `${num(st.done)} answered just now; e` : 'E'}very email in this tab from the last ${days} days has an answer.`)),
                // (0.6.50) Emails still waiting from before the period shown: say so, and one click shows them.
                (() => {
                    const longest = Math.max(...[...document.querySelectorAll('.range')].filter(b => !b.hidden).map(b => Number(b.dataset.days) || 0), days);
                    if (!olderWaiting || days >= longest) return null;
                    return h('div', { class: 'alert warning' }, h('div', { class: 'grow' }, h('b', { text: `${num(olderWaiting)} item${olderWaiting === 1 ? '' : 's'} from before the last ${days} days still wait${olderWaiting === 1 ? 's' : ''} for an answer.` }), ' The menu counts the period you pick.'),
                        h('button', { class: 'btn', type: 'button', onclick: () => { days = longest; try { localStorage.setItem('spruce.days', String(longest)); } catch (e) { /* not kept */ } reviewStates = {}; pendingAt = 0; pendingSeen = false; refreshPending(); go(olderMovedWaiting || !olderWaiting ? '#/review' : '#/review?queue=suspicious'); render(); } }, `Show the last ${longest} days`));
                })(),
                // (0.6.268) Only Look again (See Readiness and See Model health are in Health's menu).
                h('div', { class: 'actions' },
                    h('a', { class: 'btn', href: `#/review?${q(queue === 'moved' ? { restart: '1' } : { queue, restart: '1' })}` }, 'Look again'))];
        }
        // The open item: its first copy nobody has reviewed meanwhile (another admin, or Messages).
        // (0.6.44) The filter bar: words (sender, domain, name, subject), the sender check, the AI score, the kind. Kept while
        // answering; the open item and the keys follow what is shown.
        const F = st.filter = st.filter || { q: '', dmarc: 'any', ai: 'any', kind: 'any' };
        const words = F.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
        const filtering = !!(words.length || F.dmarc !== 'any' || F.ai !== 'any' || F.kind !== 'any');
        const matches = (x) => {
            if (words.length) {
                const text = [x.subject, x.label, x.sender && x.sender.name, x.sender && x.sender.address, ...(x.senders || [])].filter(Boolean).join(' ').toLowerCase();
                if (!words.every(w => text.includes(w))) return false;
            }
            if (F.dmarc !== 'any' && (x.dmarc || 'none') !== F.dmarc) return false;
            const a = typeof x.ai === 'number' ? x.ai : null;
            if (F.ai === 'low' && !(a !== null && a < 0.5)) return false;
            if (F.ai === 'mid' && !(a !== null && a >= 0.5 && a < aiThreshold)) return false;
            if (F.ai === 'high' && !(a !== null && a >= aiThreshold)) return false;
            if (F.kind !== 'any' && x.kind !== F.kind) return false;
            return true;
        };
        const visible = st.groups.filter(matches);
        if (st.open >= 0 && !matches(st.groups[st.open])) st.open = visible.length ? st.groups.indexOf(visible[0]) : -1;
        let m = null, mode = st.mode;
        const g = st.open >= 0 ? st.groups[st.open] : null;
        if (g) {
            while (g.keys.length) {
                try { ({ message: m, mode } = await api(`/api/message?${q({ key: g.keys[0] })}`)); } catch (e) { g.keys.shift(); m = null; continue; }
                if (m.markedBy) { g.keys.shift(); m = null; continue; }
                break;
            }
            if (!m) { st.groups.splice(st.open, 1); st.open = Math.min(st.open, st.groups.length - 1); return review(new URLSearchParams(queue === 'moved' ? {} : { queue })); }
            if (mode) st.mode = mode;
        }
        const skip = () => { const next = st.groups.findIndex((x, i) => i > st.open && matches(x)); st.open = next; st.skippedEnd = next === -1; render(); };
        if (g) reviewKeys = { p: () => act([g], 'phishing'), s: () => act([g], 'spam'), f: () => act([g], 'false-alarm'), i: () => act([g], 'unclear'), n: skip, ...(canRescanReview(g) ? { r: () => rescanEmail(g.keys[0]) } : {}) };
        // Several at once: the ticked items.
        const bar = h('div', { class: 'bulk-review', role: 'region', 'aria-label': 'Ticked items', hidden: !st.picked.size });
        const drawBar = () => {
            const picked = st.groups.filter(x => st.picked.has(x));
            bar.hidden = !picked.length;
            bar.textContent = '';
            if (!picked.length) return;
            const n = picked.reduce((a, x) => a + x.keys.length, 0);
            bar.append(h('span', { class: 'grow', text: `${num(picked.length)} item${picked.length === 1 ? '' : 's'} ticked · ${num(n)} email${n === 1 ? '' : 's'}` }),
                // (0.6.39) The same four answers for every ticked item, and the Spam-senders choice shown here too.
                ...['phishing', 'spam', 'false-alarm', 'unclear'].map(a => h('button', { class: `btn ${ANSWER[a].cls}`, type: 'button', title: ANSWER[a].help, onclick: () => act(picked, a) }, `All: ${ANSWER[a].label}`)),
                // (0.6.204) How many of the ticked items' senders a Spam answer can add (Gmail confirmed them, from outside).
                (() => {
                    const box = spamSenderBox('their senders\'');
                    if (!box) return '';
                    const can = new Set(picked.filter(x => x.dmarc === 'pass' && !x.inside && x.sender && x.sender.address).map(x => x.sender.address)).size;
                    box.append(h('span', { class: 'muted', text: ` (${num(can)} sender${can === 1 ? '' : 's'} can be added; the others aren't confirmed by Gmail or are from inside)` }));
                    return box;
                })(),
                h('button', { class: 'linkbtn', type: 'button', onclick: () => { st.picked.clear(); for (const c of document.querySelectorAll('.rv-pick')) c.checked = false; drawBar(); } }, 'Clear'));
        };
        drawBar();
        const openAt = st.open >= 0 ? visible.indexOf(st.groups[st.open]) : -1;
        const rows = visible.slice(0, Math.max(st.shown, openAt + 1)).map((x) => { const i = st.groups.indexOf(x); return reviewRow(st, x, i, i === st.open && m ? reviewEvidence(st, x, m, act, skip) : null, act, drawBar); });
        const more = visible.length > rows.length ? h('button', { class: 'btn', type: 'button', onclick: () => { st.shown += 200; render(); } }, `Show ${num(Math.min(200, visible.length - rows.length))} more (${num(visible.length - rows.length)} not shown)`) : null;
        const filters = reviewFilterBar(st, visible, filtering, drawBar);
        const list = rows.length ? h('section', { class: 'card rv-list', 'aria-label': 'Items to review' }, rows)
            : h('section', { class: 'card' }, h('div', { class: 'empty', text: 'Nothing here matches the filter.' }));
        return [...head, filters, bar, list, more,
            st.open === -1 && st.skippedEnd ? h('p', { class: 'small muted', text: 'You skipped to the end of the list. The items you skipped are still here, undecided: open one to answer it.' }) : null];
    }
    // (0.6.44) Review's filter bar. Typing filters as you type (the box keeps its place); "Tick all shown" ticks every item
    // the filter shows (only those); Clear shows everything again.
    let reviewSearchFocus = null;
    function reviewFilterBar(st, visible, filtering, drawBar) {
        const F = st.filter;
        const box = h('input', { type: 'search', class: 'list-search', id: 'rvSearch', value: F.q, placeholder: 'Search sender, domain or subject', 'aria-label': 'Search the emails to review', autocomplete: 'off', spellcheck: 'false' });
        let timer = null;
        box.addEventListener('input', () => {
            clearTimeout(timer);
            timer = setTimeout(() => { F.q = box.value; reviewSearchFocus = box.selectionStart; st.open = -1; render({ quiet: true }); }, 250);
        });
        if (reviewSearchFocus !== null) setTimeout(() => { const b = $('#rvSearch'); if (b) { b.focus(); try { b.setSelectionRange(reviewSearchFocus, reviewSearchFocus); } catch (e) { /* not a text box */ } } reviewSearchFocus = null; }, 0);
        const chips = (label, key, options) => h('div', { class: 'rv-chips', role: 'group', 'aria-label': label }, h('span', { class: 'rv-chips-label', text: `${label}:` }),
            options.map(([v, text]) => h('button', { class: `chip${F[key] === v ? ' on' : ''}`, type: 'button', 'aria-pressed': String(F[key] === v),
                onclick: () => { F[key] = v; st.open = -1; render({ quiet: true }); } }, text)));
        const emails = visible.reduce((n, x) => n + x.keys.length, 0);
        const allTicked = visible.length && visible.every(x => st.picked.has(x));
        const tickAll = h('button', { class: 'btn', type: 'button', disabled: !visible.length, onclick: () => {
            if (allTicked) for (const x of visible) st.picked.delete(x); else for (const x of visible) st.picked.add(x);
            render({ quiet: true });
        } }, allTicked ? 'Untick all shown' : `Tick all ${num(visible.length)} shown`);
        const clear = filtering ? h('button', { class: 'linkbtn', type: 'button', onclick: () => { Object.assign(F, { q: '', dmarc: 'any', ai: 'any', kind: 'any' }); render({ quiet: true }); } }, 'Clear the filter') : null;
        return h('section', { class: 'card rv-filter', 'aria-label': 'Filter' },
            box,
            chips('Sender check', 'dmarc', [['any', 'Any'], ['pass', 'Passed ✓'], ['fail', 'Failed ✗'], ['none', 'None']]),
            chips('AI score', 'ai', [['any', 'Any'], ['low', 'Under 50%'], ['mid', `50–${Math.round(aiThreshold * 100) - 1}%`], ['high', `${pct(aiThreshold)}+`]]),
            chips('Kind', 'kind', [['any', 'Any'], ['phishing', 'Phishing'], ['unknown', 'Unknown'], ['spam', 'Spam']]),
            h('div', { class: 'rv-filter-foot' },
                h('span', { class: 'grow small', text: filtering ? `Showing ${num(emails)} email${emails === 1 ? '' : 's'} in ${num(visible.length)} item${visible.length === 1 ? '' : 's'}${F.q.trim() ? ` matching "${F.q.trim()}"` : ''}, of ${num(st.groups.length)}.` : `${num(st.groups.length)} item${st.groups.length === 1 ? '' : 's'}. Click a sender's ⌕ to see only their mail.` }),
                tickAll, clear));
    }
    // The sender check of an item's copies, as a tag on its row.
    const dmarcTag = (d) => (d === 'pass' ? h('span', { class: 'dm-tag pass', title: 'Gmail confirmed the sender is real (DMARC passed)', text: '✓ DMARC' })
        : d === 'fail' ? h('span', { class: 'dm-tag fail', title: 'The sender check failed (DMARC): the sender may be forged', text: '✗ DMARC failed' })
        : h('span', { class: 'dm-tag none', title: 'No sender check result (the domain publishes no DMARC policy, or Gmail wrote none)', text: '– no DMARC' }));
    // One row of the review list: tick, AI score, subject (opens it), sender and how many, its heaviest sign, quick answers.
    function reviewRow(st, g, i, evidence, act, drawBar) {
        const Q = QUEUES[st.queue], open = !!evidence;
        const ai = typeof g.ai === 'number' ? g.ai : null;
        // (0.6.92) st.single: one card on its own page (an email, a campaign): always open, nothing to tick.
        const toggle = () => { if (st.single) return; st.open = open ? -1 : i; st.skippedEnd = false; render(); };
        const pick = st.single ? null : h('input', { type: 'checkbox', class: 'rv-pick', 'aria-label': `Tick "${g.subject || 'this email'}"`, checked: st.picked.has(g) });
        if (pick) pick.addEventListener('change', () => { if (pick.checked) st.picked.add(g); else st.picked.delete(g); drawBar(); });
        const people = g.users.length || g.count || g.keys.length;
        const meta = [g.sender ? (g.sender.name || g.sender.address) : null, g.keys.length > 1 ? `${num(g.keys.length)} copies, ${num(people)} people` : g.users[0] || null, g.firstAt ? when(g.firstAt) : null].filter(Boolean).join(' · ');
        const ring = h('span', { class: `rv-ai ${ai === null ? '' : ai >= aiThreshold ? 'hot' : ai >= aiSuspicious ? 'warm' : ''}`, title: ai === null ? 'No AI score' : `AI score ${pct(ai)}` }, ai === null ? '–' : String(Math.round(ai * 100)));
        const sign = g.signs && g.signs[0] ? h('span', { class: 'rv-sign', title: g.signs[0].text, text: g.signs[0].text }) : null;
        return h('div', { class: `rv-item${open ? ' open' : ''}` },
            h('div', { class: 'rv-row' }, pick, ring,
                h('button', { class: 'rv-title', type: 'button', 'aria-expanded': String(open), onclick: toggle },
                    h('span', { class: 'rv-subject' }, kindTag(g.kind), h('span', { text: g.subject || g.label || '(subject not stored)' })), h('span', { class: 'rv-meta', text: meta })),
                dmarcTag(g.dmarc),
                // (0.6.286) Someone clicked a link in it (Gmail's logs, Link clicks)
                g.clicked && g.clicked.length ? h('span', { class: 'dm-tag fail click-tag', title: `A link in it was clicked by ${g.clicked.map(c => c.user).filter(Boolean).slice(0, 5).join(', ')}${g.clicked.length > 5 ? ` and ${g.clicked.length - 5} more` : ''} (Gmail's logs)`, text: `⚠ ${g.clicked.length === 1 ? 'Clicked' : `${num(g.clicked.length)} clicked`}` }) : null,
                g.sender && g.sender.address ? h('button', { class: 'rv-only', type: 'button', title: `Show only mail from ${g.sender.address}`, 'aria-label': `Show only mail from ${g.sender.address}`,
                    onclick: () => { st.filter = Object.assign(st.filter || {}, { q: g.sender.address }); st.open = -1; render({ quiet: true }); } }, '⌕') : null,
                sign,
                // (0.6.204) No answer buttons on a closed row: an email is answered open, where its evidence and options are
                // (a spam sender, a taken-over account, a DMARC exception). Several at once: tick them.
                st.single ? null : h('button', { class: 'btn sm rv-open-btn', type: 'button', 'aria-expanded': String(open), 'aria-label': `${open ? 'Close' : 'Open'} "${g.subject || 'this email'}"`, onclick: toggle }, open ? 'Close' : 'Open')),
            evidence);
    }
    // (0.6.286) Who opened the email and clicked a link in it, over its copies, from Gmail's logs (Settings → Link clicks): the
    // hourly job reads them for the emails waiting here, and Check now (admins) reads every copy's at once. A click
    // on a phishing email means that person's password may have been given away.
    // (0.6.293) Check now reads every copy: it asks again for the rest (the server reads 50 a request) until all are read,
    // showing how far it is.
    function reviewClicksBox(g) {
        const box = h('div', { class: 'rescan clicks-box' });
        const draw = (note) => {
            box.replaceChildren();
            const clicked = g.clicked || [], checked = g.clicksChecked || 0, copies = g.keys.length;
            box.classList.toggle('bad', clicked.length > 0);
            if (!clicksOn && !checked) {
                box.append(h('b', { text: 'Who clicked a link: unknown.' }), ' ', isModerator() ? 'Link clicks is off (an admin can turn it on).'
                    : h('span', {}, 'Link clicks is off: ', h('a', { href: '#/clicks', text: 'Settings → Staff reports & clicks → Link clicks' }), ' reads it from Gmail\'s logs.'));
                return;
            }
            box.append(h('b', {}, clicked.length ? alertIcon('A link was clicked') : null, clicked.length
                ? ` ${clicked.length === 1 ? 'A link in it was clicked' : `Links in it were clicked by ${num(clicked.length)} people`}`
                : checked ? ' No link clicked' : ' Who clicked a link: not checked yet'));
            if (clicked.length) box.append(h('ul', { class: 'clicks-list' }, clicked.map(c => h('li', {}, h('b', { text: c.user || 'someone' }), c.at ? ` clicked ${when(c.at)}` : ' clicked'))),
                h('div', { class: 'small', text: 'If this is phishing, their password may have been given away: reset it, end their sessions and check their sign-ins (Admin console).' }));
            box.append(h('div', { class: 'small muted', text: checked
                ? `Gmail's logs, ${num(Math.min(checked, copies))} of ${num(copies)} ${copies === 1 ? 'copy' : 'copies'} checked${g.clicksAt ? ` (last ${when(g.clicksAt)})` : ''}; opened by ${num(g.opened || 0)}.${checked < copies ? ' The others are checked hourly (Link clicks), or now.' : ''}`
                : 'The hourly job reads Gmail\'s logs for the emails of the last 3 days waiting in Review or answered Phishing (Link clicks); Google\'s logs can take hours.' }));
            if (note) box.append(h('div', { class: 'small', text: note }));
            if (clicksOn && !isModerator() && !MEMORY) {
                const b = h('button', { class: 'btn sm', type: 'button', title: 'Read every copy\'s Gmail log now' }, 'Check now');
                b.addEventListener('click', async () => {
                    b.disabled = true; b.textContent = 'Reading Gmail\'s logs…';
                    // (0.6.287) the copies not checked yet first
                    const was = new Set(g.checkedKeys || []);
                    let rest = g.keys.filter(k => !was.has(k)).concat(g.keys.filter(k => was.has(k)));
                    const total = rest.length;
                    let read = 0, note = '';
                    try {
                        while (rest.length) {
                            const o = await api('/api/review-clicks', { method: 'POST', body: { keys: rest } });
                            const got = o.copies || [];
                            const done = new Map(got.map(c => [c.key, c]));
                            const keep = (g.clicked || []).filter(c => !done.has(c.key));
                            g.clicked = keep.concat(got.filter(c => c.clicked).map(c => ({ user: c.user, at: c.clickedAt, key: c.key }))).sort((a, b) => (a.at || 0) - (b.at || 0));
                            const seen = new Set(g.checkedKeys || []), newly = got.filter(c => !seen.has(c.key));
                            g.checkedKeys = [...seen, ...newly.map(c => c.key)];
                            g.clicksChecked = (g.clicksChecked || 0) + newly.length;
                            g.opened = (g.opened || 0) + newly.filter(c => c.opened).length;
                            g.clicksAt = Date.now();
                            // (a server before 0.6.293 says only what was left: the rest are the last of the keys)
                            const n = Number(o.read) > 0 ? Number(o.read) : rest.length - (Number(o.more) || 0);
                            if (!(n > 0)) break;
                            rest = rest.slice(n); read += n;
                            if (rest.length) b.textContent = `Reading Gmail's logs… ${num(read)} of ${num(total)}`;
                        }
                        note = `Read every copy's log now (${num(total)}).`;
                    } catch (e) { note = `Couldn't read Gmail's logs${read ? ` after ${num(read)} of ${num(total)} copies` : ''}: ${e.message}`; }
                    draw(note);
                });
                box.append(h('div', { class: 'actions' }, b));
            }
        };
        draw('');
        return box;
    }
    // The open item: who sent it to whom, where the scores stand, the signs for and against, what the AI weighed
    // most, and the five answers.
    function reviewEvidence(st, g, m, act, skip, opts = {}) {
        const Q = QUEUES[st.queue];
        const ai = m.ai && typeof m.ai.probability === 'number' ? m.ai.probability : null;
        const moves = st.mode === 'enforce' && m.state === 'inbox' && m.action !== 'move';
        // (0.6.41) A rule sign carries its points (they add up to the rules score); the others (the AI, a link's verdict, the
        // sender check) are shown by strength only.
        const against = (m.signals || []).filter(x => x.weight > 0).sort((a, b) => b.weight - a.weight).map(x => [x.weight, x.text, `+${x.weight}`]);
        // (0.6.27) Taken for spam: the column says spam, not phishing, and starts with what made it spam (the hidden
        // filler in list mail counts for no rules score, so it isn't among the weighted signs).
        const spamItem = kindOf(m) === 'spam';
        if (spamItem && ((m.trigger === 'spam' && /hides a block/.test(m.why || '')) || (m.signals || []).some(x => x && x.kind === 'hidden-filler'))) against.unshift([3, 'It is list or marketing mail that hides a block of unrelated text below the message: a spam trick.', 'spam']);
        // (0.6.55) The AI's spam answer, where it reads as bulk marketing.
        const aiSpam = m.ai && typeof m.ai.spam === 'number' ? m.ai.spam : null;
        if (aiSpam !== null && aiSpam >= 0.5) against.unshift([aiSpam >= aiThreshold ? 4 : 2, `The AI scores it ${pct(aiSpam)} spam: it reads as a business's bulk marketing`, `spam ${pct(aiSpam)}`]);
        // (0.6.118) The column's title says what is in it: the AI's spam answer among phishing signs is "phishing or spam".
        const againstTitle = spamItem ? 'Points to spam' : aiSpam !== null && aiSpam >= 0.5 ? 'Points to phishing or spam' : 'Points to phishing';
        for (const l of m.links || []) against.push([l.severity === 'danger' ? 5 : 2, `Link: ${l.reason || l.url}`, 'link']);
        // (0.6.158) Adult content or sextortion: what matched (the rules' names, not the email's words).
        if (m.adult === 'adult' || m.adult === 'sextortion') against.unshift([5, `${m.adult === 'sextortion' ? 'Sextortion: it claims a compromising recording and demands payment' : 'Adult content: explicit sexual wording or an adult site'}${(m.adultTerms || []).length ? ` (${m.adultTerms.join(', ')})` : ''}`, m.adult === 'sextortion' ? 'sextortion' : 'adult']);
        if (ai !== null && ai >= 0.5) against.unshift([ai >= aiThreshold ? 5 : ai >= aiSuspicious ? 3 : 1.5, `The AI scores it ${pct(ai)}: it reads like phishing`, `AI ${pct(ai)}`]);
        const pro = (m.signals || []).filter(x => x.weight < 0).map(x => [x.weight, x.text, `−${Math.abs(x.weight)}`]);
        // (0.6.147) The AI gives two scores: phishing (this one) and spam. Low phishing beside high spam reads as marketing,
        // not as genuine: the safe column says only that it isn't phishing.
        if (ai !== null && ai < 0.5) pro.unshift(aiSpam !== null && aiSpam >= 0.5
            ? [ai < 0.2 ? 3 : 1.5, `The AI scores it ${pct(ai)} phishing: not phishing (its other score, spam, is on the left)`, `phishing ${pct(ai)}`]
            : [ai < 0.2 ? 5 : 2, `The AI scores it ${pct(ai)}: it reads as genuine`, `AI ${pct(ai)}`]);
        if (m.auth && m.auth.dmarc === 'pass') pro.push([2, 'Gmail confirmed the sender is real (DMARC)', '✓']);
        if (m.inside) pro.push([2, 'It comes from inside your organization', '✓']);
        // (0.6.3) A sender check that neither passed nor failed: said beside the evidence, not counted either way.
        const dm = m.auth ? m.auth.dmarc : undefined;
        const dmarcNote = !m.auth ? 'Sender check (DMARC): not recorded for this email. Not counted either way.'
            : !dm ? 'Sender check (DMARC): Gmail wrote no result for this email. Not counted either way.'
            : dm === 'none' ? 'Sender check (DMARC): none. The sender\'s domain publishes no DMARC policy, so nothing confirms who sent it. Not counted either way.'
            : dm !== 'pass' && dm !== 'fail' ? `Sender check (DMARC): ${dm} (neither a pass nor a failure). Not counted either way.` : '';
        const list = (items, tone, none) => (items.length ? h('ul', { class: 'ev-list' }, items.map(([w, t, label]) => h('li', {}, heatBox(w, tone, label), h('span', { text: t }))))
            : h('p', { class: 'small muted', text: none }));
        const lean = ai === null ? null : h('div', { class: 'lean-box' },
            // (0.6.118) The bar is the AI's score only (the rules are said below it): its ends say so, so an email the rules
            // flagged doesn't seem to "read as genuine" overall.
            h('div', { class: 'lean-ends', 'aria-hidden': 'true' }, h('span', { text: 'The AI: reads as genuine' }), h('span', { text: 'The AI: reads like phishing' })),
            (() => { const b = h('div', { class: 'lean-bar', role: 'meter', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': Math.round(ai * 100), 'aria-label': 'AI score' }, h('span', { class: 'lean-mark' })); b.firstChild.style.left = pct(ai, 1); return b; })(),
            h('div', { class: 'small', text: `AI ${pct(ai)} (moves at ${pct(aiThreshold)}) · rules score ${m.score === null || m.score === undefined ? '–' : m.score} (suspicious from 3, moved from 5) · ${num(against.length)} sign${against.length === 1 ? '' : 's'} against, ${num(pro.length)} for` }));
        const users = g.users.length ? g.users : [m.user].filter(Boolean);
        const quotes = m.ai && m.ai.reasons && m.ai.reasons.length ? m.ai.reasons.slice(0, 3).map(r => h('div', { class: 'quote', text: r.facts ? 'Who sent it, the sender check and where its links go' : `“${r.sentence}”` })) : null;
        const canRead = !!m.key && !m.pasted;
        return h('div', { class: 'rv-open' },
            h('div', { class: 'rv-head' },
                h('div', { class: 'rv-who' }, 'From ', m.sender.address ? addr(m.sender.address, m.sender.name ? `${m.sender.name} <${m.sender.address}>` : m.sender.address) : (m.sender.name || 'an unknown sender'),
                    // (0.6.35) The sender's list, beside its address.
                    m.spamSender ? [' ', h('a', { class: 'list-label spam small-label', href: '#/allowlist', title: `${m.spamSender} is on Settings → Sender lists → Spam senders`, text: 'Always to Spam' })] : null,
                    // (0.6.90) A company answered Spam in Review → Promotional.
                    !m.spamSender && m.promoSpam ? [' ', h('a', { class: 'list-label spam small-label', href: '#/allowlist', title: `${m.promoSpam} is on Settings → Sender lists → Promotional senders sent to Spam`, text: 'Promotional, to Spam' })] : null,
                    h('br'), 'To ', shortList(users, `Who received "${m.subject || 'this email'}"`, { copy: true, describe: (k) => `${num(k)} people in your organization received a copy${g.keys.length > 1 ? `; ${num(g.keys.length)} copies wait for review` : ''}.` }),
                    g.senders.length > 1 ? [h('br'), `From ${num(g.senders.length)} addresses: `, shortList(g.senders, 'Who sent it', { copy: true, describe: (k) => `The copies came from ${num(k)} sender addresses.` })] : null,
                    h('div', { class: 'rv-verdict' }, kindTag(originalKindOf(m)), h('b', { text: asKind(m) }), disagreeNote(m)),
                    m.why ? h('p', { class: 'rv-why' }, h('b', { text: 'Why it was flagged: ' }), `${m.why}.`) : null,
                    // (0.6.92) Answered already (an email opened from Mail, a campaign): said here; any answer can still be changed.
                    m.markedBy || m.userReported || m.falseAlarm != null ? h('div', { class: 'rv-answered', text: answerStatus(m) }) : null,
                    // (0.6.264) The Trash: where it is (Send to Trash, or an admin's), what Send to Trash would do, and the admin's buttons.
                    canRead ? trashBlock(m, g) : null),
                tech(lean)),
            // (0.6.204) The answers first, kept in view at the top while the evidence below is read; the options each answer
            // can carry directly under them.
            h('div', { class: 'rv-actions' },
                h('button', { class: 'btn big phish', type: 'button', title: ANSWER.phishing.help, onclick: () => act([g], 'phishing') }, answerLabel('phishing', moves), h('kbd', { text: 'P' })),
                h('button', { class: 'btn big', type: 'button', title: ANSWER.spam.help, onclick: () => act([g], 'spam') }, answerLabel('spam', moves), h('kbd', { text: 'S' })),
                h('button', { class: 'btn big safe', type: 'button', title: ANSWER['false-alarm'].help, onclick: () => act([g], 'false-alarm') }, answerLabel('false-alarm', st.mode === 'enforce' && m.state === 'moved'), h('kbd', { text: 'F' })),
                h('button', { class: 'btn big', type: 'button', title: ANSWER.unclear.help, onclick: () => act([g], 'unclear') }, ANSWER.unclear.label, h('kbd', { text: 'I' })),
                skip ? h('button', { class: 'btn big ghost', type: 'button', onclick: skip, title: 'Go to the next one; this one stays here, unanswered' }, 'Skip for now', h('kbd', { text: 'N' })) : null),
            h('div', { class: 'rv-options' },
            opts.extra || null,
            takeoverOpt(m, g.keys),
            // (0.6.35) The Spam answer can add the sender to Spam senders (admins; a verified outside sender only).
            // (0.6.206) A moderator gets no Spam-senders choices, but can make a DMARC exception for an outside sender Gmail couldn't confirm.
            isModerator() ? (m.inside || m.classroomInside || m.platformNote ? null : dmarcExceptionOpt(m)) : (() => {
                // (0.6.124) Nor a platform's notification (classroom.google.com, docusign.net…): its domain sends everyone's.
                if (m.platformNote || m.classroomInside) return h('p', { class: 'small muted spam-sender-opt', text: `Spam here labels this email only: ${m.sender && m.sender.address ? m.sender.address.split('@')[1] : 'its sender'} sends everyone's notifications (Google Classroom, shares, signature requests), so it can't go on Spam senders.` });
                const can = m.auth && m.auth.dmarc === 'pass' && !m.inside && m.sender && m.sender.address;
                // (0.6.129) Unverified, from outside: why it isn't added by itself, and "Add it anyway".
                if (!can && !m.inside && m.sender && m.sender.address) return h('div', {}, unverifiedSenderOpt(m, g.keys), dmarcExceptionOpt(m));
                if (!can) return h('p', { class: 'small muted spam-sender-opt', text: 'Spam here labels this email only: mail from inside your organization never goes on Spam senders.' });
                const box = h('input', { type: 'checkbox', checked: spamAddSender });
                box.addEventListener('change', () => { spamAddSender = box.checked; });
                return h('label', { class: 'choice spam-sender-opt' }, box, h('span', {}, 'With Spam, also send future mail from ', h('b', { text: m.spamKey || m.sender.address }), ' straight to Spam (Settings → Sender lists → Spam senders; it skips the other checks).'));
            })(),
            h('div', { class: 'rv-links' },
                canRead ? h('button', { class: 'rv-link', type: 'button', onclick: () => showAiReading(m), title: 'Read from Gmail now: the whole email as received, and what the AI reads of it (nothing is kept)' }, 'Show the email') : null,
                rescanButton(m, 'rv-link review-rescan'),
                g.campaign && !opts.campaignView ? h('a', { class: 'rv-link', href: `#/messages?${q({ campaign: g.campaign })}` }, g.keys.length > 1 ? 'The campaign: every copy' : 'Its campaign') : null)),
            recheckBox(m), rescanBox(m), reviewClicksBox(g),
            h('div', { class: `ev-cols${pro.length ? '' : ' one'}` },
                // (0.6.144) The sentences the AI weighed most are what pushed it toward phishing (model.js names only those): they
                // belong with the signs against, not under "Points to safe".
                h('section', { class: `ev against${spamItem ? ' spam' : ''}`, 'aria-label': againstTitle }, h('h3', { text: againstTitle }), list(against, spamItem ? 'spam' : 'phish', `Nothing found that ${againstTitle.toLowerCase()}.`),
                    quotes ? h('div', { class: 'ev-quotes' }, h('div', { class: 'small muted', text: 'What pushed the AI\'s score up most:' }), quotes) : null),
                // (0.6.204) Nothing on the safe side: one line, not an empty column.
                pro.length ? h('section', { class: 'ev for', 'aria-label': 'Points to safe' }, h('h3', { text: 'Points to safe' }), list(pro, 'safe', ''))
                    : h('p', { class: 'ev-none small muted', text: 'Points to safe: nothing found.' })),
            tech(heatLegend(), dmarcNote ? h('p', { class: 'small muted rv-note', text: dmarcNote }) : null),
            h('p', { class: 'small muted rv-help', text: `${g.keys.length > 1 ? `One answer covers all ${num(g.keys.length)} copies. ` : ''}${m.platformNote ? '' : 'Spam also answers this address\'s other emails waiting here. '}Not sure takes it out of the queue and keeps it out of AI training; Skip leaves it here, undecided.${canRead ? ' Show the email reads it from Gmail now, the whole email and what the AI reads of it: nothing is kept.' : ''}${st.mode === 'enforce' ? '' : ' Monitor mode: nothing is moved.'}` }),
            // (0.6.92) What the email's own page (More details, retired) showed beside this: the answer, the AI's view, the IDs.
            emailDetails(m, { open: !!opts.detailsOpen, mode: st.mode }));
    }

    // --- Health → Service status (0.6.0, as a status page): one line on how it is, each check with what to do,
    // and beside them whether it is ready for enforce mode and how the AI model is doing (each card links on).
    async function status() {
        const [d, rd, md] = await Promise.all([api('/api/status'), api(`/api/readiness?days=${days}`).catch(() => null), api(`/api/health?days=${days}`).catch(() => null)]);
        const bad = d.checks.filter(c => c.ok === false).length, unknown = d.checks.filter(c => c.ok === null).length, ok = d.checks.length - bad - unknown;
        const tone = bad ? 'critical' : unknown ? 'warning' : 'good';
        const r = rd && rd.readiness;
        const passed = r ? r.checks.filter(c => c.ok).length : 0;
        return [h('h1', { text: 'Service status' }),
            h('p', { class: 'sub', text: 'Whether the service works end to end, checked from here. In Cloud Shell, bash deploy/doctor.sh checks more (the subscription, Gmail\'s permission to publish, the alert policies) and says what to run.' }),
            h('div', { class: `status-hero ${tone}`, role: 'status' }, h('span', { class: 'status-icon', 'aria-hidden': 'true', text: bad ? '!' : unknown ? '?' : '✓' }),
                h('div', {}, h('b', { text: bad ? `${bad} problem${bad === 1 ? '' : 's'} to fix.` : unknown ? 'No problem found, but not everything could be checked.' : 'Everything checked works.' }),
                    h('div', { class: 'small', text: `${num(ok)} working${bad ? ` · ${num(bad)} not working` : ''}${unknown ? ` · ${num(unknown)} not checked` : ''}` }))),
            h('div', { class: 'status-grid' },
                h('section', { class: 'card', 'aria-label': 'Checks' }, h('ul', { class: 'svc-list' }, d.checks.map(c => {
                    const st = c.ok === true ? 'ok' : c.ok === false ? 'todo' : 'unknown';
                    return h('li', { class: st },
                        h('span', { class: 'sr-only', text: c.ok === true ? 'Works: ' : c.ok === false ? 'Problem: ' : 'Not checked: ' }),
                        // (0.6.54) A check whose fix is a page here links straight to it.
                        h('div', { class: 'svc-text' }, h('div', { text: c.text }), c.fix ? h('div', { class: 'muted small' }, 'What to do: ', c.link ? h('a', { href: c.link, text: c.fix }) : c.fix) : null),
                        h('span', { class: `svc-state ${st}` }, h('span', { class: 'dot', 'aria-hidden': 'true' }), c.ok === true ? 'Working' : c.ok === false ? 'Problem' : 'Not checked'));
                }))),
                h('div', { class: 'status-side' },
                    r ? h('section', { class: 'card' }, h('h2', { text: r.mode === 'enforce' ? 'Enforce mode is on' : 'Ready for Enforce?' }),
                        h('div', { class: 'sub', text: `${num(passed)} of ${num(r.checks.length)} checks pass, last ${days} days.` }),
                        h('ul', { class: 'checks' }, r.checks.map(c => h('li', { class: c.ok ? 'ok' : 'todo' },
                            h('span', { class: 'mark', 'aria-hidden': 'true', text: c.ok ? '✓' : '!' }), h('span', { class: 'sr-only', text: c.ok ? 'Done: ' : 'To look at: ' }), h('span', { text: c.text })))),
                        h('a', { class: 'btn', href: '#/readiness' }, 'Readiness in full')) : null,
                    md ? h('section', { class: 'card' }, h('h2', { text: 'AI model' }), h('dl', { class: 'kv' },
                        kvRow('In use', md.current || md.model || 'unknown'),
                        kvRow('Reviewed', `${num(md.reviewed)} (${num(md.confirmed)} phishing${md.spam != null ? `, ${num(md.spam)} spam` : ''})`),
                        kvRow('AI false alarms', md.reviewed ? `${num(md.falseAlarms)}, ${pct(md.falseAlarms / md.reviewed, 1)} of reviewed` : num(md.falseAlarms)),
                        kvRow('Moves at', pct(md.threshold))),
                        // (0.6.203) Not the readiness figure beside it ("Moves that were false alarms"): every reviewed email, moved or not.
                        h('p', { class: 'small muted', text: 'AI false alarms: every email of the period answered as a false alarm (Safe, or moved back), moved or not. Ready for Enforce counts only the moved and would-move ones.' }),
                        h('a', { class: 'btn spaced-btn', href: '#/health' }, 'Model health')) : null))];
    }

    // --- Health → Resources (0.6.146): each service's instances, their CPU, memory and delays (src/resources.js) -------------
    // One measure over the last hour, a line of the busiest instance's figure each minute, with the line where it means
    // strain; a crosshair and tooltip give each minute.
    function resourceLine(minutes, { label, get, max, fmt, line, lineText }) {
        const W = chartWidth(), H = 150, L = 42, B = 22, T = 14, R = 10, pw = W - L - R, ph = H - B - T;
        const t1 = minutes.length ? minutes[minutes.length - 1].t : Date.now(), t0 = t1 - 59 * 60000;
        const top = max || niceAxis(Math.max(1, ...minutes.map(get))).max;
        const x = (t) => L + ((t - t0) / (59 * 60000)) * pw, y = (v) => T + ph - (Math.min(v, top) / top) * ph;
        const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `${label}, last hour, each minute` });
        for (let i = 0; i <= 4; i++) { const v = (top / 4) * i; svg.append(s('line', { class: i ? 'gridline' : 'baseline', x1: L, x2: W - R, y1: y(v), y2: y(v) })); svg.append(s('text', { x: L - 6, y: y(v) + 3.5, 'text-anchor': 'end' }, fmt(v))); }
        for (const [k, txt] of [[0, '60 min ago'], [30, '30 min'], [59, 'now']]) svg.append(s('text', { x: x(t0 + k * 60000), y: H - 6, 'text-anchor': k === 0 ? 'start' : k === 59 ? 'end' : 'middle' }, txt));
        if (line !== undefined && line <= top) { svg.append(s('line', { class: 'thresh', x1: L, x2: W - R, y1: y(line), y2: y(line), 'stroke-dasharray': '4 3' })); svg.append(s('text', { class: 'thresh-label', x: W - R, y: y(line) - 4, 'text-anchor': 'end' }, lineText)); }
        // the line breaks where a minute has no figures (the service was idle or stopped)
        let d = '', prev = null;
        for (const m of minutes) { const cmd = prev !== null && m.t - prev === 60000 ? 'L' : 'M'; d += `${cmd}${x(m.t).toFixed(1)},${y(get(m)).toFixed(1)}`; prev = m.t; }
        if (d) svg.append(s('path', { d, fill: 'none', stroke: css('--s1'), 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
        for (const m of minutes) if (!minutes.some(o => Math.abs(o.t - m.t) === 60000)) svg.append(s('circle', { cx: x(m.t), cy: y(get(m)), r: 3, fill: css('--s1') }));
        const cross = s('line', { class: 'baseline', x1: 0, x2: 0, y1: T, y2: T + ph, visibility: 'hidden' });
        const dot = s('circle', { r: 4, fill: css('--s1'), stroke: css('--surface'), 'stroke-width': 2, visibility: 'hidden' });
        svg.append(cross, dot);
        const hit = s('rect', { class: 'hit', x: L, y: T, width: pw, height: ph, tabindex: 0 });
        const at = (evt) => {
            if (!minutes.length) return;
            const r = svg.getBoundingClientRect(), px = ((evt.clientX || r.left + r.width) - r.left) * (W / r.width);
            const m = minutes.reduce((a, b) => (Math.abs(x(b.t) - px) < Math.abs(x(a.t) - px) ? b : a));
            cross.setAttribute('x1', x(m.t)); cross.setAttribute('x2', x(m.t)); cross.setAttribute('visibility', 'visible');
            dot.setAttribute('cx', x(m.t)); dot.setAttribute('cy', y(get(m))); dot.setAttribute('visibility', 'visible');
            showTip(evt, new Date(m.t).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' }), [{ name: label, value: fmt(get(m)) }, { name: 'Requests', value: num(m.requests) }, { name: 'Instances', value: num(m.instances) }]);
        };
        const off = () => { cross.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); hideTip(); };
        hit.addEventListener('pointermove', at); hit.addEventListener('focus', at); hit.addEventListener('pointerleave', off); hit.addEventListener('blur', off);
        svg.append(hit);
        return h('div', { class: 'chart' }, svg);
    }
    async function resourcesPage() {
        const d = await api('/api/resources');
        const NAMES = { worker: ['Worker', 'checks every email (spruce-worker)'], admin: ['Dashboard', 'these pages (spruce-admin)'], all: ['Service', 'one service doing both'] };
        const L = d.lines;
        const msF = (v) => (v >= 1000 ? `${(v / 1000).toFixed(1)} s` : `${Math.round(v)} ms`);
        const age = (ms) => { const m = Math.round((Date.now() - ms) / 60000); return m < 60 ? `${m} min` : `${Math.round(m / 60)} h`; };
        const card = (sv) => {
            const [name, what] = NAMES[sv.role] || [sv.role, ''];
            if (!sv.instances.length) return h('section', { class: 'card' }, h('h2', { text: name }), h('div', { class: 'sub', text: `${what}: no instance has reported in the last 15 minutes (none was running, or this version isn't deployed there yet).` }));
            const cols = [
                { name: 'Instance', get: (i) => h('div', {}, h('code', { text: i.id, class: 'nowrap' }), i.old ? h('div', { class: 'small muted', title: i.revision, text: 'previous revision' }) : null) },
                { name: 'Up for', get: (i) => age(i.startedAt), sort: (i) => i.startedAt },
                { name: 'CPU', get: (i) => (i.last ? h('span', { class: 'nowrap', text: `${pct(i.last.cpuAvg)} / ${pct(i.last.cpuMax)}` }) : '–'), sort: (i) => (i.last ? i.last.cpuAvg : 0) },
                // (0.6.153) The time it spent collecting garbage that minute (the collection pauses it).
                { name: 'JS thread', get: (i) => (i.last && typeof i.last.threadAvg === 'number' ? h('div', {}, h('span', { class: 'nowrap', text: `${pct(i.last.threadAvg)} / ${pct(i.last.threadMax)}` }),
                    typeof i.last.gcMs === 'number' ? h('div', { class: 'small muted nowrap', text: `GC ${msF(i.last.gcMs)}` }) : null) : '–'), sort: (i) => (i.last && i.last.threadAvg) || 0 },
                { name: 'Memory', get: (i) => (i.last ? h('div', { title: `${num(i.last.rssMb)} of ${num(i.memoryMb)} MB` }, h('span', { class: 'nowrap', text: `${num(i.last.rssMb)} MB (${pct(i.last.mem)})` }), typeof i.last.extMb === 'number' ? h('div', { class: 'small muted nowrap', text: `${num(i.last.extMb)} MB buffers` }) : null,
                    // (0.6.153) The attachment readers' heaps, and the native rest (the AI model's runtime, the picture reader's, memory kept after it was freed).
                    typeof i.last.nativeMb === 'number' ? [h('div', { class: 'small muted nowrap', text: `${num(i.last.threadHeapMb || 0)} MB readers` }), h('div', { class: 'small muted nowrap', text: `${num(i.last.nativeMb)} MB native` }), i.last.ocr ? h('div', { class: 'small muted nowrap', text: 'picture reader on' }) : null] : null) : '–'), sort: (i) => (i.last ? i.last.mem : 0) },
                { name: 'Heap', get: (i) => (i.last ? pct(i.last.heap) : '–'), sort: (i) => (i.last ? i.last.heap : 0) },
                { name: 'Delay', get: (i) => (i.last ? msF(i.last.lagMaxMs) : '–'), sort: (i) => (i.last ? i.last.lagMaxMs : 0) },
                { name: 'Requests', get: (i) => (i.last ? h('div', {}, h('span', { text: num(i.last.requests) }), h('div', { class: 'small muted nowrap', text: `up to ${num(i.last.inFlightMax)} at once` }),
                    // (0.6.154) The startup ramp's "later" answers (Pub/Sub delivers them again).
                    i.last.refused ? h('div', { class: 'small muted', title: 'answered "later" by the startup ramp; Pub/Sub delivers them again', text: `${num(i.last.refused)} answered later` }) : null,
                    // (0.6.253) Held a moment for a place instead.
                    i.last.waited ? h('div', { class: 'small muted', title: 'held a few seconds by the startup ramp for a place, then taken', text: `${num(i.last.waited)} held a moment` }) : null) : '–'), sort: (i) => (i.last ? i.last.requests : 0) },
                // (0.6.253) A worker instance: how long it took to get ready before taking email.
                { name: 'Ready in', get: (i) => (typeof i.warmMs === 'number' ? msF(i.warmMs) : '–'), sort: (i) => (typeof i.warmMs === 'number' ? i.warmMs : -1) },
                { name: 'Heard', get: (i) => `${age(i.at)} ago`, sort: (i) => -i.at }];
            const table = sortable(h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', { text: c.name })))), h('tbody', {}, sv.instances.map(i => h('tr', {}, cols.map(c => cell(c, i)))))));
            const lim = sv.instances[0];
            const threadMinutes = sv.minutes.filter(m => typeof m.threadAvg === 'number');
            const slowest = sv.minutes.flatMap(m => (m.slowest || []).map(r => Object.assign({ t: m.t }, r))).sort((a, b) => b.ms - a.ms).slice(0, 8);
            return h('section', { class: 'card' }, h('h2', { text: name }),
                h('div', { class: 'sub', text: `${what}. ${num(sv.instances.length)} instance${sv.instances.length === 1 ? '' : 's'} now; each has ${lim.cpus} CPU and ${num(lim.memoryMb)} MB (heap ${num(lim.heapMb)} MB)${lim.allocator ? `; memory allocator ${lim.allocator}` : ''}.` }),
                sv.problems.length ? h('ul', { class: 'checks' }, sv.problems.map(p => h('li', { class: 'todo' }, h('span', { class: 'mark', 'aria-hidden': 'true', text: '!' }), h('span', { class: 'sr-only', text: 'Strain: ' }), h('span', { text: p.text }))))
                    : h('ul', { class: 'checks' }, h('li', { class: 'ok' }, h('span', { class: 'mark', 'aria-hidden': 'true', text: '✓' }), h('span', { text: 'No sign of strain in the last hour.' }))),
                h('h3', { text: 'CPU, busiest instance (average each minute)' }),
                resourceLine(sv.minutes, { label: 'CPU', get: (m) => m.cpuAvg, max: 1, fmt: (v) => pct(v), line: L.cpu, lineText: `strain at ${pct(L.cpu)}` }),
                h('h3', { text: 'JavaScript thread busy, busiest instance (average each minute)' }),
                threadMinutes.length ? resourceLine(threadMinutes, { label: 'JavaScript thread', get: (m) => m.threadAvg, max: 1, fmt: (v) => pct(v), line: L.thread, lineText: `strain at ${pct(L.thread)}` })
                    : h('p', { class: 'small muted', text: 'Measured from 0.6.149 on: its instances add it once they have handled requests.' }),
                h('h3', { text: 'Memory, busiest instance (share of its limit)' }),
                resourceLine(sv.minutes, { label: 'Memory', get: (m) => m.mem, max: 1, fmt: (v) => pct(v), line: L.mem, lineText: `strain at ${pct(L.mem)}` }),
                h('h3', { text: 'Delay: how late the busiest instance answered (peak each minute)' }),
                resourceLine(sv.minutes, { label: 'Delay', get: (m) => m.lagMaxMs, fmt: msF, line: L.lagMs, lineText: `strain at ${msF(L.lagMs)}` }),
                h('h3', { text: 'Instances now (their last minute)' }), h('div', { class: 'table-wrap' }, table),
                h('p', { class: 'small muted', text: 'CPU and JS thread: the minute\'s average / peak; GC: the time the thread spent collecting garbage that minute. Delay: its peak, counting only the time the JavaScript thread was busy. Memory: all of the instance\'s memory; of it, the buffers (pictures and emails being read), the attachment readers\' heaps, and native memory (the AI model\'s runtime, the picture reader\'s, and memory freed but kept by the allocator).' }),
                slowest.length ? [h('h3', { text: 'Slowest requests in the last hour' }), h('div', { class: 'table-wrap' }, h('table', {},
                    h('thead', {}, h('tr', {}, ['Request', 'Took', 'Answer', 'When', 'Instance'].map(n => h('th', { text: n })))),
                    h('tbody', {}, slowest.map(r => h('tr', {}, h('td', {}, h('code', { text: r.route })), h('td', { text: msF(r.ms) }), h('td', { text: String(r.status || '–') }),
                        h('td', { text: `${age(r.t)} ago` }), h('td', {}, h('code', { text: r.instance || '' })))))))] : null);
        };
        const any = d.services.some(sv => sv.problems.length);
        // (0.6.148) Export: what the page shows and every instance's own minutes as stored, as a JSON file (numbers only).
        const exportJson = async () => {
            const bt = busyStart();
            try {
                // (Only the export's own fields: every answer also carries who is signed in, which stays out of the file.)
                const r = await api('/api/resources?export=1');
                const x = { exported: r.exported, version: r.version, revision: r.revision, view: r.view, stored: r.stored };
                const blob = new Blob([JSON.stringify(x, null, 2)], { type: 'application/json' });
                const a = h('a', { href: URL.createObjectURL(blob), download: `spruce-resources-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}.json` });
                document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
            } catch (e) { toast(`Couldn't export: ${e.message}`, { error: true }); } finally { busyEnd(bt); }
        };
        return [pageHead('Resources', downloads(
                h('button', { class: 'btn', type: 'button', onclick: exportJson, title: 'Every instance\'s figures for the last hour, minute by minute, as a JSON file: numbers only, nothing about any email.' }, 'Download JSON'))),
            h('p', { class: 'sub', text: 'How hard each instance of the service works: its CPU and memory against what Cloud Run gives it, and how late it answers (a blocked or hanging instance answers late). Measured inside each instance while it handles requests (Cloud Run gives CPU only then), kept for the last hour, nothing about any email.' }),
            any ? h('div', { class: 'status-hero warning', role: 'status' }, h('span', { class: 'status-icon', 'aria-hidden': 'true', text: '!' }),
                h('div', {}, h('b', { text: 'A service is under strain.' }), h('div', { class: 'small', text: 'What to do: more memory or CPU for it (Cloud Run → the service → Edit and deploy new revision → Container: Memory, CPU), or more instances (Maximum number of instances). docs/INSTALL.md, "Resources", says which and how.' }))) : null,
            d.services.map(card), copyBodiesCard(d.copyBodies), readsCard(d.reads)];
    }
    // (0.6.242) Copies of one district-wide email whose body wasn't downloaded again (0.6.241, src/gmail/copy-bodies.js).
    function copyBodiesCard(c) {
        if (!c) return null;
        const head = h('h2', { text: 'Copies of district-wide email' });
        const what = 'When a large email from inside the district reaches many mailboxes, an instance that has just downloaded one copy reads only the headers of the others and reuses the body it holds, when Gmail\'s verified signature shows it is the same. Each copy is still judged on its own; only the download is saved.';
        if (!c.on) return h('section', { class: 'card' }, head, h('div', { class: 'sub', text: `${what} Turned off (COPY_BODIES=off on the worker).` }));
        return h('section', { class: 'card' }, head, h('div', { class: 'sub', text: what }),
            h('dl', { class: 'kv' }, kvRow('Saved today', num(c.today)), kvRow('Last 7 days', num(c.week))),
            c.week ? null : h('p', { class: 'small muted', text: 'None yet: it counts only when a large email from inside, signed by the district\'s own domain (DKIM), reaches more than one mailbox. Show original on an internal email should say DKIM: PASS.' }));
    }
    // (0.6.194) Firestore reads by source (src/read-count.js): the request each read served and the store's method that
    // read, for today and the last 7 days, the largest first.
    function readsCard(r) {
        if (!r) return null;
        const head = h('h2', { text: 'Firestore reads' });
        if (!r.week.total) return h('section', { class: 'card' }, head, h('div', { class: 'sub', text: `No reads counted yet. Each instance adds what it read every ${r.flushMinutes} minutes and when it stops.` }));
        const SERVICE = { worker: 'Worker', admin: 'Dashboard', all: 'Service' };
        const table = (rows) => {
            const cols = [
                { name: 'Service', get: (x) => SERVICE[x.role] || x.role },
                { name: 'Request', get: (x) => h('code', { text: x.route }) },
                { name: 'Store method', get: (x) => h('code', { class: 'nowrap', text: x.method }) },
                { name: 'Documents', get: (x) => num(x.docs), sort: (x) => x.docs },
                { name: 'Calls', get: (x) => num(x.calls), sort: (x) => x.calls },
                { name: 'Share', get: (x) => pct(x.share, 1), sort: (x) => x.share }];
            return h('div', { class: 'table-wrap row-cards' }, sortable(h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', { text: c.name })))), h('tbody', {}, rows.slice(0, 25).map(x => h('tr', {}, cols.map(c => cell(c, x))))))));
        };
        const days = r.days.map(x => `${x.day}: ${num(x.total)}`).join(' · ');
        return h('section', { class: 'card' }, head,
            h('div', { class: 'sub', text: `What reads the database, counted as Firestore bills it (a document read is one; a query that finds nothing is one; a count is one per 1,000 documents). "Request" is what the instance was serving; "no request" is start-up and timers (caches refreshed in the background). Added up every ${r.flushMinutes} minutes, so the last minutes aren't in yet. Only route names and numbers are kept, nothing about any email or person.` }),
            h('h3', { text: `Today: ${num(r.today.total)} documents` }), r.today.rows.length ? table(r.today.rows) : h('p', { class: 'muted', text: 'None counted yet today.' }),
            h('h3', { text: `Last 7 days: ${num(r.week.total)} documents` }), h('p', { class: 'small muted', text: days }), table(r.week.rows));
    }

    // --- Health → Cloud billing (0.6.185): this project's costs, from Google's App Optimize API (src/billing.js) ----------
    function costColumns(days, money) {
        const W = chartWidth(), H = 220, L = 52, B = 24, T = 10, R = 8, pw = W - L - R, ph = H - B - T;
        const top = Math.max(0.01, ...days.map(d => d.total));
        // A round step in the currency's units (cents for a small project).
        const raw = top / 4, p = 10 ** Math.floor(Math.log10(raw)), f = raw / p;
        const step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p, n = Math.max(1, Math.ceil(top / step)), max = n * step;
        const band = pw / Math.max(1, days.length), bw = Math.max(2, Math.min(18, band * 0.62));
        const y = (v) => T + ph - (v / max) * ph;
        const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Cost per day' });
        for (let i = 0; i <= n; i++) { const v = step * i; svg.append(s('line', { class: i ? 'gridline' : 'baseline', x1: L, x2: W - R, y1: y(v), y2: y(v) })); svg.append(s('text', { x: L - 6, y: y(v) + 3.5, 'text-anchor': 'end' }, money(v, true))); }
        const every = Math.max(1, Math.ceil(days.length / Math.max(3, Math.floor(pw / 90))));
        days.forEach((d, i) => {
            const x = L + i * band + (band - bw) / 2;
            const g = s('g', { class: 'bar', tabindex: 0, role: 'img', 'aria-label': `${dayLabel(d.day)}: ${money(d.total)}` });
            if (d.total > 0) g.append(s('path', { d: colPath(x, y(d.total), bw, Math.max(1, y(0) - y(d.total)), true), fill: css('--s1') }));
            g.append(s('rect', { class: 'hit', x: L + i * band, y: T, width: band, height: ph }));
            const tip = [{ name: 'Cost', value: money(d.total), color: css('--s1') }];
            g.addEventListener('pointermove', (e) => showTip(e, dayLabel(d.day), tip)); g.addEventListener('focus', (e) => showTip(e, dayLabel(d.day), tip));
            g.addEventListener('pointerleave', hideTip); g.addEventListener('blur', hideTip);
            svg.append(g);
            if (i % every === 0) svg.append(s('text', { x: L + i * band + band / 2, y: H - 6, 'text-anchor': 'middle' }, dayLabel(d.day)));
        });
        return h('div', { class: 'chart' }, svg);
    }
    // (0.6.253) Performance → By hour: the delays next to the worker's instance starts and the notifications it held or
    // answered "later", per hour of the day (the organization's time zone), all the chosen days together or one day.
    function hoursPart(L) {
        const rows = (L.hours || []), any = (x) => x.emails || x.starts || x.held || x.refused;
        if (!rows.some(any)) return h('p', { class: 'small muted', text: 'By hour: counted from 0.6.253 on.' });
        const dayRows = (L.dayHours || []).slice().reverse();
        const box = h('div', {});
        const cols = [{ name: 'Hour', get: (x) => `${x.hour}:00`, sort: (x) => x.hour }, { name: 'Emails', get: (x) => num(x.emails), sort: (x) => x.emails, cls: 'num' },
            { name: 'Over 2 min', get: (x) => (x.emails ? `${num(x.over2min)} (${pct(x.over2min / x.emails, 1)})` : '–'), sort: (x) => (x.emails ? x.over2min / x.emails : -1), cls: 'num' },
            { name: 'Over 5 min', get: (x) => (x.emails ? `${num(x.over5min)} (${pct(x.over5min / x.emails, 1)})` : '–'), sort: (x) => (x.emails ? x.over5min / x.emails : -1), cls: 'num' },
            { name: 'Worker starts', get: (x) => num(x.starts), sort: (x) => x.starts, cls: 'num' }, { name: 'Held a moment', get: (x) => num(x.held), sort: (x) => x.held, cls: 'num' },
            { name: 'Answered "later"', get: (x) => num(x.refused), sort: (x) => x.refused, cls: 'num' }];
        const tblOf = (list) => h('div', { class: 'table-wrap' }, sortable(h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', { text: c.name })))), h('tbody', {}, list.map(x => h('tr', {}, cols.map(c => cell(c, x, c.cls))))))));
        const show = (v) => { box.replaceChildren(tblOf(v === 'all' ? rows.filter(any) : ((dayRows.find(d => d.day === v) || {}).hours || []))); };
        show('all');
        return [h('h3', { text: 'By hour' }),
            h('p', { class: 'small muted', text: 'Hours in the district\'s time zone. Worker starts: a new instance of the worker (more mail, or an update) readied itself and took email. Held a moment: a notification a new instance kept waiting a few seconds for a place. Answered "later": one it couldn\'t take in 20 seconds, which Gmail\'s Pub/Sub sends again later and which slows its deliveries for every mailbox a little. Counted from 0.6.253 on.' }),
            h('label', { class: 'small' }, 'Show ', h('select', { onchange: (e) => show(e.target.value) }, [h('option', { value: 'all', text: 'All these days together' })].concat(dayRows.map(d => h('option', { value: d.day, text: dayLabel(d.day) }))))),
            box];
    }
    // (0.6.243) Health → Performance (src/dashboard/performance.js): what is working and how well, over the last 14 days.
    async function performancePage() {
        // (0.6.250) The period (7, 14 or 35 days) and the page's numbers as a JSON file (numbers only), to compare or send on.
        const asked = Number(new URLSearchParams((location.hash.split('?')[1] || '')).get('days')), days = [7, 14, 35].includes(asked) ? asked : 14;
        const d = await api(`/api/performance?days=${days}`);
        const tbl = (cols, rows) => h('div', { class: 'table-wrap' }, sortable(h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', { text: c.name })))), h('tbody', {}, rows.map(x => h('tr', {}, cols.map(c => cell(c, x, c.cls))))))));
        const daysNewest = (rows) => rows.slice().reverse();
        const L = d.latency, T = d.trouble, C = d.copies;
        const troubleN = T.kinds.reduce((a, k) => a + k.n, 0);
        const short = (w) => (w ? w.replace(/^under /, '< ').replace(/^over /, '> ') : '–');
        const reusedAll = d.reuse.reduce((a, r) => a + r.memory + r.store, 0), totalAll = d.reuse.reduce((a, r) => a + r.total, 0);
        const head = [pageHead('Performance', h('div', { class: 'head-tools' },
                h('label', { class: 'small' }, 'Days ', h('select', { onchange: (e) => go(`#/performance?days=${e.target.value}`) }, [7, 14, 35].map(n => h('option', { value: n, selected: n === days ? '' : null, text: String(n) })))),
                downloads(saveJson(`spruce-performance-${days}d-${new Date().toISOString().slice(0, 10)}.json`, () => Object.assign({ exportedAt: new Date().toISOString() }, d),
                    'Every number on this page, with the version, checks level and AI model they were taken with, and (0.6.292) the domains the threat lists matched: no address, name or email text')))),
            h('p', { class: 'sub', text: `What is working and how well, over the last ${days} days, from the service's daily counters and the emails' records. Counted from 0.6.243 on: days before the update show nothing. Only numbers: nothing about any email.` })];
        // 1. Delays
        const latCard = h('section', { class: 'card' }, h('h2', { text: 'From arrival to verdict' }),
            h('p', { class: 'sub', text: 'How long after Gmail received a new email its check finished (moved, labelled or left). Most of it is the wait for Gmail\'s notification and the lookups; over 5 minutes usually means a backlog, a slow lookup or a gap caught up later.' }),
            L.emails ? [h('dl', { class: 'kv' }, kvRow('Emails timed', num(L.emails)), kvRow('Half of them', L.median || '–'), kvRow('95 in 100', L.p95 || '–')),
                tbl([{ name: 'Time', get: (x) => x.band }, { name: 'Emails', get: (x) => num(x.n), sort: (x) => x.n, cls: 'num' }, { name: 'Share', get: (x) => pct(x.n / L.emails, 1), sort: (x) => x.n, cls: 'num' }], L.bands.filter(x => x.n)),
                h('h3', { text: 'Per day' }),
                tbl([{ name: 'Day', get: (x) => dayLabel(x.day), sort: (x) => x.day }, { name: 'Emails', get: (x) => num(x.emails), sort: (x) => x.emails, cls: 'num' }, { name: 'Half under', get: (x) => x.median || '–' }, { name: '95 in 100 under', get: (x) => x.p95 || '–' }, { name: 'Over 5 min', get: (x) => num(x.slow), sort: (x) => x.slow, cls: 'num' }], daysNewest(L.days).filter(x => x.emails)),
                hoursPart(L)]
                : h('p', { class: 'small muted', text: 'Nothing timed yet: each new email checked from now on is counted.' }));
        // 2. Trouble
        const trCard = h('section', { class: 'card' }, h('h2', { text: 'Gmail trouble and failed checks' }),
            h('p', { class: 'sub', text: 'Gmail\'s slow or busy answers (each was tried again at once) and checks that failed. A failed check is tried again later; one given up on after its last try is left in the mailbox unchecked (Activity → Errors and gaps).' }),
            h('dl', { class: 'kv' }, T.kinds.map(k => kvRow(k.words, num(k.n))), kvRow('Checks that failed (tried again)', num(T.failed)), kvRow('Emails given up on', num(T.gaveUp))),
            troubleN + T.failed + T.gaveUp ? [h('h3', { text: 'Per day' }),
                tbl([{ name: 'Day', get: (x) => dayLabel(x.day), sort: (x) => x.day }, { name: 'No answer in time', get: (x) => num(x.hang), sort: (x) => x.hang, cls: 'num' }, { name: 'Stalled', get: (x) => num(x.download), sort: (x) => x.download, cls: 'num' }, { name: 'Busy', get: (x) => num(x.busy), sort: (x) => x.busy, cls: 'num' }, { name: 'Failed', get: (x) => num(x.failed), sort: (x) => x.failed, cls: 'num' }, { name: 'Given up', get: (x) => num(x.gaveUp), sort: (x) => x.gaveUp, cls: 'num' }],
                    daysNewest(T.days).filter(x => x.hang + x.download + x.busy + x.failed + x.gaveUp))] : h('p', { class: 'small muted', text: 'None in these days.' }));
        // 3. Copies
        const tried = C.reused + C.wasted;
        const cpCard = h('section', { class: 'card' }, h('h2', { text: 'Copies of district-wide email' }),
            h('p', { class: 'sub', text: 'While an instance holds the body of an email from inside, it reads only the headers of the next emails first. Reused: a copy whose body wasn\'t downloaded again. Read for nothing: headers read for an email that then had to be downloaded whole anyway (one small extra request each).' }),
            C.on ? [h('dl', { class: 'kv' }, kvRow('Bodies kept for copies', C.kept === undefined ? '–' : num(C.kept)), kvRow('Bodies reused', num(C.reused)), kvRow('Headers read for nothing', num(C.wasted)), kvRow('Reused when tried', tried ? pct(C.reused / tried, 0) : '–')),
                h('p', { class: 'small muted', text: 'Since 0.6.252 the headers are read first only for the next 25 emails after a body is kept or a copy is found, so the headers read for nothing stay few.' })]
                : h('p', { class: 'small muted', text: 'Turned off (COPY_BODIES=off on the worker).' }));
        // 4. Threat lists
        const ls = d.lists.filter(l => l.emails);
        const lsCard = h('section', { class: 'card' }, h('h2', { text: 'Threat lists: matches and answers' }),
            h('p', { class: 'sub', text: `Emails of these days that a list or lookup matched (by its name in the email's signs or links; ${num(d.recordsRead)} records read), and how a reviewer answered them: confirmed phishing, a false alarm, or not answered yet. A list with many false alarms is worth a look in Settings.` }),
            ls.length ? tbl([{ name: 'List', get: (x) => x.name }, { name: 'Emails', get: (x) => num(x.emails), sort: (x) => x.emails, cls: 'num' }, { name: 'Phishing', get: (x) => num(x.phishing), sort: (x) => x.phishing, cls: 'num' }, { name: 'False alarms', get: (x) => num(x.falseAlarms), sort: (x) => x.falseAlarms, cls: 'num' }, { name: 'Not answered', get: (x) => num(x.unanswered), sort: (x) => x.unanswered, cls: 'num' }], ls)
            // (0.6.292) Each list's matched domains (the sender's, or a link's site), false alarms first: which entries to doubt.
            : h('p', { class: 'small muted', text: 'No list matched an email in these days.' }),
            ls.filter(l => (l.domains || []).length).map(l => h('details', { class: 'list-domains' },
                h('summary', { text: `${l.name}: the domains it matched (${num(l.domains.length + (l.domainsMore || 0))})` }),
                tbl([{ name: 'Domain', get: (x) => x.domain || '(another sign)' }, { name: 'Where', get: (x) => ({ sender: 'Sender', link: 'Link', server: 'Delivering server', other: 'Other' })[x.where] || x.where },
                    { name: 'Emails', get: (x) => num(x.emails), sort: (x) => x.emails, cls: 'num' }, { name: 'Phishing', get: (x) => num(x.phishing), sort: (x) => x.phishing, cls: 'num' },
                    { name: 'False alarms', get: (x) => num(x.falseAlarms), sort: (x) => x.falseAlarms, cls: 'num' }, { name: 'Not answered', get: (x) => num(x.unanswered), sort: (x) => x.unanswered, cls: 'num' }], l.domains),
                l.domainsMore ? h('p', { class: 'small muted', text: `And ${num(l.domainsMore)} more, with fewer false alarms and emails.` }) : null)));
        // 5. Reuse
        const ruCard = h('section', { class: 'card' }, h('h2', { text: 'Answers reused' }),
            h('p', { class: 'sub', text: 'Each lookup\'s answers kept in the instance\'s memory or in the shared store, used again instead of asking (or computing) once more. More reuse means fewer outside calls, less waiting and a lower bill.' }),
            totalAll ? [h('dl', { class: 'kv' }, kvRow('Answers in all', num(totalAll)), kvRow('Reused', pct(reusedAll / totalAll, 0))),
                tbl([{ name: 'Lookup', get: (x) => x.words }, { name: 'From memory', get: (x) => num(x.memory), sort: (x) => x.memory, cls: 'num' }, { name: 'From the store', get: (x) => num(x.store), sort: (x) => x.store, cls: 'num' }, { name: 'Fresh', get: (x) => num(x.fresh), sort: (x) => x.fresh, cls: 'num' }, { name: 'Reused', get: (x) => (x.reused == null ? '–' : pct(x.reused, 0)), sort: (x) => x.reused || 0, cls: 'num' }], d.reuse.filter(x => x.total))]
                : h('p', { class: 'small muted', text: 'Nothing counted yet.' }));
        // 6. Sender history (0.6.245)
        const H = d.history || { emails: 0, given: 0, rows: [], days: [] };
        const hiCard = h('section', { class: 'card' }, h('h2', { text: 'Sender history given to the AI' }),
            h('p', { class: 'sub', text: 'For each new email checked, whether the AI was told the sender\'s history with your organization (how long and how often it has written, and what differs this time), and why not. Counted from 0.6.245 on. The history is recorded on each email either way, for training a later model. A history is never a verdict: an account taken over writes from the same clean history.' }),
            H.emails ? [h('dl', { class: 'kv' }, kvRow('Emails counted', num(H.emails)), kvRow('History given', pct(H.given / H.emails, 0))),
                tbl([{ name: 'History', get: (x) => x.words }, { name: 'Emails', get: (x) => num(x.n), sort: (x) => x.n, cls: 'num' }, { name: 'Share', get: (x) => pct(x.n / H.emails, 1), sort: (x) => x.n, cls: 'num' }], H.rows.filter(x => x.n))]
                : h('p', { class: 'small muted', text: 'Nothing counted yet: each new email checked from now on is counted.' }));
        return [head, h('div', { class: 'grid kpis' },
            kpi('Half of new mail checked within', short(L.median), L.emails ? `${num(L.emails)} emails` : 'nothing timed yet'),
            kpi('95 in 100 within', short(L.p95), 'from Gmail\'s arrival'),
            kpi('Gmail trouble', num(troubleN), `${num(T.gaveUp)} given up`),
            kpi('Answers reused', totalAll ? pct(reusedAll / totalAll, 0) : '–', `${num(totalAll)} lookups`)),
            latCard, trCard, cpCard, lsCard, ruCard, hiCard];
    }
    async function billingPage() {
        const d = await api('/api/billing');
        const cur = d.currency && d.currency !== 'mixed' ? d.currency : 'USD';
        const fmt = (digits) => { try { return new Intl.NumberFormat(undefined, { style: 'currency', currency: cur, minimumFractionDigits: digits, maximumFractionDigits: digits }); } catch (e) { return new Intl.NumberFormat(undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits }); } };
        const money = (v, axis) => (axis && v >= 10 ? fmt(0) : fmt(2)).format(v || 0);
        const monthName = (m) => (m ? new Date(`${m}-15T12:00:00Z`).toLocaleDateString(undefined, { month: 'long', year: 'numeric' }) : '');
        const ago = (t) => { const m = Math.round((Date.now() - t) / 60000); return m < 60 ? `${m} min ago` : m < 48 * 60 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} days ago`; };
        const refresh = h('button', { class: 'btn', type: 'button', title: 'Ask Google for new figures now (at most every 10 minutes). They are read once a day on their own.' }, 'Refresh now');
        refresh.addEventListener('click', async () => {
            const bt = busyStart(); refresh.disabled = true;
            try {
                const r = await api('/api/billing/refresh', { method: 'POST', body: {} });
                if (r.demo) toast('Demo mode: the figures are made up; nothing is asked of Google.');
                else if (r.step && r.step.error) toast(`Google answered: ${r.step.error}`, { error: true });
                else if (r.step && r.step.pending) toast('Google is preparing the figures: they are read within the hour (or press Refresh now again in a minute).');
                else if (!r.step) toast('Asked less than 10 minutes ago: the figures below are the latest.');
                else toast('The figures are up to date.');
                render();
            } catch (e) { toast(`Couldn't refresh: ${e.message}`, { error: true }); } finally { refresh.disabled = false; busyEnd(bt); }
        });
        const head = [h('div', { class: 'page-head' }, h('h1', { text: 'Cloud billing' }), refresh),
            h('p', { class: 'sub', text: 'What this Google Cloud project costs, per day, per product and per resource, from Google\'s App Optimize API (in Preview: no charge for it while in Preview). Read once a day; Google\'s figures arrive within about a day. Gross cost, before discounts and credits (education credits included), so the invoice can be lower. Nothing about any email.' })];
        const problem = d.problem ? h('div', { class: 'status-hero warning', role: 'status' }, h('span', { class: 'status-icon', 'aria-hidden': 'true', text: '!' }),
            h('div', {}, h('b', { text: `Couldn't read the costs${d.problemAt ? ` (${ago(d.problemAt)})` : ''}.` }), h('div', { class: 'small', text: d.problem }))) : null;
        if (!d.totals) {
            return [head, problem, h('section', { class: 'card' }, h('h2', { text: 'No figures yet' }),
                h('p', { class: 'sub', text: d.pending ? `Google is preparing the first report (asked ${ago(d.pending.startedAt)}): it is read at the next hourly run.`
                    : 'The first report is asked for at the next hourly run (or press Refresh now). It needs deploy/install.sh from 0.6.185 on: the App Optimize API and the service account\'s roles to read costs.' }))];
        }
        const t = d.totals;
        const products = d.products.slice(0, 12);
        const pctF = (v) => (v == null ? '–' : pct(v));
        const cols = [
            { name: 'Resource', get: (r) => h('div', {}, h('code', { text: r.name, title: r.resource }), h('div', { class: 'small muted', text: r.product })) },
            { name: 'Last 30 days', get: (r) => money(r.last30), sort: (r) => r.last30, cls: 'num' },
            { name: 'CPU (avg / p95)', get: (r) => (r.usage ? `${pctF(r.usage.cpuMean)} / ${pctF(r.usage.cpuP95)}` : '–'), sort: (r) => (r.usage && r.usage.cpuMean) || 0 },
            { name: 'Memory (avg / p95)', get: (r) => (r.usage ? `${pctF(r.usage.memMean)} / ${pctF(r.usage.memP95)}` : '–'), sort: (r) => (r.usage && r.usage.memMean) || 0 }];
        const table = sortable(h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', { text: c.name })))), h('tbody', {}, d.resources.map(r => h('tr', {}, cols.map(c => cell(c, r, c.cls)))))));
        return [head, problem,
            h('div', { class: 'grid kpis' },
                kpi('Last 7 days', money(t.last7), `to ${dayLabel(t.lastDay)}`), kpi('Last 30 days', money(t.last30), `to ${dayLabel(t.lastDay)}`),
                kpi('This month so far', money(t.thisMonth), monthName(t.month)), kpi('Last month', money(t.lastMonth), monthName(t.prevMonth))),
            h('div', { class: 'kpi-strip' }, h('span', {}, 'Read ', h('b', { text: ago(d.at) })), d.currency === 'mixed' ? h('span', { text: 'More than one currency: the totals add them as they are.' }) : h('span', { text: `In ${cur}` }),
                d.pending ? h('span', { text: 'New figures are being prepared.' }) : null),
            h('section', { class: 'card' }, h('h2', { text: `Cost per day (since ${dayLabel(t.firstDay)})` }), costColumns(d.days, money)),
            h('section', { class: 'card' }, h('h2', { text: 'By product, last 30 days' }),
                products.length ? hbars(products.map(p => ({ name: p.name, value: p.cost })), (v) => money(v)) : h('p', { class: 'sub', text: 'No cost in the last 30 days.' }),
                h('p', { class: 'small muted', text: '"Other": costs App Optimize doesn\'t name a product for (Pub/Sub, Cloud Scheduler and a few others), counted in the total.' })),
            h('section', { class: 'card' }, h('h2', { text: 'By resource' }),
                h('p', { class: 'sub', text: 'Each resource\'s cost, and for Cloud Run its CPU and memory use over the last week (average and 95th percentile) against what it is given: well under its limits most of the time means it could be given less.' }),
                h('div', { class: 'table-wrap' }, table))];
    }

    // --- Settings → Weekly summary: the weekly summary email (off by default) ----------------------------
    function digestCard(d) {
        const g = d.digest || { enabled: false };
        const preview = h('pre', { class: 'digest-preview', hidden: true });
        const toggle = h('input', { type: 'checkbox', role: 'switch', checked: !!g.enabled, 'aria-label': 'Send the weekly summary email' });
        toggle.addEventListener('change', async () => {
            acting++; const bt = busyStart();
            try { await api('/api/digest', { method: 'POST', body: { enabled: toggle.checked } }); toast(toggle.checked ? 'The weekly summary is on.' : 'The weekly summary is off.'); render(); }
            catch (e) { toggle.checked = !toggle.checked; toast(`Couldn't change it: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
        });
        // (0.6.265) The button says it is working (a week of mail takes a moment), and a failure stays on the card.
        const problem = h('div', { class: 'alert critical', role: 'alert', hidden: true });
        const show = async (e) => {
            const b = e.currentTarget; b.disabled = true; b.textContent = 'Making the preview…'; problem.hidden = true;
            try { const { preview: p } = await api('/api/digest/preview'); preview.textContent = `Subject: ${p.subject}\n\n${p.text}`; preview.hidden = false; preview.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
            catch (err) { preview.hidden = true; problem.textContent = `Couldn't make the preview: ${err.message}`; problem.hidden = false; }
            finally { b.disabled = false; b.textContent = 'Preview'; }
        };
        const facts = [g.updatedBy ? `Turned ${g.enabled ? 'on' : 'off'} by ${g.updatedBy}, ${when(g.updatedAt)}.` : 'Off: nobody has turned it on.', g.lastSentAt ? `Last sent ${when(g.lastSentAt)}.` : ''].filter(Boolean).join(' ');
        return h('section', { class: 'card spaced' }, h('h2', { text: 'Weekly summary email' }),
            h('div', { class: 'sub', text: `Every Monday from 7 AM (${d.timeZone || 'UTC'}), a summary of the week goes into the Inbox of each dashboard admin (ADMIN_EMAILS, and the members of ADMIN_GROUP): what was checked and moved, false alarms, what waits for you, the largest campaigns.` }),
            h('label', { class: 'switch' }, toggle, h('span', { text: 'Send the weekly summary' })),
            h('div', { class: 'small muted', text: facts }),
            h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: show }, 'Preview'),
                MEMORY ? null : h('button', { class: 'btn', type: 'button', onclick: postButton('/api/digest/send', () => ({}), (o) => (o.demo ? 'Demo mode: nothing sent.' : `Put in ${num(o.sent)} admin Inbox${o.sent === 1 ? '' : 'es'}${o.failed && o.failed.length ? `; ${o.failed.length} couldn't be reached` : ''}.`),
                    'Put this week\'s summary in every dashboard admin\'s Inbox now?') }, 'Send one now')),
            problem, preview);
    }

    // --- Settings → Update: the approved versions (from the release repository), their changes, the button, and
    // (0.6.9) the two repositories this installation downloads from ----
    // The button needs the agreement, the project ID and the admin's own email address; it asks the
    // spruce-update job to rebuild and redeploy both services (src/update.js, deploy/cloud-update.sh).
    // (0.6.31) An update under way is followed wherever the admin is: the loading bar and, in the bottom corner, what is
    // happening, the whole time Cloud Build builds and deploys it; asked every UPDATE_POLL_MS (an error while the new
    // version takes over is tried again). When it is done the dashboard reloads by itself (its pages come from the new
    // version); when it failed or stalled, the Update page says why.
    const UPDATE_POLL_MS = Number(window.SPRUCE_UPDATE_POLL_MS) || 15000;
    let updateWatch = null;
    function followUpdate(d) {
        const st = d && d.progress;
        const running = !!(st && ['requested', 'building'].includes(st.phase) && d.running);
        if (running) {
            const label = `Updating to ${st.version}: ${st.phase === 'requested' ? 'Cloud Build is starting' : 'Cloud Build is building and deploying it'} (about 10 minutes). The dashboard reloads by itself when it is done.`;
            if (!updateWatch) {
                updateWatch = { version: st.version, from: d.installed && d.installed.version, ticket: busyStart(label), label };
                updateWatch.timer = setInterval(async () => {
                    if (document.hidden) return;
                    try {
                        followUpdate(await api('/api/update'));
                        if (updateWatch && /^#\/?update/.test(currentHash()) && !inUse()) render({ quiet: true });   // its status box, starting → building
                    } catch (e) { /* the new version is taking over: asked again */ }
                }, UPDATE_POLL_MS);
            } else if (updateWatch.label !== label) { busyEnd(updateWatch.ticket); updateWatch.ticket = busyStart(label); updateWatch.label = label; }
            return;
        }
        if (!updateWatch) return;
        const w = updateWatch;
        updateWatch = null;
        clearInterval(w.timer); busyEnd(w.ticket);
        const installed = d && d.installed && d.installed.version;
        if ((st && st.phase === 'done') || (installed && installed !== w.from)) {
            toast(`Updated to ${installed || w.version}: reloading the dashboard…`);
            setTimeout(() => location.reload(), 1500);
        } else {
            toast(`The update to ${w.version} didn't finish: Settings → Update says why.`);
            if (/^#\/?update/.test(currentHash())) render({ quiet: true });
        }
    }
    async function updatePage(q) {
        const demoManual = !!(q && q.get && q.get('manual'));
        const d = await api(`/api/update${demoManual ? '?manual=1' : ''}`);
        followUpdate(d);
        const n = d.newest;
        const out = [h('h1', { text: 'Update' }), h('p', { class: 'sub', text: 'The approved versions, from your release repository (Repositories, below), and what changed in them. A version that changes only the service is installed from here; one that changes the installation itself (permissions, jobs, settings) from Cloud Shell, with bash deploy/update.sh. Each version names its AI model: the update downloads that model from TinyPhishLLM, the model\'s own repository, and uses it only if every file matches.' })];
        // The AI model: each version pins one commit of TinyPhishLLM (its own public repository), which the
        // image build downloads and checks (SHA-256).
        // The repositories are links (a new tab): the model's to TinyPhishLLM (its commit to that commit), the
        // approved versions' to spruce-google-service_main. Only GitHub addresses of the expected shape are linked.
        const ghLink = (url, text) => (/^https:\/\/(github\.com|gitlab\.[\w.-]+)\/[\w.\/-]+?(\/(-\/)?commit\/[0-9a-f]{40})?$/.test(String(url || ''))
            ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', text }) : text);
        const modelText = (v) => {
            if (!v || !v.model) return 'unknown';
            const s = v.modelSource;
            if (!s) return `phish-tiny ${v.model}`;
            return [ghLink(s.repository, `phish-tiny ${v.model}, from ${s.repository.replace(/^https:\/\/github\.com\//, '')}`),
                ' (commit ', ghLink(`${s.repository}/commit/${s.commit}`, s.commit.slice(0, 7)), ')'];
        };
        const kvNode = (k, v) => [h('dt', { text: k }), h('dd', {}, v)];
        out.push(h('section', { class: 'card' }, h('dl', { class: 'kv' },
            kvRow('Installed', d.installed.version),
            kvNode('Its AI model', modelText(d.installed)),
            kvRow('Installation level', `${d.installed.installLevel}${d.installed.levelFrom === 'cloud-run' ? ' (read from Cloud Run)' : ''}: what deploy/install.sh last set up. A version with a higher level is installed from Cloud Shell.`),
            kvRow('Newest approved', n ? `${n.version}${n.date ? `, approved ${when(Date.parse(n.date))}` : ''}` : 'unknown'),
            kvNode('Its AI model', n ? modelText(n) : '–'),
            kvNode('From', n && n.repo ? ghLink(n.repo, n.repo) : '–'),
            kvNode('Last checked', checkAgain(d, demoManual)))));
        const st = d.progress;
        if (st && st.phase) {
            const at = st.at ? when(st.at) : '';
            const box = { requested: ['warning', '⏳', `An update to ${st.version} was asked for by ${st.by}, ${at}.`, 'Cloud Build starts within a minute; building and deploying takes about 10 minutes. This page shows the new version when it is done (reload it if it doesn\'t).'],
                building: ['warning', '⏳', `Updating to ${st.version} (asked for by ${st.by}, ${at}).`, 'Building and deploying takes about 10 minutes. Mail keeps being checked meanwhile.'],
                done: ['good', '✅', `Updated from ${st.from} to ${st.version}, ${at} (asked for by ${st.by}).`, ''],
                failed: ['critical', '⛔', `The update to ${st.version} failed, ${at}.`, `${st.message || ''}. Cloud Build's history (tag spruce-update) has the log.`],
                stalled: ['critical', '⛔', `The update to ${st.version} asked for ${at} didn't finish.`, 'Cloud Build\'s history (tag spruce-update) says why. Nothing changed unless a deploy stopped half-way (then bash deploy/rollback.sh goes back).'] }[
                ['requested', 'building'].includes(st.phase) && !d.running ? 'stalled' : st.phase];
            if (box) out.push(h('div', { class: `alert ${box[0]}`, role: 'status' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: box[1] }),
                h('div', { class: 'grow' }, h('b', { text: box[2] }), box[3] ? ` ${box[3]}` : '')));
        }
        // A manual install waiting (0.5.24): what and why, the steps, and the form shown with the button off.
        const m = d.manualInstall;
        if (m) {
            const link = (text, href) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', text });
            out.push(h('section', { class: 'card spaced manual-install', role: 'alert' },
                h('div', { class: 'manual-head' }, alertIcon('Manual install required'), h('h2', { text: `Manual install required: ${m.version}` })),
                h('p', { text: `${m.version} changes the installation itself (new permissions, jobs or settings): it needs installation level ${m.needs}, and this installation is at level ${m.installedLevel}. The dashboard can't make those changes, so it can't install it.` }),
                h('p', {}, h('b', { text: 'Until it is installed from Cloud Shell, no update is installed from this page: ' }), `not ${m.version}, and not any version after it. The Update button stays off, and the service keeps running ${d.installed.version} meanwhile.`),
                h('ol', { class: 'steps' },
                    h('li', {}, 'Open ', link('Cloud Shell', 'https://shell.cloud.google.com/?show=terminal'), ', signed in as a project owner.'),
                    h('li', {}, 'Go to the folder you installed or last upgraded from (the one with deploy/settings.env).'),
                    h('li', {}, 'Run ', h('code', { text: m.command }), ' ', copyButton(m.command, 'command', 'Copy'), '. It downloads the newest approved version, shows what changes and asks before changing anything, then runs deploy/install.sh.'),
                    h('li', {}, 'When it is done, this page installs updates again (within 10 minutes, or at once with Check again).')),
                h('div', { class: 'small muted', text: `${m.since ? `Waiting since ${when(m.since)}. ` : ''}The admins were sent an alert. Read what's new below first: the entry for ${m.version} says what it sets up.` })));
            out.push(updateForm(d, { locked: true }));
        } else if (d.canUpdate) out.push(updateForm(d));
        else if (d.why) out.push(h('div', { class: `alert ${n && !d.newer.length ? 'good' : 'warning'}` }, h('div', { text: d.why })));
        if (d.demo) out.push(h('div', { class: 'small muted' }, 'Demo mode: ', demoManual ? h('a', { href: '#/update', text: 'show the made-up version that installs from here' }) : h('a', { href: '#/update?manual=1', text: 'show a made-up version that needs a manual install' }), '.'));
        if (d.repos) out.push(reposCard(d));
        if (d.releaseToken) out.push(releaseTokenCard(d));
        const entry = (c) => h('article', { class: 'release' }, h('h3', { text: `${c.version}: ${c.title}` }), markdown(c.body));
        out.push(h('section', { class: 'card spaced' }, h('h2', { text: d.newer.length ? `What's new since ${d.installed.version}` : 'What\'s new' }),
            d.newer.length ? d.newer.map(entry) : h('div', { class: 'empty', text: n ? 'Nothing newer than the version installed.' : 'The approved versions couldn\'t be read.' }),
            d.changelog.length ? h('details', { class: 'changelog' }, h('summary', { text: `The whole changelog (the last ${d.changelog.length} versions)` }), d.changelog.map(entry)) : null));
        return out;
    }
    // When GitHub was last asked, and Check again (0.5.38): GitHub asked now. The service allows it once a minute
    // for the whole dashboard (and 10 times an hour per admin); the button counts down until then.
    function checkAgain(d, demoManual) {
        const kept = Math.round((d.keptMs || 600000) / 60000);
        const text = h('span', { text: d.checkedAt ? `GitHub was asked ${when(d.checkedAt)}. The answer is kept ${kept} minutes, then asked again by itself. ` : 'GitHub couldn\'t be asked. ' });
        const btn = h('button', { class: 'btn small-btn', type: 'button' }, 'Check again');
        let until = Number(d.nextCheckAt) || 0, timer = null;
        const tick = () => {
            if (!document.body.contains(btn) && timer) { clearInterval(timer); timer = null; return; }
            const left = Math.ceil((until - Date.now()) / 1000);
            btn.disabled = left > 0 || acting > 0;
            btn.textContent = left > 0 ? `Check again (in ${left} s)` : 'Check again';
            if (left <= 0 && timer) { clearInterval(timer); timer = null; }
        };
        const start = () => { tick(); if (!timer && until > Date.now()) timer = setInterval(tick, 1000); };
        btn.addEventListener('click', async () => {
            btn.disabled = true; acting++; const bt = busyStart();
            try {
                const o = await api('/api/update/check', { method: 'POST', body: { manual: demoManual || undefined } });
                toast(o.newest ? `Asked GitHub just now: the newest approved version is ${o.newest.version}.` : `Asked GitHub just now: ${o.why || 'no answer'}`);
                render();
            } catch (e) {
                // A press too soon: the service's refusal says in how many seconds; the button counts down to it.
                const m = /in (\d+) seconds/.exec(e.message);
                if (m) until = Date.now() + Number(m[1]) * 1000;
                toast(e.message);
            } finally { acting--; busyEnd(bt); start(); }
        });
        start();
        return h('span', { class: 'check-again' }, text, btn);
    }
    // locked: a manual install is waiting (0.5.24): the form is shown, everything in it off, saying why.
    // (0.6.9) Settings → Update → Repositories: where this installation downloads from, each with Change. A change
    // needs the project ID, a ticked box and the admin's own address, is noted in Activity and emailed as an alert:
    // whoever controls the release repository decides what code an update installs. No default: the maintainer's are
    // shown only as examples.
    const REPOS = [
        { key: 'releasesRepo', env: 'RELEASES_REPO', label: 'Release repository', what: 'The approved versions: what this page offers, and what an update installs',
          example: 'https://github.com/thecodewarrior2/spruce-google-service_main' },
        { key: 'modelRepo', env: 'MODEL_REPO', label: 'Model repository', what: 'The AI model\'s files (each version pins their commit and SHA-256: only those exact files are used)',
          example: 'https://github.com/thecodewarrior2/tinyphishllm' }];
    function reposCard(d) {
        let open = null;
        const body = h('dl', { class: 'kv' });
        const draw = () => {
            body.textContent = '';
            for (const r of REPOS) {
                const p = d.repos[r.key] || {};
                const v = String(p.value || '').trim();
                const src = p.changed ? `Changed here by ${p.changed.by}, ${when(p.changed.at)}. settings.env (${r.env}) says ${String(p.env || '').trim() || 'nothing'}.`
                    : v ? `From settings.env (${r.env}).` : `Not set: nothing in settings.env (${r.env}) or here.`;
                const change = h('button', { class: 'btn small', type: 'button', text: v ? 'Change' : 'Set', onclick: () => { open = open === r.key ? null : r.key; draw(); } });
                body.append(h('dt', { text: r.label }), h('dd', {}, h('div', {}, v ? h('code', { class: 'mid', text: v }) : h('b', { text: 'Not set' }), ' ', change),
                    h('div', { class: 'small muted', text: `${r.what}. ${src}` }), open === r.key ? repoForm(d, r, v, () => { open = null; draw(); }) : null));
            }
            pageBusy = () => !!open || tokenBusy();
        };
        draw();
        return h('section', { class: 'card spaced' }, h('h2', { text: 'Repositories' }),
            h('p', { class: 'sub', text: 'Where this installation downloads from. Neither has a default: use your own copies (a fork of the maintainer\'s, say), public so installations download without a password. A change applies at once, everywhere; deploy/settings.env keeps its own value for the next install from Cloud Shell.' }),
            body);
    }
    // (0.6.247) Settings → Update → Release repository token: a read-only GitHub token for a PRIVATE release repository.
    // Write-only: the page shows whether one is saved, who saved it and when, its kind, when it expires and whether
    // GitHub accepts it; never the token. Replacing it tests it with GitHub first and destroys the old one; replacing or
    // removing it is emailed to the admins, and so are its expiry (14 and 3 days before) and GitHub refusing it.
    let tokenBusy = () => false;   // (the token form being filled in: live updates wait)
    function releaseTokenCard(d) {
        const t = d.releaseToken || {}, hl = t.health;
        const day = (ms) => new Date(ms).toISOString().slice(0, 10);
        const left = t.expiresAt ? Math.ceil((t.expiresAt - Date.now()) / 86400000) : null;
        const expires = !t.saved ? null : !t.expiresAt ? 'No expiry date known (GitHub gave none, or it hasn\'t been asked yet).'
            : left <= 0 ? `Expired on ${day(t.expiresAt)}.` : `${day(t.expiresAt)}, in ${left} day${left === 1 ? '' : 's'}. The admins are emailed 14 and 3 days before.`;
        const github = !t.saved ? null : t.offline ? 'Demo mode: GitHub isn\'t asked.' : hl && !hl.ok ? `Refused ${when(hl.at)}: ${hl.error}` : hl ? `Accepted: last answer ${when(hl.at)}.` : 'Not asked yet.';
        const bad = t.saved && ((hl && !hl.ok) || (left !== null && left <= 3));
        const repo = String((d.repos && d.repos.releasesRepo && d.repos.releasesRepo.value) || '').trim();
        const github_repo = /^(https:\/\/github\.com\/)?[\w.-]+\/[\w.-]+\/?$/.test(repo) || /^https:\/\/github\.com\//.test(repo);
        const tokenInput = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'github_pat_…', 'aria-label': 'GitHub token', 'data-lpignore': 'true', 'data-1p-ignore': 'true' });
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const save = h('button', { class: 'btn primary', type: 'button', disabled: true }, t.saved ? 'Test and replace the token' : 'Test and save the token');
        const ready = () => { save.disabled = !tokenInput.value.trim() || !project.value.trim(); };
        tokenInput.addEventListener('input', ready); project.addEventListener('input', ready);
        save.addEventListener('click', async () => {
            err.textContent = ''; save.disabled = true; acting++; const bt = busyStart('Testing the token with GitHub…');
            const token = tokenInput.value;
            tokenInput.value = '';                                  // (not left in the page)
            try {
                const out = await api('/api/update/token/save', { method: 'POST', body: { token, projectId: project.value } });
                toast(`${out.tested ? 'GitHub accepted the token for the release repository. ' : ''}It is saved in Secret Manager; the old one was destroyed. The admins are emailed about the change.`);
                render();
            } catch (e) { err.textContent = e.message; ready(); }
            finally { acting--; busyEnd(bt); }
        });
        tokenBusy = () => !!tokenInput.value || !!project.value;
        if (!d.repos) pageBusy = tokenBusy;
        return h('section', { class: 'card spaced release-token' }, h('h2', { text: 'Release repository token' }),
            h('p', { class: 'sub', text: 'Only for a private GitHub release repository: a read-only token lets this page, the update job and bash deploy/update.sh read it. A public repository needs none. The token is kept in Secret Manager (spruce-releases-token) and sent to GitHub only; it is never shown here again, kept in the dashboard\'s records, put in a settings backup or written to the logs.' }),
            bad ? h('div', { class: 'alert critical', role: 'alert' }, alertIcon('Alert'), h('div', { class: 'grow' }, h('b', { text: 'The release repository token needs replacing. ' }), hl && !hl.ok ? github : expires)) : null,
            h('dl', { class: 'kv' },
                kvRow('Token', t.saved ? `Saved by ${t.saved.by}, ${when(t.saved.at)}${t.kind ? ` (${t.kind})` : ''}.` : !t.available ? 'Can\'t be saved here yet: install this version from Cloud Shell once (bash deploy/update.sh); it sets up Secret Manager for it.' : t.removed ? `None saved (removed by ${t.removed.by}, ${when(t.removed.at)}).` : 'None saved.'),
                t.saved ? kvRow('Expires', expires) : null,
                t.saved ? kvRow('GitHub', github) : null,
                t.saved && t.kind === 'classic' ? kvRow('Kind', 'A classic token reads every repository its owner can: a fine-grained one, for the release repository alone, is safer.') : null),
            t.available ? h('div', { class: 'spaced-top' }, h('h3', { text: t.saved ? 'Replace the token' : 'Add a token' }),
                !github_repo && repo ? h('div', { class: 'alert warning', role: 'note' }, h('div', { text: 'The release repository isn\'t on GitHub: a token is only used with a GitHub repository.' })) : null,
                h('div', { class: 'small muted', text: 'Make it on GitHub: Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token. Repository access: Only select repositories, the release repository alone. Permissions: Contents, Read-only. Give it an expiry date. It is tested with GitHub first (the release repository\'s newest commit); only a token that works is saved.' }),
                h('div', { class: 'policy-form sb-form' },
                    h('label', { class: 'project' }, h('span', { text: 'Token' }), tokenInput),
                    h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project),
                    d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}; any well-formed token (github_pat_ and 20 or more letters, say) is accepted, and nothing is sent anywhere.` }) : null,
                    h('div', { class: 'actions' }, save), err),
                t.saved ? h('div', { class: 'spaced-top' }, h('h3', { text: 'Remove the token' }),
                    h('div', { class: 'small muted', text: 'Destroys every copy in Secret Manager. A private release repository can\'t be read until a token is saved again; a public one needs none.' }),
                    confirmForm('Remove the token', '/api/update/token/remove', () => ({}), () => 'The token was removed: every copy destroyed. The admins are emailed about the change.')) : null) : null);
    }
    function repoForm(d, r, current, close) {
        const input = h('input', { type: 'url', value: current, placeholder: r.example, spellcheck: 'false', autocapitalize: 'off', 'aria-label': r.label, class: 'wide-input' });
        const agree = h('input', { type: 'checkbox' });
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'Google Cloud project ID', 'aria-label': 'Google Cloud project ID' });
        const email = h('input', { type: 'email', autocomplete: 'off', placeholder: 'Your admin address', 'aria-label': 'Your admin address' });
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const save = h('button', { class: 'btn primary', type: 'button', text: 'Save', onclick: async () => {
            err.textContent = ''; save.disabled = true; acting++; const bt = busyStart('Saving the repository…');
            try { await api('/api/policy', { method: 'POST', body: { key: r.key, value: input.value.trim(), projectId: project.value, adminEmail: email.value, agree: agree.checked } }); toast(`${r.label} saved. The admins are alerted, and Activity notes it.`); close(); render(); }
            catch (e) { err.textContent = e.message; save.disabled = false; }
            finally { acting--; busyEnd(bt); }
        } });
        return h('div', { class: 'repo-form' },
            input,
            h('div', { class: 'small muted', text: `A GitHub address (https://github.com/OWNER/REPO) or a GitLab one (https://gitlab.com/GROUP/REPO)${r.key === 'modelRepo' ? ', or an https address under which COMMIT/FILE downloads each file' : ''}. The maintainer's, as an example: ${r.example}. Empty: not set.` }),
            h('label', { class: 'choice' }, agree, h('span', { text: r.key === 'releasesRepo'
                ? 'I understand: whoever controls this repository decides what code an update installs in our project, and that code reads and moves mail. It is ours, or one we trust.'
                : 'I understand: the AI model is downloaded from here at the next build (only the files each version pins, checked by SHA-256). It is ours, or one we trust.' })),
            h('div', { class: 'inline-fields' }, project, email),
            err,
            h('div', { class: 'actions' }, save, h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: close })));
    }
    function updateForm(d, { locked = false } = {}) {
        const to = d.newest.version;
        const agree = h('input', { type: 'checkbox' });
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const email = h('input', { type: 'email', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'you@your-domain', 'aria-label': 'Your email address' });
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const go = h('button', { class: 'btn primary', type: 'button' }, `Update to ${to}`);
        const ready = () => { go.disabled = locked || !(agree.checked && project.value.trim() && email.value.trim()); };
        for (const el of [agree, project, email]) { el.addEventListener('input', ready); el.addEventListener('change', ready); }
        if (locked) { for (const el of [agree, project, email]) el.disabled = true; go.textContent = `Update to ${to}: manual install required`; go.title = 'Install it from Cloud Shell first (above).'; }
        ready();
        pageBusy = () => !locked && (agree.checked || !!project.value || !!email.value);
        go.addEventListener('click', async () => {
            err.textContent = ''; go.disabled = true; acting++; const bt = busyStart();
            try {
                const o = await api('/api/update', { method: 'POST', body: { agree: agree.checked, projectId: project.value, email: email.value, version: to } });
                toast(o.started && o.started.demo ? 'Demo mode: nothing was updated.' : `Update to ${to} started: about 10 minutes.`);
                pageBusy = () => false; render();
            } catch (e) { err.textContent = e.message; ready(); }
            finally { acting--; busyEnd(bt); }
        });
        return h('section', { class: `card spaced${locked ? ' locked' : ''}`, 'aria-disabled': locked ? 'true' : null }, h('h2', { text: `Update to ${to}` }),
            locked ? h('div', { class: 'alert warning' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '🔒' }), h('div', { class: 'grow', text: `Off until ${to} is installed from Cloud Shell (Manual install required, above).` })) : null,
            h('div', { class: 'policy-form update-form' },
                h('label', { class: 'choice' }, agree, h('span', { text: `I agree: both services are rebuilt from ${to} and redeployed, with their settings as they are. Mail keeps being checked meanwhile (about 10 minutes). In Cloud Shell, bash deploy/rollback.sh goes back to the version before.` })),
                h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project),
                h('label', { class: 'project' }, h('span', { text: 'Your email address (the one you are signed in with), to confirm' }), email),
                d.demo ? h('div', { class: 'small muted', text: 'Demo mode: the project ID is demo-project, and you are signed in as demo-admin@example.org.' }) : null,
                h('div', { class: 'actions' }, go), err));
    }
    // A changelog entry's Markdown, as page elements (text only, never HTML): paragraphs, lists (nested by
    // indentation), tables, code blocks, **bold** and `code`.
    // (0.5.46) Links too: a web address opens in a new tab; a link to one of the docs the Help tab shows opens it
    // there; any other is its text.
    const HELP_FILES = { 'README.md': 'help', 'HOW-IT-WORKS.md': 'help', 'DASHBOARD.md': 'helpdashboard', 'QUICKSTART.md': 'helpquickstart', 'FEATURES.md': 'helpfeatures', 'HOW-IT-DECIDES.md': 'helpdecides', 'SIGNALS.md': 'helpsignals', 'ALERTS.md': 'helpalerts', 'PRIVACY.md': 'helpprivacy', 'WORKSPACE.md': 'helpworkspace', 'INSTALL.md': 'helpinstall', 'DEPLOY.md': 'helpsettings', 'COSTS.md': 'helpcosts', 'ARCHITECTURE.md': 'helparchitecture',
        // (0.6.272)
        'SCALING.md': 'helpscaling', 'RETRAINING.md': 'helpretraining', 'CHANGELOG.md': 'helpchangelog', 'MODEL_CARD.md': 'helpmodel' };
    function mdLink(label, href) {
        if (/^https:\/\/[^\s]+$/i.test(href)) return h('a', { href, target: '_blank', rel: 'noopener noreferrer', text: label });
        const file = (/([A-Z][A-Z_-]*\.md)(#.*)?$/.exec(href) || [])[1];
        if (file && HELP_FILES[file]) return h('a', { href: `#/${HELP_FILES[file]}`, text: label });
        return document.createTextNode(label);
    }
    // One line's **bold**, `code` and [links](…), as elements; the rest stays text.
    function inlineMd(text) {
        const out = [], re = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)\s]+\))/g;
        let last = 0, m;
        while ((m = re.exec(text))) {
            if (m.index > last) out.push(text.slice(last, m.index));
            if (m[0].startsWith('[')) { const lm = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(m[0]); out.push(mdLink(lm[1], lm[2])); }
            else out.push(m[0].startsWith('**') ? h('b', { text: m[0].slice(2, -2) }) : h('code', { text: m[0].slice(1, -1) }));
            last = re.lastIndex;
        }
        if (last < text.length) out.push(text.slice(last));
        return out;
    }
    // A paragraph's or list item's wrapped lines joined first (0.5.46: **bold** and links can wrap in the docs).
    function joinWrapped(text) {
        const out = [];
        let code = false;
        const block = (l) => /^\s*(```|\||#{1,4}\s|- |\d+\. )/.test(l);
        for (const line of String(text || '').split('\n')) {
            if (/^\s*```/.test(line)) { code = !code; out.push(line); continue; }
            const prev = out.length ? out[out.length - 1] : '';
            if (!code && line.trim() && prev.trim() && !block(line) && !/^\s*(```|\|)/.test(prev) && !/^#{1,4}\s/.test(prev.trim())) { out[out.length - 1] = `${prev} ${line.trim()}`; continue; }
            out.push(line);
        }
        return out;
    }
    // (0.6.271) A heading's anchor, for Help's search to open the page at it: the same as the service's
    // (src/help-search.js headingSlug and plain; test/help-search-0.6.271.test.js checks they agree).
    // BEGIN heading-slug
    function mdPlain(text) {
        return String(text)
            .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
            .replace(/`([^`]*)`/g, '$1')
            .replace(/\*\*|__/g, '')
            .replace(/(^|[\s(])[*_]([^*_\s][^*_]*?)[*_](?=[\s).,;:!?]|$)/g, '$1$2')
            .replace(/<[^>]+>/g, '')
            .replace(/^\s*(?:[-*]|\d+\.)\s+/, '')
            .replace(/\s*\|\s*/g, ' · ').replace(/^ · | · $/g, '')
            .replace(/\s+/g, ' ').trim();
    }
    function headingSlug(text) {
        return mdPlain(text).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'section';
    }
    // END heading-slug
    function markdown(text) {
        const root = h('div', { class: 'md' }), lines = joinWrapped(text), slugs = new Map();
        let stack = [], para = null, i = 0;
        const lastLi = () => (stack.length ? stack[stack.length - 1].last : null);
        while (i < lines.length) {
            const line = lines[i], indent = /^ */.exec(line)[0].length;
            if (!line.trim()) { para = null; i++; continue; }
            if (/^\s*```/.test(line)) {
                const code = []; i++;
                while (i < lines.length && !/^\s*```/.test(lines[i])) code.push(lines[i++]);
                i++; ((indent && lastLi()) || root).append(h('pre', { text: code.join('\n') })); para = null; continue;
            }
            if (/^\s*\|/.test(line)) {
                const rows = [];
                while (i < lines.length && /^\s*\|/.test(lines[i])) rows.push(lines[i++]);
                const cells = (l) => l.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim());
                const body = rows.filter(r => !/^\s*\|[\s:|-]+\|\s*$/.test(r)).map(cells);
                const t = h('table', { class: 'md-table' }, h('thead', {}, h('tr', {}, (body[0] || []).map(c => h('th', {}, inlineMd(c))))),
                    h('tbody', {}, body.slice(1).map(r => h('tr', {}, r.map(c => h('td', {}, inlineMd(c)))))));
                ((indent && lastLi()) || root).append(h('div', { class: 'table-wrap' }, t)); para = null; continue;
            }
            // (0.5.46) headings: #… → h2 to h5 (the page's own h1 is the title)
            const hd = /^(#{1,4})\s+(.*)$/.exec(line);
            if (hd && !indent) {
                const base = headingSlug(hd[2]), n = (slugs.get(base) || 0) + 1;
                slugs.set(base, n);
                stack = []; para = null; root.append(h(`h${Math.min(5, hd[1].length + 1)}`, { class: 'md-h', id: `h-${n > 1 ? `${base}-${n}` : base}`, tabindex: '-1' }, inlineMd(hd[2]))); i++; continue;
            }
            const li = /^( *)(- |\d+\. )(.*)$/.exec(line);
            if (li) {
                const ordered = li[2] !== '- ';
                while (stack.length && stack[stack.length - 1].indent > indent) stack.pop();
                let top = stack[stack.length - 1];
                if (top && top.indent === indent && top.ordered !== ordered) { stack.pop(); top = stack[stack.length - 1]; }
                if (!top || top.indent < indent) { const ul = h(ordered ? 'ol' : 'ul'); ((top && top.last) || root).append(ul); top = { indent, ul, last: null, ordered }; stack.push(top); }
                top.last = h('li', {}, inlineMd(li[3])); top.ul.append(top.last); para = null; i++; continue;
            }
            if (indent && lastLi()) { lastLi().append(' ', ...inlineMd(line.trim())); i++; continue; }
            stack = [];
            if (!para) { para = h('p'); root.append(para); para.append(...inlineMd(line.trim())); } else para.append(' ', ...inlineMd(line.trim()));
            i++;
        }
        return root;
    }

    // --- Settings → Policy and Settings → Sender lists: the policy, changed here with the project ID ---------------
    // POLICY_ROWS (the mode, the AI lines and switches, the label, re-checking, the brake, the time zone, how long
    // records are kept) and ALLOW_ROWS (the allowlists). Each Change opens a form under its row; it
    // needs the project ID, and switching to enforce mode the agreement too. Live updates wait while a form
    // is open. deploy/install.sh asks which to keep when settings.env says otherwise (deploy/dashboard-policy.sh).
    // (0.6.112) A Policy row's current value as a chip: { text, state: 'on' | 'off' | 'partial' | 'value' }, or null.
    function pillOf(key, v) {
        const hours = (n) => (n % 24 ? `${num(n)} hours` : `${num(n / 24)} day${n === 24 ? '' : 's'}`);
        if (typeof v === 'boolean') return { text: v ? 'On' : 'Off', state: v ? 'on' : 'off' };
        // (0.6.117) A list (Trusted senders' domains and addresses, link sites): how many, never the entries themselves (0.6.112
        // wrote them all, joined, in one chip that ran over the list).
        if (Array.isArray(v)) return v.length ? { text: `${num(v.length)} entr${v.length === 1 ? 'y' : 'ies'}`, state: 'value' } : { text: 'None', state: 'off' };
        switch (key) {
            case 'mode': return v === 'enforce' ? { text: 'Enforce', state: 'on' } : { text: 'Monitor', state: 'partial' };
            case 'followLinks': return v === 'all' ? { text: 'All links', state: 'on' } : v === 'short' ? { text: 'Short links', state: 'partial' } : { text: 'Off', state: 'off' };
            case 'senderStanding': return v === 'on' ? { text: 'On', state: 'on' } : v === 'off' ? { text: 'Off', state: 'off' } : { text: 'Show only', state: 'partial' };
            case 'adultPictures': return v === 'on' ? { text: 'On', state: 'on' } : { text: 'Off', state: 'off' };
            case 'pictureChecks': return v === 'full' ? { text: 'Full', state: 'on' } : { text: 'Quick', state: 'partial' };
            case 'nearCopyAnswers': return v === 'off' ? { text: 'Off', state: 'off' } : v === 'not-safe' ? { text: 'Phishing and Spam', state: 'partial' } : { text: 'All answers', state: 'on' };
            case 'recheckAfterUpdateHours': return Number(v) ? { text: hours(Number(v)), state: 'on' } : { text: 'Off', state: 'off' };
            case 'aiThreshold': case 'aiSuspicious': return typeof v === 'number' ? { text: pct(v), state: 'value' } : null;
            case 'brakePerHour': return Number(v) === -1 ? { text: 'Off', state: 'partial' } : { text: Number(v) ? `${num(Number(v))} an hour` : 'Automatic', state: 'on' };   // (0.6.222) off only by an admin's choice
            case 'retentionDays': case 'answersLogDays': return Number(v) ? { text: `${num(Number(v))} days`, state: 'value' } : null;
            case 'timeZone': return v ? { text: String(v).replace(/_/g, ' '), state: 'value' } : null;
            // Anything else: a short value only (a chip is a glance, not the setting itself).
            default: return v == null || v === '' || typeof v === 'object' || String(v).length > 24 ? null : { text: String(v), state: 'value' };
        }
    }
    const POLICY_ROWS = [
        { key: 'mode', label: 'Mode', show: (v) => (v === 'enforce' ? 'Enforce: emails the policy flags are moved to Spam' : 'Monitor: emails are checked and recorded, nothing is moved') },
        { key: 'aiThreshold', label: 'AI move level', show: (v, d) => (d.aiMovesInside ? `${pct(v)}: an email the AI scores this high or higher is moved on the AI score alone, whatever the rules find, from any sender, inside the organization too ("Let the AI alone move staff email" is on)`
            : `${pct(v)}: an email from outside the organization that the AI scores this high or higher is moved on the AI score alone, whatever the rules find. From inside (your domains, DMARC passing), the AI score alone doesn't move it ("Let the AI alone move staff email" is off): it is recorded as suspicious, and only the rules can move it`) },
        { key: 'aiSuspicious', label: 'AI suspicious line', show: (v) => `${pct(v)}: an email the AI scores this high or higher, but not moved, is recorded as suspicious for review` },
        { key: 'aiScansInside', label: 'AI reads staff email', show: (v, d) => (v || d.aiMovesInside ? `On: the AI also reads mail from inside the organization (your domains, Gmail confirming the sender is real (DMARC))${d.aiMovesInside && !v ? ', because "Let the AI alone move staff email" is on and needs it' : d.aiMovesInside ? '; its score alone can move it ("Let the AI alone move staff email" is on)' : '; its score can make it suspicious, never move it on its own'}`
            : 'Off: mail from inside the organization (your domains, Gmail confirming the sender is real (DMARC)) isn\'t read by the AI. The rule checks read it as any email: its links, its headers and the rest; a forged inside address (DMARC not passing) is outside mail, and the AI reads it') },
        { key: 'aiMovesInside', label: 'Let the AI alone move staff email', show: (v, d) => (v ? `On: an email from inside the organization that the AI scores ${pct(d.aiThreshold)} or more is ${d.mode === 'enforce' ? 'moved to Spam' : 'recorded as "would move" (monitor mode)'} on the AI score alone, as outside mail is, whatever the rules find. The AI reads inside mail for it`
            : 'Off: the AI score alone never moves mail from inside the organization (your domains, Gmail confirming the sender is real (DMARC)); the rules still can (a staff account taken over), and a forged inside address is outside mail') },
        // (0.6.111) Off by default (src/intel/follow.js): links followed through their redirects by the service itself.
        { key: 'followLinks', label: 'Follow links', show: (v) => (v === 'all' ? 'All links: the service follows each link in an outside email through its redirects, as a click would, and checks where it ends; each site is asked for its headers, and a web page at the end is read as text (never run) for a redirect written in it. Unsubscribe, sign-in and one-time links, mailing services\' click tracking (but up to 2 tracker links an email whose text shows another site, so where they lead is checked: that counts a click), a verified sender\'s own links, Trusted senders and mail from inside are never followed; at most 5 links an email, each answer kept a day'
            : v === 'short' ? 'Short links only: where a short link (bit.ly, tinyurl…) in an outside email leads is asked of the short-link service by the service itself, and the destination is checked like any link; the page it leads to is never opened'
            : 'Off: a link is judged by its own host and what decodes offline; nothing is followed (the default)') },
        // (0.6.161) Off by default (src/intel/landing.js): the page a followed link ends on, read once as text, never run.
        { key: 'landingPage', label: 'Landing page', show: (v, d) => (v ? `On${d.followLinks === 'short' || d.followLinks === 'all' ? '' : ', but Follow links is off, so no page is read until it is on'}: after a link in an outside email is followed${d.followLinks === 'short' ? ' (short links only: only their destinations)' : ''}, the page it ends on is asked for once (one request, at most 5 seconds and 512 KB) and read as text for a few facts: a password field, a sign-in form that sends what is typed to another site, the brand it names and whether the site is that brand's, a parked or error page. Nothing on it runs, no form is sent, no cookies are kept, and nothing else on it (pictures, scripts, frames, its links) is fetched. A sign-in address (login, verify…) is read without its query string, never when its path looks like it carries a one-time code. Only those answers are kept, a day; the signs they make weigh 0 (measured on the email's page and in Health → Model health, not counted)`
            : 'Off: no page a link leads to is read (the default)') },
        // (0.6.162) Off by default (src/intel/certlog.js): crt.sh asked once a day, a second source for Settings → Look-alikes.
        // (0.6.225) Off by default: YARAify's public rules run on attached files inside the service (src/intel/yara.js).
        { key: 'yaraScan', label: 'YARA scan of attachments', show: (v, d) => {
            const y = d.yara || {};
            const rules = y.count ? ` ${num(y.count)} rules${y.failed ? ` (${num(y.failed)} left out: YARA-X can't build them)` : ''}, downloaded ${y.updated ? when(y.updated) : 'not yet'}${y.built ? '' : y.skipped ? `; not built on this instance: ${y.skipped}` : '; built when the first file arrives'}.` : ' The rules are downloaded with the next daily threat-list run.';
            return v ? `On: each attached file (up to 10 per email; files inside an archive aren't scanned yet) is scanned inside the service with YARAify's public rules (abuse.ch), once per file: the answer is kept by the file's fingerprint. No file is sent anywhere${y.hashLookup ? '; for programs, scripts, archives, Office files and PDFs only the fingerprint is looked up in YARAify first' : ''}. A rule naming a malware family counts 5; any other rule is shown, not counted yet.${rules}`
                : 'Off (the default): attached files aren\'t scanned with YARA rules. Turned on, YARAify\'s public rules are downloaded once a day and run on attached files inside the service; no file is sent anywhere.';
        } },
        { key: 'certWatch', label: 'Certificate logs', show: (v, d) => (v ? `On${d.lookalikeWatch ? '' : ', but the look-alike watch is off (LOOKALIKE_WATCH), so nothing is asked until it is on'}: once a day, crt.sh (a public search of the Certificate Transparency logs, where every web certificate is written when it is issued) is asked for certificates whose names contain your domain's name. A domain whose own name imitates yours joins Settings → Look-alikes, marked "found in certificate logs", with the same alert and the same sign in mail as one the DNS watch finds. Only your domain's name is sent, to crt.sh; nothing about any email`
            : 'Off: only the DNS watch looks for look-alikes of your domain (the default)') },
        // (0.6.75) Off by default: suspicious mail that isn't moved is still recorded and looked at again, but not listed for review.
        { key: 'ignoreSuspicious', label: 'Ignore suspicious', show: (v, d) => (v ? `On: emails that are suspicious but not moved are still checked, recorded and looked at again an hour and a day later (and moved if they then should be), but Review doesn't list them (no Suspicious tab, not counted as waiting)${(d.labels || []).includes('suspicious') ? ', and they get no Suspicious label' : ''}. Moved emails are reviewed as before`
            : 'Off: emails that are suspicious but not moved are listed in Review → Suspicious for an answer (the default)') },
        // (0.6.76) Sender standing (src/standing.js): off, show only (the default) or on.
        { key: 'senderStanding', label: 'Sender standing', show: (v, d) => {
            const w = d.standingWeek || {}, n = (x) => num(x || 0);
            const week = v === 'on' ? ` Last 7 days: ${n(w.cleared)} not marked suspicious, ${n(w.held)} sent to Review instead of being moved.`
                : v === 'show' ? ` Last 7 days it would have left ${n(w.wouldClear)} unmarked and sent ${n(w.wouldReview)} to Review instead of moving them.` : '';
            const what = 'Only where the AI\'s score is the only thing that objects, from an outside sender whose DMARC check passed and that has standing: it has mailed you for 30 days or more (on 5 days or more, 10 clean emails or more) and nobody answered one of its emails Phishing, or an admin marked one of its emails safe; and the email must mail the way the sender usually does (the same signing domain and mail service, no new Reply-To domain, no links to a site it hasn\'t used, no attachment if it never sends one). Every other check judges it as before: DMARC, forged headers and Message-IDs, spam headers, threat lists, look-alikes, flagged links, Skip review. A Phishing answer ends the sender\'s standing.';
            return v === 'on' ? `On: such an email is no longer marked suspicious, and one the AI would move goes to Review → Suspicious instead. ${what}${week}`
                : v === 'off' ? 'Off: the AI\'s score judges every email the same way, and nothing is learned about senders'
                : `Show only (the default): nothing changes; each email standing would have changed says so on its page. ${what}${week}`;
        } },
        // (0.6.159) Near-copy answers (src/near-copy.js): all (the default), Phishing and Spam only, or off.
        { key: 'nearCopyAnswers', label: 'Near-copy answers', show: (v) => {
            const what = 'A near copy is the same email written again with other numbers, amounts, dates or names (an invoice, a statement), from the same sender organization, Gmail confirming the sender (DMARC) on both: never a forged sender, another sender, mail from inside, or a share. Only a 128-bit fingerprint of its words is kept (no text), for 90 days (Settings → Sender lists → Remembered answers, Remove). An email answered this way says so on its page, and its answer can be undone like any answer.';
            return v === 'off' ? 'Off: an answer covers only identical copies (and a dismissed campaign)'
                : v === 'not-safe' ? `Phishing and Spam only: a near copy of an email answered Phishing or Spam is answered the same way (moved to Spam in enforce mode, with the brake); Safe (false alarm) covers only identical copies. ${what}`
                : `All answers (the default): a near copy of an email answered Phishing or Spam is answered the same way (moved to Spam in enforce mode, with the brake); a near copy of an email marked safe is marked safe only when it has no sign the answered one didn't have (never a look-alike, a phishing list, a dangerous link, a request for bank details, a wire or a password), leads to no new site, reply address or kind of attachment, and the AI finds it no more like phishing. ${what}`;
        } },
        // (0.6.191) One setting for both re-checks (the keys stay two: recheck, recheckAfterUpdateHours): Off, On, or On and after
        // updates looking that far back.
        // (0.6.191) Picture checks: quick (QR codes first) or full (every picture read for QR codes and words).
        { key: 'pictureChecks', label: 'Picture checks', show: (v) => (v === 'full'
            ? 'Full: every picture in every email is read in full for QR codes (their links checked like the email\'s own), and the words in up to 6 pictures an email are read for the scam and request checks (a lure written as a picture). Takes more computer time: Cloud Run costs more'
            : 'Quick (the default): the pictures shown in an email get a quick look for a QR code\'s corner squares; a picture that has them is read and its link checked. All of them are read in full only when the email turns out suspicious or worse, or is only pictures (their words only then)') },
        // (0.6.192) The adult-picture check: off by default.
        { key: 'adultPictures', label: 'Adult pictures', show: (v, d) => (v === 'on'
            ? `On: up to 6 pictures an email are looked at by a small picture model for explicit adult content (only its "porn" and "explicit drawing" answers count). It can be wrong: false alarms on pictures with much bare skin (beach photos, babies, art, health pictures). A picture alone never makes an email suspicious; it counts only when the email's words also say adult content or sextortion${d.adultPicturesModel === false ? '. The model isn\'t installed here yet, so nothing is looked at' : ''}`
            : 'Off (the default): pictures aren\'t looked at for adult content. Adult wording is still found (the SPRUCE/Adult label)') },
        { key: 'recheck', label: 'Re-check delivered mail', pill: (v, P, d) => { const n = updateHours(P, d); return !v ? { text: 'Off', state: 'off' } : n ? { text: `On + updates (${n % 24 ? `${num(n)} h` : `${num(n / 24)} day${n === 24 ? '' : 's'}`})`, state: 'on' } : { text: 'On, not after updates', state: 'partial' }; },
            isDefault: (v, P, d) => v === true && updateHours(P, d) === 24, sourceKeys: ['recheck', 'recheckAfterUpdateHours'],
            show: (v, d, P) => { const n = updateHours(P, d); return v ? `On: when a phishing list adds a site or sender that an email of the last ${num(d.recheckDays || 7)} days has, every copy still in an Inbox is checked again in full and ${d.mode === 'enforce' ? 'moved to Spam' : 'recorded as "would move" (monitor mode)'} if the checks now say so; suspicious mail is also looked at again an hour and a day after it arrived; so is mail from, replying to or linking to a look-alike of your domain once it is found or marked a threat${n ? `; and after an update that changes how email is checked (not one that only changes the dashboard or wording), the mail of the last ${n % 24 ? `${num(n)} hours` : n === 24 ? 'day' : `${num(n / 24)} days`} still in the Inbox (at most 5,000 emails an update; about 500 an hour)` : '; not after updates'}. Mail → Found later lists what was found`
            : 'Off: mail is checked once, when it arrives (also after updates). Nothing is kept to find it again'; } },
        { key: 'brakePerHour', label: 'Brake (whole domain)', show: (v, d) => `${v === -1 ? `Off${d.brakeOff && d.brakeOff.by ? ` (turned off by ${d.brakeOff.by}${d.brakeOff.early ? `, before the recommended ${d.brakeOffDays || 60} days in enforce mode` : ''})` : ''}: moving never stops on its own; an alert says when more than ${num(d.brakeLimit)} emails are moved in an hour` : v ? `${num(v)} moves an hour, then moving stops everywhere until an admin resumes` : `Automatic: ${num(d.brakeLimit)} moves an hour now (half the watched mailboxes, at least 100), then moving stops until an admin resumes`}. (0.6.63) Spam is counted apart, with its own limit (${d.spamBrakePerHour ? `${num(d.spamBrakePerHour)} an hour, SPAM_BRAKE_PER_HOUR` : 'the same number, SPAM_BRAKE_PER_HOUR to change it'}): too much spam stops only spam, never phishing` },
        { key: 'timeZone', label: 'Time zone', show: (v) => `${v || 'UTC'}: the dashboard's days (the charts and daily counts), the weekly summary, and the nightly jobs` },
        { key: 'retentionDays', label: 'Records kept', show: (v) => `${num(v)} days: each email's record is deleted ${num(v)} days after it arrived, the oldest first` },
        // (0.6.164) The answers log behind Health → Proposed weights (src/answers-log.js).
        { key: 'answersLogDays', label: 'Answers kept for Proposed weights', show: (v) => `${num(v)} days: for each email an admin answers Phishing, Safe or Spam, a short entry is kept ${num(v)} days after the answer, so Health → Proposed weights can learn from more answers than the records hold. It keeps only the answer, its date, the signs' kinds and points, the scores, the kind of sender and a one-way code for the campaign: no subject, address, domain or words of the email. Longer gives steadier weights; but older answers may describe tricks no longer used` }
    ];
    // Each setting's default, and how the page names it when it is in force (0.6.0).
    // (0.6.191) The re-check after an update's hours as set (the policy's value), not as in force (0 while re-checks are off).
    const updateHours = (P, d) => { const p = (P || {}).recheckAfterUpdateHours; const v = p && p.value !== undefined ? p.value : d.recheckAfterUpdateHoursSet !== undefined ? d.recheckAfterUpdateHoursSet : d.recheckAfterUpdateHours; return Number(v) || 0; };
    const POLICY_DEFAULTS = { mode: ['monitor', 'Safe default'], aiMovesInside: [false, 'Safe default'], aiScansInside: [false, 'Default'], suspiciousLabel: [false, 'Default'], followLinks: ['off', 'Safe default'], landingPage: [false, 'Safe default'], certWatch: [false, 'Default'], yaraScan: [false, 'Default'], ignoreSuspicious: [false, 'Default'], senderStanding: ['show', 'Default'], nearCopyAnswers: ['all', 'Default'], pictureChecks: ['quick', 'Default'], adultPictures: ['off', 'Default'], recheck: [true, 'Default'], brakePerHour: [0, 'Safe default'], recheckAfterUpdateHours: [24, 'Default'], answersLogDays: [90, 'Default'] };
    const entries = (l, none) => {
        const list = l || [];
        if (!list.length) return h('div', { text: none });
        // (0.6.36) Every entry is on the page (past the 30th hidden until a search finds it), so Sender lists can search them.
        return h('div', {}, h('ul', { class: 'entries' }, list.map((x, i) => h('li', { text: x, hidden: i >= 30 }))), list.length > 30 ? h('div', { class: 'small muted entries-more', text: `and ${num(list.length - 30)} more (search, or Change, shows them all)` }) : null);
    };
    const ALLOW_ROWS = [
        { key: 'allowDomains', label: 'Domains', show: (v) => entries(v, 'None. Mail from any domain is checked.') },
        { key: 'allowAddresses', label: 'Addresses', show: (v) => entries(v, 'None.') },
        // (0.5.73) Not a sender: link sites a phishing list's listing of the whole domain doesn't flag.
        // (0.6.246) *.site.example: its subdomains' listings are passed over too.
        { key: 'allowLinkDomains', label: 'Link domains', show: (v) => entries((v || []).map(x => String(x).startsWith('*.') ? `${String(x).slice(2)} (and listings of its subdomains)` : x), 'None. Every phishing list counts for every link.') }
    ];
    const ENV_NAME = { mode: 'MODE', aiThreshold: 'AI_MOVE_THRESHOLD', aiSuspicious: 'AI_SUSPICIOUS_THRESHOLD', aiScansInside: 'AI_SCANS_INSIDE', aiMovesInside: 'AI_MOVES_INSIDE', safeBrowsing: 'SAFE_BROWSING', suspiciousLabel: 'SUSPICIOUS_LABEL', followLinks: 'FOLLOW_LINKS', landingPage: 'LANDING_PAGE', certWatch: 'CERT_WATCH', yaraScan: 'YARA_SCAN', ignoreSuspicious: 'IGNORE_SUSPICIOUS', senderStanding: 'SENDER_STANDING', nearCopyAnswers: 'NEAR_COPY_ANSWERS', pictureChecks: 'PICTURE_CHECKS', adultPictures: 'ADULT_PICTURES', recheck: 'RECHECK', brakePerHour: 'BRAKE_PER_HOUR', timeZone: 'TIME_ZONE', allowDomains: 'ALLOW_DOMAINS', allowAddresses: 'ALLOW_ADDRESSES', allowLinkDomains: 'ALLOW_LINK_DOMAINS', retentionDays: 'RETENTION_DAYS', recheckAfterUpdateHours: 'RECHECK_AFTER_UPDATE_HOURS', answersLogDays: 'ANSWERS_LOG_DAYS' };
    function policyCard(d, ROWS, title, sub) {
        const P = d.policy || {};
        let openKey = null;
        pageBusy = () => !!openKey;
        const short = (key, v) => (Array.isArray(v) ? (v.length ? `${num(v.length)} entr${v.length === 1 ? 'y' : 'ies'}` : 'none')
            : key === 'mode' ? v : key === 'pictureChecks' ? (v === 'full' ? 'full' : 'quick') : key === 'adultPictures' ? (v === 'on' ? 'on' : 'off') : key === 'nearCopyAnswers' ? (v === 'off' ? 'off' : v === 'not-safe' ? 'Phishing and Spam only' : 'all answers') : key === 'followLinks' ? (v === 'all' ? 'all links' : v === 'short' ? 'short links only' : 'off') : key === 'aiScansInside' || key === 'aiMovesInside' || key === 'suspiciousLabel' || key === 'ignoreSuspicious' || key === 'recheck' || key === 'landingPage' || key === 'certWatch' ? (v ? 'on' : 'off') : key === 'aiThreshold' || key === 'aiSuspicious' ? pct(v) : key === 'brakePerHour' ? (v === -1 ? 'off' : v ? `${num(v)} an hour` : 'automatic') : key === 'retentionDays' || key === 'answersLogDays' ? `${num(v)} days` : key === 'recheckAfterUpdateHours' ? ((v) => (Number(v) ? (Number(v) % 24 ? `${num(Number(v))} hours` : `${num(Number(v) / 24)} day${Number(v) === 24 ? '' : 's'}`) : 'off'))(v) : v);
        const source = (key) => {
            const p = P[key] || {};
            if (p.changed && key === 'allowLinkDomains') return `Changed here by ${p.changed.by}, ${when(p.changed.at)}.`;
            if (p.changed) return `Changed here by ${p.changed.by}, ${when(p.changed.at)}. settings.env (${ENV_NAME[key]}) says ${short(key, p.env)}.`;
            if (p.replaced) return `From settings.env (${ENV_NAME[key]}). It replaced ${short(key, p.replaced.value)}, set here by ${p.replaced.by}.`;
            // (install.sh doesn't pass these: off, or for recheck on, unless changed here or set in the services' environment)
            if (key === 'aiScansInside' || key === 'aiMovesInside' || key === 'suspiciousLabel' || key === 'ignoreSuspicious' || key === 'landingPage' || key === 'certWatch' || key === 'yaraScan') return p.env ? `On in the services' environment (${ENV_NAME[key]}).` : `Off: the default (${ENV_NAME[key]}).`;
            if (key === 'recheck') return p.env ? `On: the default (${ENV_NAME[key]}).` : `Off in the services' environment (${ENV_NAME[key]}=false).`;
            if (key === 'senderStanding') return p.env === 'show' || !p.env ? `Show only: the default (${ENV_NAME[key]}).` : `${p.env === 'on' ? 'On' : 'Off'} in the services' environment (${ENV_NAME[key]}).`;
            if (key === 'adultPictures') return p.env === 'on' ? `On in the services' environment (${ENV_NAME[key]}).` : `Off: the default (${ENV_NAME[key]}).`;
            if (key === 'pictureChecks') return p.env === 'full' ? `Full in the services' environment (${ENV_NAME[key]}).` : `Quick: the default (${ENV_NAME[key]}).`;
            if (key === 'nearCopyAnswers') return !p.env || p.env === 'all' ? `All answers: the default (${ENV_NAME[key]}).` : `${p.env === 'off' ? 'Off' : 'Phishing and Spam only'} in the services' environment (${ENV_NAME[key]}).`;
            if (key === 'followLinks') return !p.env || p.env === 'off' ? `Off: the default (${ENV_NAME[key]}).` : `${p.env === 'all' ? 'All links' : 'Short links only'} in the services' environment (${ENV_NAME[key]}).`;
            if (key === 'allowLinkDomains') return (p.env || []).length ? `From the services' environment (${ENV_NAME[key]}).` : 'None: the default. Added here.';
            if (key === 'answersLogDays') return Number(p.env) === 90 || p.env == null ? `90 days: the default (${ENV_NAME[key]}).` : `${num(Number(p.env))} days in the services' environment (${ENV_NAME[key]}).`;
            return `From settings.env (${ENV_NAME[key]}).`;
        };
        const buttons = {};
        const rows = ROWS.map(r => {
            const value = (P[r.key] || {}).value !== undefined ? P[r.key].value : d[r.key];
            const slot = h('div', { class: 'policy-form-slot' });
            const button = h('button', { class: 'btn', type: 'button', 'aria-expanded': 'false' }, 'Change');
            button.addEventListener('click', () => {
                for (const el of box.querySelectorAll('.policy-form-slot')) el.textContent = '';
                for (const b of box.querySelectorAll('button[aria-expanded]')) b.setAttribute('aria-expanded', 'false');
                if (openKey === r.key) { openKey = null; return; }
                openKey = r.key; button.setAttribute('aria-expanded', 'true');
                slot.append(policyForm(r.key, value, d, P, () => { openKey = null; slot.textContent = ''; button.setAttribute('aria-expanded', 'false'); }));
                const first = slot.querySelector('input, select'); if (first) first.focus();
            });
            buttons[r.key] = button;
            // (0.6.0) On or off at a glance, and whether it is the default (the safe one, for the mode, the AI alone and the brake).
            // (0.6.112) Every row says its current value at a glance, the same way: On (filled), Off (grey), part-way (amber,
            // e.g. Sender standing's "Show only"), or a value (outlined: a level, a time zone).
            const pv = r.pill ? r.pill(value, P, d) : pillOf(r.key, value);
            const flag = pv ? h('span', { class: `pol-pill ${pv.state}`, text: pv.text, title: pv.state === 'on' ? 'On' : pv.state === 'off' ? 'Off' : pv.state === 'partial' ? 'Partly on' : 'Current value' }) : null;
            const dflt = (r.isDefault ? r.isDefault(value, P, d) : Object.prototype.hasOwnProperty.call(POLICY_DEFAULTS, r.key) && POLICY_DEFAULTS[r.key][0] === value) ? h('span', { class: 'safe-badge', text: POLICY_DEFAULTS[r.key][1] }) : null;
            return h('div', { class: 'policy-row' },
                h('div', { class: 'policy-head' }, h('div', { class: 'policy-label' }, h('div', { text: r.label }), flag || dflt ? h('div', { class: 'pol-badges' }, flag, dflt) : null),
                    h('div', { class: 'policy-value' }, (() => { const v = r.show(value, d, P); if (v instanceof Node) return v;
                        // (0.6.212) The setting's current value, before the first colon, stands out from the explanation after it.
                        const m = /^([^:]{1,40}):\s([\s\S]*)$/.exec(v); return m ? h('div', {}, h('strong', { class: 'policy-lead', text: `${m[1]}:` }), ` ${m[2]}`) : h('div', { text: v }); })(), h('div', { class: 'small muted', text: (r.sourceKeys || [r.key]).map(source).join(' ') })),
                    d.projectKnown ? button : null),
                slot);
        });
        const box = h('section', { class: title ? 'card spaced' : 'card policy-group' }, title ? h('h2', { text: title }) : null,
            sub ? h('div', { class: 'sub', text: sub }) : null,
            d.projectKnown ? null : h('div', { class: 'alert warning' }, h('div', { text: 'This dashboard doesn\'t know its Google Cloud project (GOOGLE_CLOUD_PROJECT), so these can\'t be changed here yet. Run bash deploy/install.sh once.' })),
            rows);
        // (0.6.0) The Policy page's mode and AI-line cards open a row's form from above.
        box.busy = () => !!openKey;
        box.openRow = (key, pick) => { const b = buttons[key]; if (!b) return; if (b.getAttribute('aria-expanded') !== 'true') b.click(); b.scrollIntoView({ block: 'center', behavior: 'smooth' });
            // (0.6.39) The card clicked (Settings → Policy, Mode) is already chosen in the form it opens.
            const r = pick !== undefined && box.querySelector(`input[type=radio][value="${pick}"]`);
            if (r && !r.checked) { r.checked = true; r.dispatchEvent(new Event('change', { bubbles: true })); } };
        return box;
    }
    function policyForm(key, value, d, P, close) {
        P = P || {};
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const save = h('button', { class: 'btn primary', type: 'button' }, 'Save');
        const cancel = h('button', { class: 'btn', type: 'button', onclick: close }, 'Cancel');
        let read = () => value, extra = [], agreeBox = null, twoKeys = null;
        const update = () => { save.disabled = !project.value.trim() || (agreeBox && !agreeBox.hidden && !agreeBox.querySelector('input').checked); };
        if (key === 'mode') {
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-mode', value: v, checked: v === value }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio('monitor', 'Monitor: record only, move nothing'), radio('enforce', 'Enforce: move what the policy flags to Spam'));
            const ready = h('div', { class: 'small muted' });
            agreeBox = h('div', { class: 'agree', hidden: true },
                h('div', { class: 'alert warning' }, h('div', {}, h('b', { text: 'Enforce mode moves mail. ' }), 'From the moment you save, emails the rules flag, or the AI scores at the threshold or higher, are moved to Spam in every watched mailbox (the brake still apply; emails already recorded as "would move" stay where they are).', ready)),
                h('label', { class: 'choice' }, h('input', { type: 'checkbox', onchange: update }), h('span', { text: 'I agree: I have looked at Health → Readiness, and I want emails moved to Spam from now on.' })));
            const sync = async () => {
                const v = choices.querySelector('input:checked').value;
                agreeBox.hidden = !(v === 'enforce' && value !== 'enforce'); update();
                if (!agreeBox.hidden && !ready.textContent) {
                    try { const { readiness: r } = await api(`/api/readiness?days=${days}`); const ok = r.checks.filter(c => c.ok).length; ready.textContent = ` Readiness: ${ok} of ${r.checks.length} checks pass.`; }
                    catch (e) { ready.textContent = ' (Couldn\'t read Readiness.)'; }
                }
            };
            choices.addEventListener('change', sync);
            read = () => choices.querySelector('input:checked').value;
            extra = [choices, agreeBox, value === 'enforce' ? h('div', { class: 'small muted', text: 'Monitor mode: nothing is moved from then on; emails already moved stay in Spam.' }) : null];
        } else if (key === 'aiThreshold') {
            const floor = Math.max(51, Math.round((d.aiSuspicious || 0.65) * 100));
            const input = h('input', { type: 'number', min: floor, max: 100, step: 1, value: String(Math.round(value * 100)), 'aria-label': 'AI move level in percent', class: 'num-input' });
            read = () => Number(input.value) / 100;
            extra = [h('label', { class: 'inline' }, input, h('span', { text: '%' })), h('div', { class: 'small muted', text: `From the suspicious line (${floor}%) to 100%. Higher moves fewer emails on the AI score alone. Health → Model health shows how often moves on the AI score were undone.` })];
        } else if (key === 'aiSuspicious') {
            const ceiling = Math.round((d.aiThreshold || 0.9) * 100);
            const input = h('input', { type: 'number', min: 50, max: ceiling, step: 1, value: String(Math.round(value * 100)), 'aria-label': 'AI suspicious line in percent', class: 'num-input' });
            read = () => Number(input.value) / 100;
            extra = [h('label', { class: 'inline' }, input, h('span', { text: '%' })), h('div', { class: 'small muted', text: `From 50% to the move threshold (${ceiling}%). Lower records more emails for review (Review), higher fewer; nothing more or less is moved. Below the line, and with a rules score under 3, an email isn't recorded at all.` })];
        } else if (key === 'aiScansInside') {
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-inside', value: v ? 'on' : 'off', checked: !!value === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio(false, 'Off: the rule checks alone read inside mail (links, headers, the rest)'), radio(true, 'On: the AI reads inside mail too'));
            read = () => choices.querySelector('input:checked').value === 'on';
            extra = [choices, h('div', { class: 'small muted', text: `Inside: your domains, with Gmail confirming the sender is real (DMARC). On, the AI's score of an inside email is shown and can make it suspicious; ${d.aiMovesInside ? 'and it can move it ("Let the AI alone move staff email" is on). Off has no effect while that is on: it needs the AI to read inside mail' : 'it doesn\'t move it on its own ("Let the AI alone move staff email", below, is off)'}.` })];
        } else if (key === 'aiMovesInside') {
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-moves-inside', value: v ? 'on' : 'off', checked: !!value === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio(false, 'Off: only the rules move mail from inside (the cautious default)'), radio(true, `On: the AI score alone (${pct(d.aiThreshold)} or more) moves mail from inside too`));
            agreeBox = h('div', { class: 'agree', hidden: true },
                h('div', { class: 'alert warning' }, h('div', {}, h('b', { text: 'The AI alone would move your colleagues\' email. ' }), `From the moment you save, an email from inside the organization that the AI scores ${pct(d.aiThreshold)} or more is ${d.mode === 'enforce' ? 'moved to Spam' : 'recorded as "would move" (monitor mode: moved once you switch to enforce)'}, even when no rule, link check or other sign agrees. A false alarm by the AI on genuine staff mail (a payroll notice, a password reminder from IT) moves it out of the Inbox. The rules already move inside mail that shows real signs (a staff account taken over). The AI reads inside mail for this.`)),
                h('label', { class: 'choice' }, h('input', { type: 'checkbox', onchange: update }), h('span', { text: 'I agree: let the AI score alone move mail from inside the organization.' })));
            choices.addEventListener('change', () => { agreeBox.hidden = !(choices.querySelector('input:checked').value === 'on' && !value); update(); });
            read = () => choices.querySelector('input:checked').value === 'on';
            extra = [choices, agreeBox, h('div', { class: 'small muted', text: 'Inside: your domains, with Gmail confirming the sender is real (DMARC); a forged staff address is outside mail, and the AI can move it either way. Off by default (AI_MOVES_INSIDE).' })];
        } else if (key === 'followLinks') {
            // (0.6.111) Off by default. Short links only, or all links: choosing one means agreeing to its risks, spelled out with its safeguards.
            const cur = value === 'all' || value === 'short' ? value : 'off';
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-follow-links', value: v, checked: cur === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' },
                radio('off', 'Off: links are judged by their own host and what decodes offline; nothing is followed (the default)'),
                radio('short', 'Short links only: ask the short-link service (bit.ly, tinyurl…) where each short link leads; the page at the end is never opened'),
                radio('all', 'All links: follow each link through its redirects, as a click would, and check where it ends'));
            const risk = h('div', {});
            agreeBox = h('div', { class: 'agree', hidden: true },
                h('div', { class: 'alert warning' }, risk),
                h('label', { class: 'choice' }, h('input', { type: 'checkbox', onchange: update }), h('span', { text: 'I understand the risks of this choice.' })));
            const RISKS = {
                short: 'Short links only. The short-link service sees that the link was looked up (from Google Cloud, never the reader), and a sender watching its own short link\'s click count may learn the email arrived. A short-link service could answer the service differently than a reader.',
                all: 'All links. The service acts like the reader clicking each link: every site a link passes through, the sender\'s own included, sees a request from Google Cloud, so a sender may learn the email arrived and was checked. Each site is asked for its headers; a web page at the end is read as text (up to 64 KB, in memory, never kept) for a redirect written in it (a meta refresh, or a script line with the address written out), and nothing on it ever runs, so a redirect built by code or after a click isn\'t followed, and a site can show the service something other than what a reader would see. More requests leave your project (at most 5 links an email, 1,500 requests an hour).'
            };
            const sync = () => { const v = choices.querySelector('input:checked').value; risk.replaceChildren(h('b', { text: 'Before you turn it on. ' }), RISKS[v] || ''); agreeBox.hidden = !(v !== 'off' && v !== cur); const c = agreeBox.querySelector('input'); if (c) c.checked = false; update(); };
            choices.addEventListener('change', sync);
            read = () => choices.querySelector('input:checked').value;
            extra = [choices, agreeBox, h('div', { class: 'small muted', text: 'Safeguards: never followed: unsubscribe, sign-in, password-reset and one-time links, mailing services\' per-reader click tracking (except, with All links, up to 2 tracker links an email whose text shows another site: followed so a hijacked mailing account\'s lure is judged by where it ends; the sender\'s service counts that click), a verified sender\'s own links, your own and big brands\' sites, Trusted senders, mail from inside your organization. Addresses inside a private network are refused. Headers, and for All links up to 64 KB of a web page\'s text (never run, never kept) to find a redirect written in it, at most 2 such steps a link. At most 5 links an email; 300 (short links) or 1,500 (all links) requests an hour, 100 to any one site, and none for a while to a site that says it is busy; each answer is kept a day (a failure 30 minutes) and shared by every instance, and re-checks follow links afresh. Tracking codes in a link (utm_…) are never sent, no cookies, nothing about the reader; no outside service or API is used. A failure changes nothing: the link is judged as before.' })];
        } else if (key === 'landingPage') {
            // (0.6.161) Off by default. Turning it on means agreeing to its risks, spelled out with its safeguards.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-landing-page', value: v ? 'on' : 'off', checked: !!value === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio(false, 'Off: no page a link leads to is read (the default)'), radio(true, 'On: read the page a followed link ends on, once, as text, for a few facts (and a Google Form a link leads to, for what it asks: a password, a sign-in code, numbers a thief uses)'));
            agreeBox = h('div', { class: 'agree', hidden: true },
                h('div', { class: 'alert warning' }, h('div', {}, h('b', { text: 'Before you turn it on. ' }), 'The service asks for the page each followed link ends on, as a reader\'s browser would: the page\'s site sees a request from Google Cloud, so a sender may learn the email arrived and was checked, and a site can show the service something other than what a reader would see (a clean page proves nothing). Nothing on the page runs and no form is sent, so a page built by code isn\'t seen as a reader sees it.')),
                h('label', { class: 'choice' }, h('input', { type: 'checkbox', onchange: update }), h('span', { text: 'I understand the risks of reading the pages links lead to.' })));
            choices.addEventListener('change', () => { agreeBox.hidden = !(choices.querySelector('input:checked').value === 'on' && !value); const c = agreeBox.querySelector('input'); if (c) c.checked = false; update(); });
            read = () => choices.querySelector('input:checked').value === 'on';
            extra = [choices, agreeBox, h('div', { class: 'small muted', text: `Needs Follow links on (${d.followLinks === 'all' ? 'it is: all links' : d.followLinks === 'short' ? 'it is: short links only, so only their destinations are read' : 'it is off now'}). Only for outside mail, never Trusted senders or mail from inside, and never a link Follow links doesn't follow (unsubscribe, password-reset and one-time links, click tracking, a verified sender's own links, your own and big brands' sites), except a sign-in address refused only because it says login, sign-in, verify or auth: that one is read without its query string (where one-time codes travel), never when its path looks like it carries a code, and no redirect is followed. Read: one request a page (GET), at most 5 seconds and 512 KB of a web page's text, at most 3 pages an email, 600 an hour, 60 to one site; addresses inside a private network are refused; tracking codes and any email address in the link are left out of the request; a fixed browser name that names no one; no cookies. Never: running its scripts, sending a form, fetching its pictures, scripts, frames or links. Kept: a password field (yes/no), a form sending elsewhere, a sign-in look, a parked or error page, the brand it names and whether the site is that brand's, the host and the answer's status, for a day; never its text. Its signs weigh 0: measured, not counted.` })];
        } else if (key === 'yaraScan') {
            // (0.6.225) Off by default.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-yara-scan', value: v ? 'on' : 'off', checked: !!value === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio(false, 'Off: attached files aren\'t scanned with YARA rules (the default)'), radio(true, 'On: scan attached files with YARAify\'s public rules, inside the service'));
            read = () => choices.querySelector('input:checked').value === 'on';
            extra = [choices, h('div', { class: 'small muted', text: 'The rules (community-written, from abuse.ch\'s YARAify) are downloaded once a day and run with YARA-X inside the service: no file leaves it. A rule naming a malware family counts 5; general rules ("packed", "obfuscated") are shown on the email but not counted yet, so their false alarms can be seen first. About 160 MB of the worker\'s memory once built; when the worker is short of memory the rules aren\'t built and files aren\'t scanned.' })];
        } else if (key === 'certWatch') {
            // (0.6.162) Off by default; a second source of look-alikes for the existing watch.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-cert-watch', value: v ? 'on' : 'off', checked: !!value === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio(false, 'Off: only the DNS watch looks for look-alikes (the default)'), radio(true, 'On: also ask the public certificate logs (crt.sh) once a day for new certificates naming a look-alike of your domain'));
            read = () => choices.querySelector('input:checked').value === 'on';
            extra = [choices, h('div', { class: 'small muted', text: `Why: a phishing site needs a certificate before it is used, and every certificate is written in public logs when it is issued, so a look-alike often shows there days before the first email; and the logs find names the DNS watch's list of typing variants doesn't make (your name with -benefits or -portal added, under any ending). Sent: only your domain's name (${(d.orgDomains || []).join(', ') || 'ORG_DOMAINS'}: its name before the ending, which is public in DNS anyway), with % around it, to crt.sh, one query an hour at most and each name once a day; nothing about any email or person. Counted: a domain whose own name contains yours or is one small change from it; never your own domains, and never a vendor's site that only has your name in front of its own domain (yourdistrict.vendor.example, the way school platforms name your site). Needs the look-alike watch on (LOOKALIKE_WATCH${d.lookalikeWatch ? ': it is' : ': it is off now'}). A failed query (crt.sh is often busy) is tried again the next hour. Turning it off keeps what it found.` })];
        } else if (key === 'suspiciousLabel') {
            // (0.5.33) Off by default; visible to the email's reader, never moves anything.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-suspicious-label', value: v ? 'on' : 'off', checked: !!value === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio(false, 'Off: suspicious emails stay in the Inbox as they arrived (the default)'), radio(true, `On: they get the label ${d.suspiciousLabelName || 'SPRUCE/Suspicious'}, which their reader sees${d.adultLabelName ? ` (and adult content or sextortion, moved or not, gets ${d.adultLabelName})` : ''}`));
            read = () => choices.querySelector('input:checked').value === 'on';
            extra = [choices, h('div', { class: 'small muted', text: 'Only emails that are suspicious but not moved (Review → Suspicious, not moved) get it, in monitor mode too; nothing is moved by it. Marking one a false alarm takes the label off. Turning it off labels no more; the ones labeled keep it.' })];
        } else if (key === 'senderStanding') {
            // (0.6.76) Three choices; show only is the default.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-sender-standing', value: v, checked: (value || 'show') === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio('show', 'Show only: record and show what it would change, change nothing (the default)'), radio('on', 'On: where only the AI objects, a sender with standing isn\'t marked suspicious, and goes to Review instead of being moved'), radio('off', 'Off: don\'t use or learn sender standing'));
            read = () => choices.querySelector('input:checked').value;
            extra = [choices, h('div', { class: 'small muted', text: 'Standing is learned from clean mail whose DMARC check passed, and from Safe (false alarm) answers, and kept as one-way hashes only (no addresses, no content). Free-mail domains and your own never get it. A Phishing answer on any of a sender\'s emails ends it; Undo of that answer gives it back.' })];
        } else if (key === 'nearCopyAnswers') {
            // (0.6.159) Three choices; all answers is the default.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-near-copy', value: v, checked: (value || 'all') === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio('all', 'All answers: Safe (false alarm), Phishing and Spam carry to near copies (the default)'), radio('not-safe', 'Phishing and Spam only: Safe (false alarm) covers only identical copies'), radio('off', 'Off: an answer covers only identical copies'));
            read = () => choices.querySelector('input:checked').value;
            extra = [choices, h('div', { class: 'small muted', text: 'Only from the same sender organization, with Gmail\'s DMARC check passing on both emails; never mail from inside, a share, or a forged sender. A carried Safe (false alarm) never overrides strong evidence, a dangerous link, a look-alike, a request for bank details, a wire or a password, a new link site, reply address or attachment kind, or a much higher AI score. A carried Phishing or Spam answer moves the email only in enforce mode, and the brake counts it. The answers kept stay listed under Remembered answers either way.' })];
        } else if (key === 'ignoreSuspicious') {
            // (0.6.75) Off by default; moves nothing, only what Review lists.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-ignore-suspicious', value: v ? 'on' : 'off', checked: !!value === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio(false, 'Off: suspicious emails that weren\'t moved are listed in Review → Suspicious (the default)'), radio(true, 'On: they are recorded but not listed: no Suspicious tab in Review'));
            read = () => choices.querySelector('input:checked').value === 'on';
            extra = [choices, h('div', { class: 'small muted', text: 'Only emails that are suspicious but not moved are ignored: they stay in the Inbox, are still looked at again an hour and a day after they arrived (and moved if they then should be), and still count on Today and in the weekly summary. They get no Suspicious label while this is on. Emails moved, or that would be moved, are reviewed as before. Turning it off lists them again, the ones from while it was on too.' })];
        } else if (key === 'adultPictures') {
            // (0.6.192) Off by default; turning it on shows its false alarms first.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-adult-pictures', value: v, checked: (value || 'off') === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio('off', 'Off: pictures aren\'t looked at for adult content (the default)'), radio('on', 'On: up to 6 pictures an email are looked at for explicit adult content'));
            read = () => choices.querySelector('input:checked').value;
            extra = [choices, h('div', { class: 'alert warning' }, h('div', {}, h('b', { text: 'Expect false alarms. ' }),
                'A small picture model decides, and it can be wrong: pictures with much bare skin (beach and pool photos, babies, art, health and medical pictures) can look explicit to it. Only its "porn" and "explicit drawing" answers count, never "suggestive". A picture alone never makes an email suspicious: it is a note on the email, and it counts only when the email\'s words also say adult content or sextortion.')),
                h('div', { class: 'small muted', text: 'The pictures are looked at here, by the service; nothing is sent anywhere and nothing of them is kept, only the score. Each takes a fraction of a second.' })];
        } else if (key === 'pictureChecks') {
            // (0.6.191) Two choices; quick is the default.
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-picture-checks', value: v, checked: (value || 'quick') === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio('quick', 'Quick: a quick look for QR codes in every picture; everything read only when the email is suspicious or worse (the default)'), radio('full', 'Full: every picture read for QR codes and words, every time'));
            read = () => choices.querySelector('input:checked').value;
            extra = [choices, h('div', { class: 'small muted', text: 'Files attached to an email (not shown in it) are read in full either way. The AI is given the same input either way. Full reads up to 6 pictures an email for words, in the email\'s own time (a few seconds each); pictures the email only links to are never fetched.' })];
        } else if (key === 'recheck') {
            // (0.5.35) On by default; follows the mode and the brake like any move. (0.6.191) With the re-check after an update
            // (0.6.95: how far back; a shorter window ends an update's re-check sooner) as one choice.
            const hoursNow = updateHours(P, d), pick = !value ? 'off' : String(hoursNow);
            const radio = (v, label) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'policy-recheck', value: v, checked: pick === v }), h('span', { text: label }));
            const choices = h('div', { class: 'choices' }, radio('off', 'Off: mail is checked once, when it arrives'),
                radio('0', 'On, not after updates: when a phishing list adds one of its sites or senders, and when a look-alike of your domain is found or marked a threat'),
                radio('6', 'On, and after an update: the last 6 hours'), radio('12', 'On, and after an update: the last 12 hours'),
                radio('24', 'On, and after an update: the last day (the default)'), radio('48', 'On, and after an update: the last 2 days'), radio('72', 'On, and after an update: the last 3 days'));
            read = () => { const v = choices.querySelector('input:checked').value; return v === 'off' ? { recheck: false } : { recheck: true, hours: Number(v) }; };
            twoKeys = (v) => [['recheck', v.recheck], ...(v.recheck && v.hours !== hoursNow ? [['recheckAfterUpdateHours', v.hours]] : [])];
            extra = [choices, h('div', { class: 'small muted', text: `Each email left in the Inbox keeps short one-way hashes of its link sites, its sender, and its sender's and Reply-To domains (never readable, never shown) for ${num(d.recheckDays || 7)} days of looking (RECHECK_DAYS): a list's new entry or a look-alike found or marked a threat finds the emails that have it. Suspicious mail is also looked at again an hour and a day after it arrived. After an update that changes how email is checked, the mail of the chosen hours still in the Inbox is checked again, newest first (for IT: RECHECK_AFTER_UPDATE_HOURS); an update that only changes the dashboard, wording or documentation checks nothing again. Each email is downloaded from Gmail again (a few seconds each), and the hourly job checks about 500 an hour, so a day of a district's mail can take several days; Today can stop an update's re-check that is under way. A re-check is a full check, with the mode and the brake as on arrival; an email its reader already archived or deleted, or one an admin released or marked, is never moved. Turning it off keeps no more hashes.` })];
        } else if (key === 'brakePerHour') {
            const isOff = value === -1;
            const auto = h('input', { type: 'radio', name: 'policy-brake', value: 'auto', checked: !value });
            const fixed = h('input', { type: 'radio', name: 'policy-brake', value: 'fixed', checked: !!value && !isOff });
            const off = h('input', { type: 'radio', name: 'policy-brake', value: 'off', checked: isOff });
            const n = h('input', { type: 'number', min: 10, max: 100000, step: 1, value: String(value > 0 ? value : d.brakeLimit || 100), 'aria-label': 'Moves an hour', class: 'num-input' });
            n.addEventListener('focus', () => { fixed.checked = true; sync(); });
            read = () => (off.checked ? 'off' : auto.checked ? 0 : Number(n.value));
            // (0.6.222) Off: recommended only after 60 days in enforce mode. A recommendation the admin can overrule (ticked).
            const days = d.brakeOffDays || 60, enf = d.enforce || { days: null }, early = enf.days === null || enf.days < days;
            const fromDay = enf.since ? new Date(enf.since + days * 86400000).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : '';
            agreeBox = h('div', { class: 'agree', hidden: true },
                h('div', { class: 'alert warning' }, h('div', {},
                    h('b', { text: `Recommended: wait until the service has run ${days} days in enforce mode${fromDay ? ` (from ${fromDay})` : ''}. ` }),
                    enf.days === null ? 'It is in monitor mode now, where the brake does nothing.' : `It has run ${num(enf.days)} day${enf.days === 1 ? '' : 's'} so far${enf.guessed ? ' (counted from when this version was installed: the switch to enforce mode is no longer in Activity)' : ''}.`,
                    h('br'), `Why it is a recommendation and not a rule: the brake guards against the service itself misfiring, and ${days} days of enforce mode is usually enough to see that it doesn't. But you know your district: if someone is tripping the brake on purpose, waiting would leave moving stopped for them. You can turn it off now; the alert and Activity will say it was before the recommended ${days} days.`)),
                h('label', { class: 'choice' }, h('input', { type: 'checkbox', onchange: update }), h('span', { text: `I understand: turn the brake off before ${days} days in enforce mode.` })));
            const sync = () => { agreeBox.hidden = !(off.checked && !isOff && early); const c = agreeBox.querySelector('input'); if (c && agreeBox.hidden) c.checked = false; update(); };
            [auto, fixed, off].forEach(r => r.addEventListener('change', sync));
            extra = [h('div', { class: 'choices' }, h('label', { class: 'choice' }, auto, h('span', { text: 'Automatic: half the watched mailboxes, at least 100' })),
                h('label', { class: 'choice inline-choice' }, fixed, h('span', { text: 'A fixed limit:' }), n, h('span', { text: 'moves an hour' })),
                h('label', { class: 'choice' }, off, h('span', { text: `Off: moving never stops on its own. You still get an alert when moves pile up past the automatic limit (${num(d.brakeLimit)} an hour now).` }))),
                agreeBox,
                h('div', { class: 'small muted', text: `With the brake on, after this many moves in one hour, moving stops everywhere until an admin resumes (Today). Strong evidence still counts toward it. Off: nothing stops moving; Spam keeps its own brake. Off is recommended only after ${days} days in enforce mode.` })];
        } else if (key === 'allowLinkDomains') {
            // (0.6.246) One row a site, each with "Also pass over listings of its subdomains" (stored as *.site.example).
            const box = h('div', { class: 'link-sites' });
            const addRow = (entry = '') => {
                const sub = String(entry).startsWith('*.');
                const input = h('input', { type: 'text', spellcheck: 'false', autocapitalize: 'off', value: sub ? String(entry).slice(2) : String(entry), placeholder: 'l.vendor.example', 'aria-label': 'Link site' });
                const check = h('input', { type: 'checkbox', 'aria-label': 'Also pass over listings of its subdomains' });
                check.checked = sub;
                const row = h('div', { class: 'link-site-row' }, input,
                    h('label', { class: 'choice inline-choice' }, check, h('span', { text: 'Also pass over listings of its subdomains' })),
                    h('button', { type: 'button', class: 'btn sm', text: 'Remove', onclick: () => row.remove() }));
                row._entry = () => { const d = input.value.trim().toLowerCase().replace(/^\*\./, ''); return d ? (check.checked ? `*.${d}` : d) : ''; };
                box.append(row);
                return input;
            };
            for (const x of value || []) addRow(x);
            if (!(value || []).length) addRow();
            read = () => [...box.querySelectorAll('.link-site-row')].map(r => r._entry()).filter(Boolean);
            extra = [box, h('button', { type: 'button', class: 'btn sm', text: 'Add a site', onclick: () => addRow().focus() }),
                h('div', { class: 'small muted', text: 'One link site a row, as narrow as you can (l.vendor.example rather than vendor.example). A phishing list\'s listing of the site itself, its www. or the domain above it then doesn\'t flag its links, in anyone\'s mail. A listing of an exact page on it always still does, and so does a listing of another of its subdomains (login.site.example) unless "Also pass over listings of its subdomains" is ticked: tick it only for a site whose subdomains are all its own (a mail service\'s click trackers), never for a big site where a lure can live on a subdomain. Not sites where anyone can put up a page, link shorteners or your own domains. Their links aren\'t called a well-known brand\'s look-alike either; a Safe (false alarm) answer on an email with a link called one adds its domain here.' })];
        } else if (key === 'allowDomains' || key === 'allowAddresses') {
            const ta = h('textarea', { rows: 8, spellcheck: 'false', autocapitalize: 'off', 'aria-label': key === 'allowDomains' ? 'Trusted senders: domains, one per line' : key === 'allowLinkDomains' ? 'Allowed link domains, one per line' : 'Trusted senders: addresses, one per line' });
            ta.value = (value || []).join('\n');
            read = () => ta.value;
            extra = [ta, h('div', { class: 'small muted', text: key === 'allowDomains' ? 'One domain per line, for example vendor.example; its subdomains count too. Not your own domains.'
                : key === 'allowLinkDomains' ? 'One link site per line, as narrow as you can (l.vendor.example rather than vendor.example); its subdomains count too. A phishing list\'s listing of its whole domain (or its www.) then doesn\'t flag its links, in anyone\'s mail; a listing of the exact page, or of another of its subdomains (login.site.example), still does. Not sites where anyone can put up a page, link shorteners or your own domains.'
                : 'One address per line, for example billing@vendor.example. Addresses in your own domains can be added.' })];
        } else if (key === 'retentionDays') {
            const input = h('input', { type: 'number', min: 14, max: 365, step: 1, value: String(value), 'aria-label': 'Days records are kept', class: 'num-input' });
            const note = h('div', { class: 'small muted' });
            const say = () => {
                const n = Math.round(Number(input.value));
                note.textContent = !(n >= 14 && n <= 365) ? 'From 14 to 365 days.'
                    : n < value ? `Records older than ${n} days are deleted over the next hours, the oldest first. They can't be brought back.`
                    : n > value ? `Records saved from now on are kept ${n} days. Those already saved keep their date (${value} days after they arrived).`
                    : 'Each record is deleted on its own date, that many days after its email arrived: the oldest go first, never all at once.';
            };
            input.addEventListener('input', say); say();
            read = () => Number(input.value);
            extra = [h('label', { class: 'inline' }, input, h('span', { text: 'days' })), note,
                h('div', { class: 'small muted', text: 'From 14 to 365. The dashboard shows up to 90 days. Keeping longer costs a little more storage: at 10,000 mailboxes, about $0.50 a month for 35 days and $6–7 for a year (docs/COSTS.md).' })];
        } else if (key === 'answersLogDays') {
            // (0.6.164) Health → Proposed weights' answers log (src/answers-log.js).
            const input = h('input', { type: 'number', min: 35, max: 365, step: 1, value: String(value), 'aria-label': 'Days answers are kept for Proposed weights', class: 'num-input' });
            const note = h('div', { class: 'small muted' });
            const say = () => {
                const n = Math.round(Number(input.value));
                note.textContent = !(n >= 35 && n <= 365) ? 'From 35 to 365 days.'
                    : n < value ? `Answers older than ${n} days are deleted from the log over the next hours. They can't be brought back.`
                    : n > value ? `The answers still in the log are kept until they are ${n} days old. Those already deleted (older than ${value} days) don't come back.`
                    : 'Each answer is deleted from the log on its own date, that many days after it was given.';
            };
            input.addEventListener('input', say); say();
            read = () => Number(input.value);
            extra = [h('label', { class: 'inline' }, input, h('span', { text: 'days' })), note,
                h('div', { class: 'small muted', text: 'From 35 to 365; 90 by default. Longer gives Health → Proposed weights more answers, so steadier weights; but the older answers may describe tricks phishing no longer uses, and they pull the proposal toward them. It changes only the proposal: no email is judged differently. Each entry is a few hundred bytes (no text, address or domain).' })];
        } else if (key === 'timeZone') {
            let zones = [];
            try { zones = Intl.supportedValuesOf('timeZone'); } catch (e) { /* an older browser: typed in */ }
            const input = zones.length ? h('select', { 'aria-label': 'Time zone' }, (zones.includes(value) ? zones : [value, ...zones]).map(z => h('option', { value: z, selected: z === value, text: z })))
                : h('input', { type: 'text', value, 'aria-label': 'Time zone', placeholder: 'America/New_York' });
            read = () => input.value;
            extra = [input, h('div', { class: 'small muted', text: 'The dashboard\'s days and the weekly summary use it at once (days already counted keep the day they were counted on). The nightly jobs move to it the next time deploy/install.sh runs.' })];
        }
        project.addEventListener('input', update); update();
        save.addEventListener('click', async () => {
            err.textContent = ''; save.disabled = true; acting++; const bt = busyStart();
            try {
                // (0.6.191) A setting kept as two keys (Re-check delivered mail) is saved one key after the other.
                let out = null;
                for (const [k, v] of twoKeys ? twoKeys(read()) : [[key, read()]]) {
                    const ticked = !!(agreeBox && agreeBox.querySelector('input').checked);
                    const o = await api('/api/policy', { method: 'POST', body: { key: k, value: v, projectId: project.value, agree: ticked, early: k === 'brakePerHour' && ticked } });
                    out = !out || (o.changed && !o.changed.unchanged) ? o : out;
                }
                toast(out.changed && out.changed.unchanged ? 'That is already the setting: nothing changed.' : 'Changed. It applies everywhere within 30 seconds.');
                if (key === 'retentionDays' && out.changed) { fitRanges(out.changed.value); $('#foot').textContent = $('#foot').textContent.replace(/deleted after \d+ days/, `deleted after ${out.changed.value} days`); }
                close(); render();
            } catch (e) { err.textContent = e.message; update(); }
            finally { acting--; busyEnd(bt); }
        });
        return h('div', { class: 'policy-form' }, extra,
            h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project),
            d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}.` }) : null,
            h('div', { class: 'actions' }, save, cancel), err);
    }

    // --- Settings → Retraining: the retraining export (off by default) ----------------------------------
    function trainingSettingCard(d) {
        const g = d.trainingExport || { enabled: false };
        const toggle = h('input', { type: 'checkbox', role: 'switch', checked: !!g.enabled, 'aria-label': 'Allow the retraining export' });
        toggle.addEventListener('change', async () => {
            acting++; const bt = busyStart();
            try { await api('/api/training-export/allow', { method: 'POST', body: { enabled: toggle.checked } }); toast(toggle.checked ? 'The retraining export is allowed (Health → Retraining examples).' : 'The retraining export is off.'); render(); }
            catch (e) { toggle.checked = !toggle.checked; toast(`Couldn't change it: ${e.message}`, { error: true }); } finally { acting--; busyEnd(bt); }
        });
        const facts = g.updatedBy ? `${g.enabled ? 'Allowed' : 'Turned off'} by ${g.updatedBy}, ${when(g.updatedAt)}.` : 'Off: nobody has allowed it.';
        return h('section', { class: 'card spaced' }, h('h2', { text: 'Retraining export' }),
            h('div', { class: 'sub', text: 'Lets dashboard admins download the emails an admin marked, with the people in them taken out, to retrain the AI model (Health → Retraining examples → Download for retraining; docs/RETRAINING.md). Each download reads those emails from Gmail at that moment: the file is the only copy, and Activity notes who downloaded it. Turn it on only while someone is preparing training examples.' }),
            h('label', { class: 'switch' }, toggle, h('span', { text: 'Allow the retraining export' })),
            h('div', { class: 'small muted', text: facts }));
    }

    // The tab's title shows how many things need you (the brake, held campaigns, users who took flagged
    // mail back); the Review item in the menu (and in the phone's tab bar), how many emails wait for review.
    // Read at most every 25 s, from the live updates' tick (paused or not, but not while the person is away) and
    // after an action.
    let pendingAt = 0, unreviewed = 0, suspiciousWaiting = 0, unreviewedEmails = 0, suspiciousEmails = 0, pendingSeen = false, olderWaiting = 0, olderMovedWaiting = 0;
    function showUnreviewed() {
        for (const badge of [$('#reviewCount'), $('#reviewCountTab')]) {
            if (!badge) continue;
            badge.hidden = !unreviewed; badge.textContent = num(unreviewed);
            badge.title = `${num(unreviewed)} item${unreviewed === 1 ? '' : 's'} to review (the copies of one email are one item)`;
        }
    }
    // (0.6.1) The brake, across the top of every page, for admins and moderators alike, until an admin resumes moving.
    function showBrake(on) {
        const b = $('#brakeBanner');
        if (!b || (b.hidden === !on && b.dataset.role === role)) return;
        b.hidden = !on;
        b.dataset.role = role;
        b.textContent = '';
        if (!on) return;
        b.append(h('span', { class: 'brake-icon', 'aria-hidden': 'true', text: '!' }),
            h('div', { class: 'grow' }, h('b', { text: 'Moving is paused by the brake. ' }),
                'Too many emails were moved within an hour, so emails the checks flag are not being moved to Spam: they stay in the Inbox. ',
                isModerator() ? h('b', { text: 'Contact an administrator.' }) : ['Contact an administrator; an administrator resumes moving on ', h('a', { href: '#/overview', text: 'Today' }), '.']));
    }
    // (0.6.40) New emails to review while Review is open: an empty queue reads them at once (no "Look again"), and a queue
    // being answered gets them added at its end, without moving the email open now.
    let reviewSyncedAt = 0;
    async function reviewArrived() {
        const m = /^#\/?review(?:\?(.*))?$/.exec(currentHash());
        if (!m || acting > 0 || popupOpen()) return;
        const queue = queueOf(new URLSearchParams(m[1] || ''));
        if (queue === 'promotional') return;
        const st = reviewStates[queue];
        if (!st || st.days !== days || !st.groups.length) { reviewStates[queue] = null; render({ quiet: true }); return; }
        try {
            reviewSyncedAt = Date.now();
            const d = await api(`/api/review?${q({ days: String(days), queue })}`);
            if (reviewStates[queue] !== st || acting) return;
            // (0.6.70) Emails answered meanwhile somewhere else (another tab, another admin) leave the list; only when the
            // answer holds the whole queue (the service sends at most 1,000 emails).
            let gone = 0;
            if (Array.isArray(d.keys) && (d.total || 0) <= d.keys.length) {
                const still = new Set(d.keys), answered = st.groups.flatMap(g => g.keys).filter(k => !still.has(k));
                gone = answered.length;
                forgetAnswered(answered);
            }
            const have = new Set(st.groups.flatMap(g => g.keys));
            const fresh = (d.groups || []).filter(g => !g.keys.some(k => have.has(k)));
            st.counts = d.counts || st.counts;
            if (fresh.length) st.groups.push(...fresh);
            if (fresh.length || gone) render({ quiet: true });
        } catch (e) { /* the next tick tries again */ }
    }
    // (0.6.211) The browser tab: the waiting count, the page's name, then the service's.
    let pendingTotal = 0, pageName = '';
    const showTitle = () => { document.title = `${pendingTotal ? `(${pendingTotal}) ` : ''}${pageName ? `${pageName} · ` : ''}S.P.R.U.C.E Mail Protection Service`; };
    async function refreshPending() {
        if (Date.now() - pendingAt < 25000) return;
        pendingAt = Date.now();
        try {
            const p = await api(`/api/pending?days=${days}`);
            const olderWas = olderWaiting;
            olderWaiting = p.older || 0; olderMovedWaiting = p.olderMoved || 0;
            if (olderWas !== olderWaiting && pendingSeen) reviewArrived();   // (0.6.50) an empty Review says so
            pendingTotal = p.total || 0; showTitle();
            const was = unreviewedEmails, wasSusp = suspiciousEmails;
            unreviewed = p.unreviewed || 0; suspiciousWaiting = p.suspicious || 0;
            // (0.6.92) The counts are items; a new copy of an item already listed is noticed by the emails' counts.
            unreviewedEmails = p.unreviewedEmails != null ? p.unreviewedEmails : unreviewed; suspiciousEmails = p.suspiciousEmails != null ? p.suspiciousEmails : suspiciousWaiting;
            showUnreviewed();
            if (pendingSeen && (was !== unreviewedEmails || wasSusp !== suspiciousEmails)) reviewArrived();
            else if (!pendingSeen && olderWaiting && /^#\/?review/.test(currentHash())) reviewArrived();
            pendingSeen = true;
            showBrake(!!p.brake);
        } catch (e) { /* the next tick tries again */ }
    }

    // "Read the directory again now" (Settings → Mailboxes; "Update group membership now" before 0.5.53): runs the
    // daily re-read of who is checked at once (the spruce-renew-watches job), and says when the directory was last
    // read and whether that reached the service.
    function renewBar(r) {
        if (!r) return null;
        const last = r.last;
        const status = !last ? null
            : last.error ? h('span', { class: 'muted small', text: `Couldn't read when the directory was last read: ${last.error}` })
            : !last.at ? h('span', { class: 'muted small', text: 'The directory hasn\'t been read yet.' })
            : last.code ? h('span', { class: 'renew-bad', text: `Directory last read ${when(last.at)}, but that didn't reach the service (Cloud Scheduler status ${last.code}): no mailbox is watched or checked. docs/INSTALL.md, Troubleshooting, "The jobs and notifications are refused".` })
            : h('span', { class: 'muted small', text: `Directory (who is checked) last read ${when(last.at)}: it reached the service.` });
        const button = r.available ? h('button', { class: 'btn', type: 'button', onclick: async (e) => {
            const b = e.currentTarget;
            b.disabled = true; acting++; const bt = busyStart();
            try {
                await api('/api/renew-watches', { method: 'POST', body: {} });
                toast('Asked: the group is read again within a minute. This page updates by itself.');
                setTimeout(() => { if (/mailboxes/.test(currentHash())) render({ quiet: true }); }, 10000);
            } catch (err) { toast(`Couldn't save that: ${err.message}`, { error: true }); b.disabled = false; }
            finally { acting--; busyEnd(bt); }
        } }, 'Read the directory again now') : null;
        return h('div', { class: 'renew' }, button, status);
    }

    // --- Mail → Moved back (0.6.268) -----------------------------------------------------------------
    // The emails readers took back to the Inbox themselves (out of Spam, or flagged mail they put there), so an admin can check
    // them: a reader who rescued real phishing may be about to click it. Not answered yet by default, the risky ones on top;
    // the same answers as Review, several at once (Phishing or Spam moves it back to the Spam folder in enforce mode).
    const MB_RISK = { high: ['Risky', 'flag', 'The AI moved it as phishing, or the rules scored it 5 or more'], spam: ['Spam', 'promo', 'It was moved as spam'], low: ['Low', 'inbox', 'A low score: likely a false alarm'] };
    const MB_ANSWER = { phishing: 'Answered Phishing', spam: 'Answered Spam', safe: 'Answered Safe', unclear: 'Answered Not sure' };
    async function movedBack(params) {
        const show = params.get('show') === 'all' ? 'all' : 'open';
        const d = await api(`/api/moved-back?days=${days}&show=${show}`);
        const selected = new Set(), boxes = [];
        const count = h('b', { text: '' });
        const bulkBar = h('div', { class: 'bulk-bar card', hidden: true });
        const changed = () => { bulkBar.hidden = !selected.size; count.textContent = `${num(selected.size)} selected`; };
        pageBusy = () => selected.size > 0;
        const box = (m) => {
            const c = h('input', { type: 'checkbox', 'aria-label': `Select the email from ${m.sender.address} to ${m.user}` });
            c.addEventListener('click', (e) => { e.stopPropagation(); if (c.checked) selected.add(m.key); else selected.delete(m.key); changed(); });
            c.addEventListener('keydown', (e) => e.stopPropagation());
            boxes.push([m, c]);
            return c;
        };
        const all = h('input', { type: 'checkbox', 'aria-label': 'Select every email listed' });
        all.addEventListener('change', () => { for (const [m, c] of boxes) { c.checked = all.checked; if (all.checked) selected.add(m.key); else selected.delete(m.key); } changed(); });
        const bulk = (action) => async (ev) => {
            const btnEl = ev.currentTarget; btnEl.disabled = true; acting++; const bt = busyStart('Saving your answers…');
            try { const done = await answerKeys([...selected], action); if (done) { toast(done.text, { undo: undoKeys(done.keys) }); selected.clear(); render(); } }
            catch (err) { toast(`Couldn't save your answers: ${err.message}`, { error: true }); } finally { btnEl.disabled = false; acting--; busyEnd(bt); }
        };
        bulkBar.append(count,
            ...['phishing', 'spam', 'false-alarm', 'unclear'].map(a => h('button', { class: `btn ${ANSWER[a].cls}`, type: 'button', title: ANSWER[a].help, onclick: bulk(a) }, ANSWER[a].label)),
            h('button', { class: 'linkbtn', type: 'button', onclick: () => { selected.clear(); all.checked = false; for (const [, c] of boxes) c.checked = false; changed(); } }, 'Clear'));
        const filter = h('select', { 'aria-label': 'Which emails' },
            h('option', { value: 'open', text: 'Not checked yet', selected: show === 'open' }), h('option', { value: 'all', text: 'All moved back', selected: show === 'all' }));
        filter.addEventListener('change', () => go(`#/movedback?${q({ show: filter.value })}`));
        const how = (m) => (m.movedHow === 'placed' ? 'Flagged; its reader put it in the Inbox' : 'Moved; its reader moved it back');
        return [pageHead('Moved back by readers'),
            h('p', { class: 'sub', text: `Emails the service moved (or flagged) that their readers took back to the Inbox themselves, in the last ${days} days: ${num(d.total)}, of which ${num(d.open)} not checked yet${d.openHigh ? ` (${num(d.openHigh)} risky)` : ''}. Check them in case one is real phishing: answering Phishing or Spam moves it back to the Spam folder${currentMode === 'enforce' ? '' : ' (in enforce mode)'}, and Safe confirms the reader was right.` }),
            h('div', { class: 'toolbar' }, filter, d.list.length ? h('label', { class: 'small select-all' }, all, ' Select all') : null),
            bulkBar,
            h('section', { class: 'card msg-table' }, clickTable([
                { name: '', get: m => box(m) },
                { name: 'Email', cls: 'trunc', sort: m => (m.subject || '').toLowerCase(), get: m => h('div', {}, h('div', { class: 'msg-subject', text: m.subject || '(subject not stored)' }), h('div', { class: 'muted small', text: `${m.sender.name ? `${m.sender.name} · ` : ''}${m.sender.address}` }), h('div', { class: 'muted small', text: `to ${m.user}` })) },
                { name: 'Came in as', get: m => h('div', { class: 'what-happened' }, h('span', { class: 'kind-slot' }, kindTag(originalKindOf(m))), h('span', { class: 'wh-pills' }, pill([how(m), 'released']))) },
                { name: 'Risk', sort: m => ({ high: 0, spam: 1, low: 2 })[m.risk], get: m => h('span', { class: `pill ${MB_RISK[m.risk][1]}`, title: MB_RISK[m.risk][2], text: MB_RISK[m.risk][0] }) },
                { name: 'Scores', num: true, sort: m => (m.score || 0) * 1000 + (m.ai || 0), get: m => h('div', { class: 'scores' }, h('div', { text: `AI ${m.ai === null ? '–' : pct(m.ai)}` }), h('div', { class: 'small muted', text: `rules ${m.score || 0}` })) },
                { name: 'Checked', sort: m => (m.answer ? 1 : 0), get: m => (m.answer ? h('span', { class: 'small', text: `${MB_ANSWER[m.answer]}${m.markedBy ? ` by ${m.markedBy}` : ''}` }) : h('span', { class: 'small muted', text: 'Not yet' })) },
                { name: 'Moved back', sort: m => m.movedBackAt || 0, get: m => h('span', { class: 'nowrap', text: when(m.movedBackAt) }) }
            ], d.list, m => go(`#/message?${q({ key: m.key })}`), show === 'open' ? 'Nothing to check: every email readers moved back has been answered.' : 'No reader moved an email back in this period.', m => (!m.answer && m.risk === 'high' ? 'row-alert' : '')))];
    }

    // --- Mail → Found later (0.5.35) -----------------------------------------------------------------
    // Emails already delivered and found to be phishing (or suspicious) later: when a phishing list added one
    // of their sites or senders, or on a second look an hour or a day after they arrived. One card per
    // campaign, with every copy: who got it, when, whether they had opened it, a link clicked (Link clicks),
    // and what was done.
    async function rechecked() {
        const d = await api(`/api/rechecked?days=${days}`);
        const cl = d.clickLogs || {};
        const outcomeOf = (c) => {
            if (c.released) return ['Moved back to the Inbox', 'released'];
            if (c.rechecked) return {
                moved: ['Moved to Spam', 'moved'], 'would-move': ['Would be moved (monitor mode)', 'would'],
                held: ['Left in the Inbox (a brake)', 'would'], 'not-in-inbox': [`Had already left the Inbox (${WHERE[c.where] || c.where})`, 'inbox'], flag: ['Suspicious, left in the Inbox', 'flag']
            }[c.outcome] || [c.outcome, ''];
            return c.state === 'moved' ? ['Moved to Spam on arrival', 'moved'] : c.action === 'would-move' ? ['Would move (on arrival)', 'would'] : ['Suspicious on arrival', 'flag'];
        };
        // (0.6.39) Short: the answer, and its time on a line of its own.
        const at = (ms, plain) => h('div', { class: plain ? 'nowrap' : 'small muted nowrap', text: `${dayOf(ms)}, ${new Date(ms).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}` });
        const openedOf = (c) => (c.opened === true ? (c.openedAt ? ['Yes', at(c.openedAt)] : 'Yes') : c.opened === false ? 'No' : c.rechecked ? '–' : 'Not known (moved on arrival)');
        const clickedOf = (c) => (c.clicked === true ? [h('b', { class: 'bad-text', text: 'Yes' }), c.clickedAt ? at(c.clickedAt) : null]
            : c.clicksCheckedAt ? h('span', { title: `Gmail's logs checked ${when(c.clicksCheckedAt)}`, text: 'None found' }) : !c.rechecked ? '–' : cl.on ? 'Not checked yet' : h('a', { href: '#/clicks', text: 'Not checked (Link clicks is off)' }));
        const group = (g) => h('section', { class: `card recheck-group${g.phishing ? ' bad' : ''}` },
            h('div', { class: 'card-head' },
                h('div', {}, h('h2', {}, g.phishing ? alertIcon('Phishing found after delivery') : null, ` ${g.subject || g.label || '(subject not stored)'}`),
                    h('div', { class: 'sub', text: `From ${g.sender && g.sender.name ? `${g.sender.name} <${g.sender.address}>` : (g.sender && g.sender.address) || 'an unknown sender'}` })),
                h('div', { class: 'actions' },
                    !g.seen && !isModerator() ? h('button', { class: 'btn small-btn', type: 'button', onclick: postButton('/api/rechecked/seen', () => ({ campaign: g.campaign }), () => 'Marked as seen: it is off this list until something new is found in it.') }, 'Mark as seen') : null,
                    g.seen ? h('span', { class: 'pill', title: 'It leaves this page 7 days after it was seen.', text: `${g.seenBy === 'answered' ? 'Answered' : 'Seen'} ${dayOf(g.seenAt)} · clears ${dayOf(g.seenAt + 7 * 86400000)}` }) : null,
                    h('a', { href: `#/messages?${q({ campaign: g.campaign })}`, text: 'Open the campaign' }))),
            h('p', { class: 'small' }, h('b', { text: `${g.reasons.join('; ')}. ` }), `First delivered ${when(g.firstReceived)}; re-checked ${when(g.lastRecheck)}.`),
            h('div', { class: 'grid kpis recheck-kpis' },
                kpi('People', num(g.people), `${num(g.rechecked)} re-checked`),
                kpi('Moved to Spam', num(g.moved), !g.moved && d.mode !== 'enforce' ? 'monitor mode: nothing moved' : ''),
                kpi('Opened', num(g.opened), 'before it was moved'),
                kpi('Link clicked', cl.on ? num(g.clicked) : '–', cl.on ? `Gmail's logs, ${num(g.clicksChecked)} checked` : 'Link clicks is off')),
            clickTable([
                { name: 'Recipient', get: c => c.user },
                { name: 'Delivered', get: c => at(c.receivedAt, true), sort: c => c.receivedAt || 0 },
                { name: 'Opened', get: c => openedOf(c) },
                { name: 'Link clicked', get: c => clickedOf(c) },
                { name: 'What happened', get: c => [pill(outcomeOf(c)), c.movedAt ? at(c.movedAt) : null] }
            ], g.copies, c => go(`#/message?${q({ key: c.key })}`), 'No copies.', c => (c.clicked ? 'row-alert' : '')));
        // (0.6.17) Listings marked as seen leave the page (a link shows them again) until something new is found in them.
        // (0.6.43) An answered email counts as seen; a seen listing is gone 7 days later (the service leaves it out).
        const fresh = d.groups.filter(g => !g.seen), seenGroups = d.groups.filter(g => g.seen);
        const seen = fresh.length && !isModerator() ? postButton('/api/rechecked/seen', () => ({}), () => 'Marked as seen: they are off this list, and the banners on Today and Messages are gone, until something new is found.') : null;
        const shown = h('div', {}, fresh.map(group));
        const more = seenGroups.length ? h('button', { class: 'linkbtn', type: 'button', text: `Show the ${num(seenGroups.length)} seen (answered or marked seen; each clears 7 days later)` }) : null;
        if (more) more.addEventListener('click', () => { more.remove(); seenGroups.forEach(g => shown.appendChild(group(g))); });
        return [h('h1', { text: 'Found later' }),
            h('p', { class: 'sub', text: 'Emails already delivered to an Inbox and found later to be phishing or suspicious: when a phishing list added one of their sites or senders, when the look-alike watch found a domain imitating yours that they came from, reply to or link to (or an admin marked one a threat), after an update that changed how email is checked, or on a second look an hour and a day after they arrived. Each is checked again in full, and moved as it would have been on arrival.' }),
            h('section', { class: 'card' }, h('dl', { class: 'kv' },
                kvRow('Re-checking', d.recheck ? `On (Settings → Policy): emails of the last ${num(d.recheckDays)} days are looked for when a phishing list adds one of their sites or senders, or a look-alike of your domain is found or marked a threat (Settings → Look-alikes); suspicious mail is looked at again an hour and a day after it arrived.` : 'Off (Settings → Policy): mail is checked once, when it arrives.'),
                d.recheck ? kvRow('After updates', d.afterUpdateHours ? `An update that changes how email is checked re-checks the mail of the last ${num(d.afterUpdateHours)} hours still in the Inbox, newest first (at most ${num(d.afterUpdateMax)}); one that only changes the dashboard, wording or documentation re-checks nothing.`
                    + (d.updateSweep ? ` Last: version ${d.updateSweep.version}, ${when(d.updateSweep.startedAt)}: ${num(d.updateSweep.queued)} emails ${d.updateSweep.doneAt ? 'checked again' : 'queued so far, more each hour'}.` : '') : 'Off: updates check nothing again (for IT: RECHECK_AFTER_UPDATE_HOURS is 0).') : null,
                kvRow('Link clicks', h('span', {}, cl.on ? `On: Gmail's logs are read (as ${cl.admin || 'DIRECTORY_ADMIN'}) for who opened each email and clicked a link in it. ` : 'Off: whether each email had been opened comes from Gmail\'s unread mark when it was re-checked; clicks aren\'t known. ', h('a', { href: '#/clicks', text: 'Settings → Link clicks' }))),
                d.queued ? kvRow('Waiting', `${num(d.queued)} emails to be checked again at the next hourly run.`) : null,
                d.seenAt ? kvRow('Last marked seen', when(d.seenAt)) : null),
                seen ? h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: seen }, 'Mark all as seen')) : null),
            fresh.length ? shown : h('section', { class: 'card' }, h('div', { class: 'empty', text: d.groups.length ? 'Nothing new: everything found after delivery has been answered or marked as seen.' : `Nothing was found after delivery in the last ${days} days.` })),
            fresh.length ? null : shown, more ? h('p', {}, more) : null];
    }

    // --- Settings → Look-alikes (0.5.36) -----------------------------------------------------------------
    // Domains made to pass for yours, found by the look-alike watch, and an admin's mark on each.
    const changingLookalikes = new Set();   // (0.5.63) marked domains whose mark is being changed
    async function lookalikes() {
        const d = await api('/api/lookalikes');
        const STATUS = { new: ['New: a strong sign in mail', 'moved'], threat: ['A threat: a strong sign', 'moved'], baseline: ['There before the watch: a small sign', 'would'],
            ours: ['The district\'s own: no sign', 'inbox'], harmless: ['Someone else\'s, harmless: no sign', 'inbox'] };
        // (0.5.63) A domain an admin marked shows a Change button; the choices come back only when it is clicked.
        const mark = (e) => {
            if (e.by && !changingLookalikes.has(e.domain)) {
                return h('button', { class: 'btn', type: 'button', 'aria-label': `Change how ${e.domain} counts`, onclick: () => { changingLookalikes.add(e.domain); render(); } }, 'Change');
            }
            const cancel = e.by ? h('button', { class: 'btn', type: 'button', onclick: () => { changingLookalikes.delete(e.domain); render(); } }, 'Cancel') : null;
            const choices = [['ours', 'It\'s ours'], ['harmless', 'Harmless'], ['threat', 'A threat'], ['watch', 'Watch as found']].filter(([k]) => k !== e.status && !(k === 'watch' && (e.status === 'new' || e.status === 'baseline')));
            const sel = h('select', { 'aria-label': `Mark ${e.domain}` }, choices.map(([k, l]) => h('option', { value: k, text: l })));
            return h('div', { class: 'mark-lookalike' }, sel, confirmForm('Mark', '/api/lookalikes/mark', () => ({ domain: e.domain, status: sel.value }), (o) => { changingLookalikes.delete(e.domain); return `${o.entry.domain}: ${(STATUS[o.entry.status] || [o.entry.status])[0]}.${o.recheck && o.recheck.queued ? ` ${o.recheck.queued} delivered ${o.recheck.queued === 1 ? 'email' : 'emails'} from it, replying to it or linking to it will be checked again within the hour.` : ''}`; }), cancel);
        };
        const pass = !d.on ? 'Off (LOOKALIKE_WATCH=off).' : !d.candidates ? 'Starting: the first names are asked at the next hourly run.'
            : `${num(d.candidates)} look-alike names of ${d.orgDomains.join(', ')} are asked of Cloudflare's public DNS once a day, about 80 an hour. ${d.cursor < d.candidates ? `This pass: ${num(d.cursor)} of ${num(d.candidates)} asked.` : `Last full pass ${when(d.lastPassAt)}.`}${d.baselineDone ? '' : ' The first pass takes stock: what exists already is listed without an alert.'}`;
        const fresh = d.found.filter(e => e.status === 'new' && !e.gone);
        const laState = d.on ? 'on' : 'off';
        return [serviceTitle('Look-alikes', laState, d.on ? 'watching for domains like yours' : 'not watching'),
            h('p', { class: 'sub', text: 'Domains made to pass for yours (a letter left out or swapped, another ending, "-k12" or "schools" added…), found when they are registered: payroll and vendor fraud start with one. Mail from them, replies to them and links to them count as signs.' }),
            fresh.length ? h('div', { class: 'alert critical', role: 'alert' }, alertIcon('Alert'), h('div', { class: 'grow' }, h('b', { text: `${fresh.length === 1 ? 'A new look-alike was' : `${num(fresh.length)} new look-alikes were`} registered: ${fresh.map(e => e.domain).join(', ')}.` }),
                ` Mail from ${fresh.length === 1 ? 'it' : 'them'} is a strong sign. If the district registered ${fresh.length === 1 ? 'it' : 'one'} itself, mark it "It's ours".`)) : null,
            h('section', { class: 'card' }, h('dl', { class: 'kv' },
                kvRow('The watch', pass),
                // (0.6.162) Settings → Policy → Certificate logs: the second source, when on.
                kvRow('Certificate logs', ((c) => (!c || !c.on ? h('span', {}, 'Off: only the DNS names above are asked. ', h('a', { href: '#/settings', text: 'Settings → Policy → Certificate logs' }))
                    : `On: crt.sh (the public Certificate Transparency logs) is asked once a day for certificates naming ${(c.labels || []).join(', ') || 'your domain\'s name'}; a domain whose own name imitates yours is listed here, "found in certificate logs". ${c.lastAt ? `Last answer ${when(c.lastAt)}` : 'Not asked yet'}${c.error ? `; the last try failed (${c.error}), tried again within the hour` : ''}. ${num(c.found || 0)} on the list were seen there.`))(d.certWatch)),
                kvRow('How it counts', 'New (registered since the watch began, or in the last 30 days) or marked a threat: the sender\'s domain 5, the reply address 5, a link 4 (strong evidence). There before the watch: 3, 3, 2. The district\'s own, or harmless: nothing.'),
                kvRow('What is sent', `Only the look-alike names, to Cloudflare's public resolver (cloudflare-dns.com); a registry's date for each one found (RDAP)${d.certWatch && d.certWatch.on ? '; your domain\'s name, to crt.sh, once a day' : ''}. Nothing about any email.`))),
            h('section', { class: 'card' }, h('h2', { text: `Found (${num(d.found.length)})` }),
                d.found.length ? dataTable([
                    { name: 'Domain', get: e => h('div', {}, h('span', { class: 'list-name' }, e.status === 'new' && !e.gone ? alertIcon('New') : null, e.domain),
                        // (0.6.162) found (or also seen) in the certificate logs: the certificate's names and date
                        e.ct ? h('div', { class: 'small muted', text: `${e.source === 'ct' ? 'Found in certificate logs' : 'Also in certificate logs'}${e.ct.names && e.ct.names.length ? `: ${e.ct.names.join(', ')}` : ''}${e.ct.issued ? ` (issued ${dayOf(e.ct.issued)})` : ''}` }) : null) },
                    { name: 'Found', get: e => h('span', { class: 'nowrap', text: dayOf(e.first) }), sort: e => e.first || 0 },
                    { name: 'Registered', get: e => (typeof e.ageDays === 'number' ? `${num(e.ageDays)} day${e.ageDays === 1 ? '' : 's'} before` : 'not known'), sort: e => (typeof e.ageDays === 'number' ? e.ageDays : -1) },
                    { name: 'Has', get: e => [e.mx ? 'Mail' : '', e.web ? 'Website' : ''].filter(Boolean).join(', ') || 'Nothing yet' },
                    { name: 'Counts as', get: e => (e.gone ? `Gone (no longer registered, ${when(e.gone)})` : h('div', {}, pill(STATUS[e.status] || [e.status, '']), e.by ? h('div', { class: 'small muted', text: `marked by ${e.by}, ${when(e.at)}` }) : null)) },
                    { name: '', get: e => (e.gone ? null : h('div', { class: 'row-action' }, mark(e))) }
                ], d.found, e => (e.status === 'new' && !e.gone ? 'row-alert' : '')) : h('div', { class: 'empty', text: d.candidates ? 'None of the look-alike names exists.' : 'Nothing asked yet.' })),
            d.demoProjectId ? h('p', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}.` }) : null];
    }

    // --- Settings → Spamhaus, Settings → abuse.ch (0.5.37; optional, off by default) ---------------------
    const OPTIONAL = {
        spamhaus: {
            title: 'Spamhaus', label: 'Spamhaus',
            sub: 'Spamhaus\'s free Data Query Service: its Domain Blocklist (DBL) and Zero Reputation Domains (ZRD), looked up for each email\'s sender domain and link sites. Off by default. It needs a free DQS key from Spamhaus.',
            benefits: [
                ['The Domain Blocklist. ', 'Domains Spamhaus has seen in phishing, malware, botnet control and spam, kept up to date around the clock: a link to a phishing or malware domain is dangerous, and a sender domain on it is strong evidence.'],
                ['Brand-new domains. ', 'Zero Reputation Domains: a domain first seen on the internet in the last 24 hours. Phishing sites are usually that new; a sender or link domain that new is a sign.'],
                ['Hacked real sites. ', 'The DBL marks legitimate domains being abused for phishing or malware right now, which the age and look-alike checks can\'t tell.']],
            costs: (o) => `Costs: none. Spamhaus's free use is for non-commercial small organizations, at most 100,000 lookups a day; the service stops for the day at ${num(o.dailyMax || 90000)} (SPAMHAUS_DAILY_MAX), and each name is looked up once an hour at most (a campaign's copies share it; each costs 2 lookups, DBL and ZRD). Spamhaus works on a "know your client" basis: confirm with them that your district qualifies, with its own key. Each lookup sends the site's name, with the key, to Spamhaus's DNS servers through Google's resolver; nothing else about the email.`,
            steps: [['Ask for a ', ['free Spamhaus Data Query Service account', 'https://www.spamhaus.com/data-access/free-data-query-service/'], ' with the district\'s name and a work address, and read its ', ['fair use policy', 'https://www.spamhaus.com/terms-of-use-fair-use-policy-for-free-data-query-service/'], '. Spamhaus checks who you are before it approves the account.'],
                ['Once approved, sign in to Spamhaus\'s portal and open Blocklists via DNS Query → Datasets and access. Under Access, the Query Key (26 letters and digits) must say Enabled; if there is none, press Generate.'],
                ['Wait up to an hour. A new key takes that long to sync across all of Spamhaus\'s servers; until then some of them refuse it, and Test and save the key (above) may say "Spamhaus refused the lookup: its servers don\'t know this key yet". That is expected: try again later.'],
                ['Copy the key and paste it in Add the key, above, with the Google Cloud project ID; leave "Turn Spamhaus on once the key works" ticked; press Test and save the key. It is tried with Spamhaus first (a lookup of Spamhaus\'s own test entry, dbltest.com; a refusal is asked again a few times, in case one server doesn\'t know the key yet). Only a key that works is saved.'],
                ['The badge beside the title turns green: "Service is on". The Lookups line says when Spamhaus last answered.'],
                ['Paste the key only here: never in email or chat. If it ever was, press Generate in Spamhaus\'s portal for a new one, wait up to an hour, and save the new one here (the old one stops working).']],
            keyNote: 'A new Spamhaus key can take up to an hour to sync across Spamhaus\'s servers. Until then, Test and save may say "Spamhaus refused the lookup: its servers don\'t know this key yet": that is expected. Wait, then try again. A refused lookup is asked again a few times, so a key that has reached some of the servers often works sooner.',
            placeholder: 'DQS key'
        },
        abusech: {
            title: 'abuse.ch', label: 'abuse.ch',
            sub: 'abuse.ch\'s URLhaus (links spreading malware), ThreatFox (malware sites and control servers) and MalwareBazaar\'s recent files (fingerprints of the malware of the past 48 hours), downloaded with your free abuse.ch key and matched like the phishing lists. Off by default. The same key also lets Inspect the attachments ask MalwareBazaar about any file.',
            benefits: [
                ['Malware links. ', 'URLhaus lists the links spreading malware right now (fake invoices, "view document" downloads), which the phishing lists mostly don\'t cover.'],
                ['Malware sites. ', 'ThreatFox lists domains and links of malware campaigns reported by security researchers.'],
                ['Malware files. ', 'MalwareBazaar\'s recent files (0.6.217): an attached file whose fingerprint (SHA-256) is on the last 48 hours\' list is known malware, whatever its name. Matched here; no file, and nothing about any email, is sent.'],
                ['Delivered mail too. ', 'Like the phishing lists, what a download adds is looked for in mail already delivered (Mail → Found later).'],
                ['MalwareBazaar: known malware files. ', 'With the key saved, Inspect the attachments (an email\'s window) also asks MalwareBazaar whether each file is known malware, with its malware family. Only the file\'s fingerprint (SHA-256) is sent, never the file. This works while the key is saved, whether the lists above are on or off.']],
            costs: () => 'Costs: none (abuse.ch\'s data is free for non-commercial use with a key). The lists are downloaded once a day for the whole district, with the key; nothing about any email is sent to abuse.ch. MalwareBazaar is asked only when an admin inspects an email\'s attachments, with each file\'s fingerprint alone; its answers are remembered by fingerprint (a known file for a day, a file not known for an hour).',
            steps: [['Sign in at ', ['abuse.ch\'s authentication portal', 'https://auth.abuse.ch/'], ' (with a Google, Microsoft, GitHub or LinkedIn account) and copy your Auth-Key from your profile.'],
                ['Paste it below with the project ID: it is tried with abuse.ch first (one small download).']],
            placeholder: 'Auth-Key'
        },
        // (0.6.132) Lumu Defender: the district's own incidents (src/intel/lumu.js)
        lumu: {
            title: 'Lumu', label: 'Lumu',
            sub: 'The domains and server addresses of your district\'s own Lumu Defender incidents (phishing, malware, command and control, DGA, mining: malicious infrastructure Lumu saw your network contact), fetched with your Lumu Defender API key, kept until an admin removes them, and matched against every email\'s links, sender and headers. Off by default.',
            benefits: [
                ['Your own network\'s threats. ', 'A domain Lumu caught a device of yours contacting is dangerous in every email: a link to it, a sender from it, replies asked to it.'],
                ['The email behind a click. ', 'When someone clicks a phishing link and Lumu catches the contact, the same email is found and checked again in every mailbox (Mail → Found later), within minutes.'],
                ['Within minutes. ', 'Fetched every 10 minutes while mail arrives, and at least hourly. Spam incidents and muted ones aren\'t used.'],
                ['Kept for good. ', 'What an incident named keeps counting after the incident is closed in Lumu, until an admin removes it here (History, below). The incidents of the last 175 days, closed ones too, are looked through once.'],
                ['In the headers too. ', 'Domains and server addresses are matched against the whole header: Reply-To, Return-Path, signatures, Message-ID and every server the email passed through.']],
            costs: () => 'Costs: none here (it uses your Lumu Defender subscription; the Defender API comes with Lumu Defender). The service asks Lumu for your open incidents at most every 10 minutes for the whole district, with the key (Lumu allows 50 requests a minute and 10,000 a day); nothing about any email is sent to Lumu. Lumu\'s data is never used to train the AI model.',
            steps: [['Sign in to the ', ['Lumu Portal', 'https://portal.lumu.io/'], ' as a company administrator.'],
                ['Open the Defender menu (or Integrations) and copy the company\'s Defender API key. Revoking it there makes a new one: then save the new one here.'],
                ['Paste it above with the project ID: it is tried with Lumu first (a request for one open incident). Lumu refusing it (401), or a plan without the Defender API (403), is said plainly; only a key that works is saved.'],
                ['The incidents are fetched within 10 minutes; the Incidents line (Status, above) shows how many domains they hold and when they were last checked.']],
            placeholder: 'Defender API key'
        },
        // (0.6.199) The FTC's Do Not Call complaints: numbers reported as unwanted callers (src/intel/ftc.js)
        ftc: {
            title: 'Reported phone numbers', label: 'FTC reported numbers', always: true,
            sub: 'The business phone numbers people reported as unwanted callers in the last 30 days: the FCC\'s unwanted-call complaints (downloaded once a day, no key needed) and, with a free api.data.gov key, the FTC\'s Do Not Call complaints. A "call this number" email that gives one of them gets a warning sign (2 points, 3 when both lists name it).',
            benefits: [
                ['Scam call centers. ', 'The "your order is confirmed, call us to cancel" emails give a number that is new each week; the same numbers are often reported by people they called.'],
                ['Only the numbers. ', 'Each day\'s complaints are downloaded once; only the company numbers and how often each was reported are kept, never the other details (the caller\'s city and state, the subject).'],
                ['Never your mail. ', 'Nothing from any email is sent to the FTC: the numbers are matched here, from the downloaded list.'],
                ['Unverified. ', 'Neither the FTC nor the FCC checks the complaints, and people sometimes name a real company\'s number that a scammer used. So a reported number adds a sign, never a verdict on its own; your Known phone numbers (Settings → Sender lists) are never counted.']],
            costs: () => 'Costs: none. The FCC\'s list is one small download a day (about 150 KB), without a key. The FTC\'s key is free; api.data.gov allows about 1,000 requests an hour, and the hourly job uses a few dozen. The FTC\'s last 30 days fill in over the first days; after that each new day is downloaded within a few hours.',
            steps: [['Ask for a key at ', ['api.data.gov/signup', 'https://api.data.gov/signup/'], ' (a name and an email address; a shared mailbox of the district is fine). The key arrives by email at once.'],
                ['Paste it above with the project ID: it is tried with the FTC\'s API first (one complaint of two days ago).'],
                ['The Downloaded line (Status, above) shows how many of the last 30 days are complete and how many numbers they hold.']],
            placeholder: 'api.data.gov key'
        },
        // (0.6.210) AlienVault OTX: known-malware lookups of a file's fingerprint, for Inspect the attachments (src/intel/hash-lookup.js)
        otx: {
            title: 'AlienVault OTX', label: 'OTX', always: true, keyRow: 'Key', lookupsRow: 'Lookups', removeWords: 'Stops the lookups',
            unsavedWords: 'Not used: no key saved.',
            sub: 'AlienVault Open Threat Exchange: community reports of malware and attacks. When you inspect an email\'s attachments, each file\'s fingerprint is looked up there, and a file it knows is marked Dangerous, with how many reports name it. In use while a key is saved; no key, no lookups.',
            benefits: [
                ['Known malware files. ', 'A file security researchers have already reported is named as such, with its malware family where the reports give one.'],
                ['Only a fingerprint. ', 'Only each file\'s SHA-256 is sent, never the file, its name or anything of the email; and only when an admin inspects an email\'s attachments.'],
                ['Not a verdict on unknown files. ', 'A file neither knows may simply be new: the inspection\'s own checks still apply, and "not known" never means safe.']],
            costs: () => 'Costs: none (an OTX account and its key are free). Lookups happen only when an admin inspects an email\'s attachments, one per file. Answers are remembered in the service\'s own database, by fingerprint only: a known file for a day, a file not known for an hour.',
            steps: [['Sign up or sign in at ', ['otx.alienvault.com', 'https://otx.alienvault.com/'], ' (a shared mailbox of the district is fine).'],
                ['Open Settings (your name, top right) and copy the OTX Key (64 letters and digits).'],
                ['Paste it above with the project ID: it is tried with OTX first (who the key belongs to).']],
            placeholder: 'OTX Key'
        }
    };
    async function optionalPage(id) {
        const d = await settingsData();
        const def = OPTIONAL[id], o = (d.optional || {})[id] || {}, hl = o.health;
        const link = (text, href) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', text });
        const keyText = o.saved ? `Saved by ${o.saved.by}, ${when(o.saved.at)}. It is kept in Secret Manager and never shown here again.`
            : !o.available ? 'Can\'t be saved here yet: this installation needs bash deploy/upgrade.sh from Cloud Shell once (it sets up Secret Manager for the key).' : 'None saved.';
        const working = def.always && !o.saved ? (def.unsavedWords || 'The FTC\'s list isn\'t used: no key saved (the FCC\'s is used without one).') : !o.on ? 'Off.' : !o.saved ? 'On, but no key is saved.' : hl && !hl.ok ? `${def.label} refused (${when(hl.at)}): ${hl.error}` : hl ? `Working: last answer ${when(hl.at)}.` : 'On: nothing asked yet.';
        const bad = o.on && (!o.saved || (hl && !hl.ok)) && !(def.always && !o.saved);
        const sw = def.always ? null : o.on ? confirmForm('Turn off', '/api/policy', () => ({ key: id, value: false }), () => `${def.label} is off (within 30 seconds everywhere).`)
            : o.saved ? confirmForm('Turn on', '/api/policy', () => ({ key: id, value: true }), () => `${def.label} is on (within 30 seconds everywhere).`) : h('div', { class: 'small muted', text: 'Save a key below first.' });
        const keyInput = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: def.placeholder, 'aria-label': `${def.label} key`, 'data-lpignore': 'true', 'data-1p-ignore': 'true' });
        const turnOn = h('input', { type: 'checkbox', checked: !o.on });
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const save = h('button', { class: 'btn primary', type: 'button', disabled: true }, o.saved ? 'Test and replace the key' : 'Test and save the key');
        const ready = () => { save.disabled = !keyInput.value.trim() || !project.value.trim(); };
        keyInput.addEventListener('input', ready); project.addEventListener('input', ready);
        save.addEventListener('click', async () => {
            err.textContent = ''; save.disabled = true; acting++; const bt = busyStart();
            const apiKey = keyInput.value;
            keyInput.value = '';                                  // (not left in the page)
            try {
                const out = await api('/api/keys/save', { method: 'POST', body: { id, apiKey, projectId: project.value, turnOn: !o.on && turnOn.checked } });
                toast(`${out.tested ? `${def.label} accepted the key. ` : ''}It is saved in Secret Manager${out.turnedOn ? `, and ${def.label} is on` : ''}.`);
                render();
            } catch (e) { err.textContent = e.message; ready(); }
            finally { acting--; busyEnd(bt); }
        });
        const quota = id === 'ftc' ? [o.fcc ? kvRow('FCC complaints', o.fcc.at ? `${num(o.fcc.numbers)} numbers named in the last ${num(o.fcc.days)} days, downloaded ${when(o.fcc.at)}${o.fcc.error ? `; the last try failed (${o.fcc.error}), tried again within 3 hours` : ''}` : o.fcc.error ? `Not downloaded yet: ${o.fcc.error} (tried again within 3 hours)` : 'Not downloaded yet: within the hour.') : null,
                o.data && o.saved ? kvRow('FTC complaints', `${num(o.data.complete)} of the last ${num(o.data.days)} days complete; ${num(o.data.numbers)} reported numbers`) : null]
            : id === 'spamhaus' && o.quota ? kvRow('Lookups today', `${num(o.quota.today)} of ${num(o.quota.max)} (${o.quota.stopped ? 'stopped for the day: the rest of today\'s mail isn\'t looked up with Spamhaus' : 'the day\'s limit'}).`)
            : (id === 'abusech' || id === 'lumu') && (o.lists || []).length ? kvRow(id === 'lumu' ? 'Incidents' : 'Lists', h('ul', { class: 'plain-list' }, o.lists.map(l => h('li', {}, l.missed ? alertIcon('Missed its download') : null,
                `${l.name}: ${l.off ? 'not used (off)' : l.error ? `last download failed (${l.error})` : l.updated ? (id === 'lumu' ? `${num(l.count)} ${l.kind === 'ip' ? 'server address' : 'domain'}${l.count === 1 ? '' : (l.kind === 'ip' ? 'es' : 's')} counting (History, below), checked ${when(Math.max(l.updated, l.lastAttempt || 0))}` : `${num(l.count)} entries, downloaded ${when(l.updated)}`) : 'not fetched yet'}`))))
            : null;
        // (abuse.ch: also one of its lists that missed its download)
        const optState = optionalState(d, id);
        return [serviceTitle(def.title, optState, SERVICE_WORDS[optState]), h('p', { class: 'sub', text: def.sub }),
            bad ? h('div', { class: 'alert critical', role: 'alert' }, alertIcon('Alert'), h('div', { class: 'grow' }, h('b', { text: `${def.label} is on, but it isn't working. ` }), working)) : null,
            h('section', { class: 'card optional-note' }, h('h2', { text: 'Optional: the service works without it' }),
                h('div', { class: 'sub', text: `S.P.R.U.C.E doesn't need ${def.label} to protect your mail: every email still gets the rule checks, the AI model, Cloudflare's check, the phishing lists, the site-age check and the look-alike watch. Turned on, it adds:` }),
                h('ul', { class: 'benefits' }, def.benefits.map(([b, t]) => h('li', {}, h('b', { text: b }), t))),
                h('div', { class: 'small muted', text: def.costs(o) })),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Status' }), h('dl', { class: 'kv' },
                def.always ? null : kvRow(def.label, o.on ? 'On' : 'Off'), kvRow(def.keyRow || (def.always ? 'FTC key' : 'Key'), keyText), kvRow(def.lookupsRow || (def.always ? 'FTC lookups' : 'Lookups'), working), quota,
                // (0.6.216) The lookup services' remembered answers, and MalwareBazaar's place under abuse.ch.
                (() => { const rem2 = (d.optional || {}).remembered || {}; const n = (x) => ((x || 0) > 2000 ? '2,000+' : num(x || 0)), one = (x) => ((x || 0) === 1 ? '' : 's');
                    return id === 'abusech' ? kvRow('MalwareBazaar', o.saved
                        ? `Can be asked: Inspect the attachments (an email's window) looks up each file's fingerprint (SHA-256) with this key. ${n(rem2.malwareBazaar)} answer${one(rem2.malwareBazaar)} remembered now (a known file for a day, one not known for an hour).`
                        : 'Not asked: no key saved, so Inspect the attachments skips it.')
                    : id === 'otx' ? kvRow('Remembered', `${n(rem2.otx)} fingerprint${one(rem2.otx)} answered and remembered now (a known file for a day, one not known for an hour).`)
                    : id === 'spamhaus' ? kvRow('Remembered', `${n(rem2.spamhaus)} domain${one(rem2.spamhaus)} answered and remembered now, by one-way hash (an hour each; a re-check may use one for up to 6 hours).`)
                    : null; })(),
                kvRow('Changes', 'Each needs the Google Cloud project ID, applies everywhere within 30 seconds, and is noted in Health → Activity → What admins did. The key refused is an alert: the admins are emailed.')),
                h('div', { class: 'actions' }, sw)),
            o.available ? h('section', { class: 'card spaced' }, h('h2', { text: o.saved ? 'Replace the key' : 'Add the key' }),
                h('div', { class: 'sub', text: `Paste the key. It is tried with ${def.label} first; only a key that works is saved, in Secret Manager. It is never kept in the dashboard's records, shown here again, or written to the logs. Saving a new key destroys the old one.` }),
                def.keyNote ? h('div', { class: 'alert warning key-note', role: 'note' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '⏳' }), h('div', { class: 'grow', text: def.keyNote })) : null,
                h('div', { class: 'policy-form sb-form' },
                    h('label', { class: 'project' }, h('span', { text: 'Key' }), keyInput),
                    o.on || def.always ? null : h('label', { class: 'choice' }, turnOn, h('span', { text: `Turn ${def.label} on once the key works` })),
                    h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project),
                    d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}; any well-formed key is accepted, and nothing is sent anywhere.` }) : null,
                    h('div', { class: 'actions' }, save), err),
                o.saved ? h('div', { class: 'spaced-top' }, h('h3', { text: 'Remove the key' }),
                    h('div', { class: 'small muted', text: `${def.always ? (def.removeWords || 'Stops the downloads') : `Turns ${def.label} off`} and destroys every copy of the key in Secret Manager.` }),
                    confirmForm('Remove the key', '/api/keys/remove', () => ({ id }), () => `The key was removed, and ${def.label} is off.`)) : null) : null,
            id === 'lumu' ? await lumuHistorySection() : null,
            h('section', { class: 'card spaced' }, h('h2', { text: 'Getting a key' }),
                h('ol', { class: 'steps' }, def.steps.map(parts => h('li', {}, parts.map(x => (Array.isArray(x) ? link(x[0], x[1]) : x))))))];
    }
    // (0.6.170) Settings → Lumu → History: every domain and server address Lumu's incidents have named, kept until an admin
    // removes it here (src/intel/lumu-history.js); a removed one can be put back.
    async function lumuHistorySection() {
        let d;
        try { d = await api('/api/lumu/history'); } catch (e) { return null; }
        if (!d.available) return null;
        const all = d.entries || [];
        const counting = all.filter(e => !e.removed), removed = all.filter(e => e.removed);
        const bf = d.backfill;
        const filter = h('input', { type: 'search', placeholder: 'Find a domain or address', 'aria-label': 'Find in Lumu\'s history' });
        const value = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'bad-site.example or 198.51.100.7', 'aria-label': 'Domain or server address' });
        const action = h('select', { 'aria-label': 'Remove or put back' }, h('option', { value: 'remove', text: 'Remove (stops counting)' }), h('option', { value: 'restore', text: 'Put back (counts again)' }));
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const go = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Apply');
        const ready = () => { go.disabled = !value.value.trim() || !project.value.trim(); };
        value.addEventListener('input', ready); project.addEventListener('input', ready);
        go.addEventListener('click', async () => {
            err.textContent = ''; go.disabled = true; acting++; const bt = busyStart();
            try {
                const out = await api('/api/lumu/history', { method: 'POST', body: { action: action.value, value: value.value, projectId: project.value } });
                toast(!out.changed ? 'Nothing to change: it already was.' : action.value === 'remove' ? `${value.value.trim()} no longer counts.` : `${value.value.trim()} counts again; delivered mail is looked through for it.`);
                render();
            } catch (e) { err.textContent = e.message; ready(); }
            finally { acting--; busyEnd(bt); }
        });
        const state = (e) => (e.removed ? `Removed by ${e.removed.by}, ${when(e.removed.at)}` : e.open ? 'Open incident' : 'Incident closed (still counts)');
        const cols = [{ name: 'Domain or address', get: e => e.value }, { name: 'Kind', get: e => (e.kind === 'ip' ? 'Server address' : 'Domain') },
            { name: 'Types', get: e => (e.types || []).join(', ') || '—' }, { name: 'First named', get: e => when(e.first) }, { name: 'Last named', get: e => when(e.last) },
            { name: 'Incidents', num: true, get: e => num(e.incidents) }, { name: 'State', get: state }];
        const MAX_SHOWN = 500;
        const holder = h('div', {});
        const draw = () => {
            const q = filter.value.trim().toLowerCase();
            const rows = all.filter(e => !q || e.value.includes(q));
            holder.replaceChildren(...[rows.length ? dataTable(cols, rows.slice(0, MAX_SHOWN), e => (e.removed ? 'muted' : '')) : h('div', { class: 'small muted', text: all.length ? 'None match.' : 'Nothing yet: Lumu\'s incidents are added here as they are fetched.' }),
                rows.length > MAX_SHOWN ? h('div', { class: 'small muted', text: `The first ${MAX_SHOWN} of ${num(rows.length)} shown; find one above.` }) : null].filter(Boolean));
        };
        filter.addEventListener('input', draw);
        draw();
        return h('section', { class: 'card spaced' }, h('h2', { text: 'History' }),
            h('div', { class: 'sub', text: `Every domain and server address your Lumu incidents have named, kept for good: an incident closed in Lumu doesn't remove it. Each counts in every email: its links, its sender, and every domain and server in its headers (Reply-To, Return-Path, signatures, the servers it passed through). ${num(counting.length)} count${counting.length === 1 ? 's' : ''}${removed.length ? `; ${num(removed.length)} removed` : ''}.` }),
            bf ? h('div', { class: 'small muted', text: bf.done ? `Incidents of the last ${175} days, closed ones too, were looked through once (${when(bf.at)}): ${num(bf.found || 0)} found.` : `The look back at closed incidents failed (${bf.error || 'an error'}, ${when(bf.at)}); it is tried again after a day.` }) : null,
            filter, holder,
            h('h3', { class: 'spaced-top', text: 'Remove or put back' }),
            h('div', { class: 'small muted', text: 'Only an admin removes an entry; nothing is removed on its own. A removed entry stops counting within 30 minutes everywhere; a new Lumu incident naming it brings it back (noted in Activity). Each change needs the project ID and is noted in Health → Activity → What admins did.' }),
            h('div', { class: 'policy-form sb-form' }, h('label', { class: 'project' }, h('span', { text: 'Domain or server address' }), value), action,
                h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project), h('div', { class: 'actions' }, go), err));
    }
    const spamhausPage = () => optionalPage('spamhaus');
    const abusechPage = () => optionalPage('abusech');

    // --- Settings → Phishing training (0.5.44) ------------------------------------------------------------
    // Training emails (KnowBe4, Wizer…) let through unchecked: header rules (a secret value and/or the vendor's
    // sending addresses) and the vendor's link domains; with instructions.
    let editingRule = null;   // (0.5.61) the rule being edited (its id), or null
    // (0.6.113) Settings → Google Classroom: who teaches, who learns, and whose outside classes are allowed. Only Google
    // Classroom's own invitation emails are judged by these (notifications.js classroomInviteSigns).
    async function classroomPage() {
        const d = await api('/api/classroom');
        const field = (label, input, note) => h('label', { class: 'project' }, h('span', { text: label }), input, note ? h('span', { class: 'small muted', text: note }) : null);
        const area = (value, placeholder, label) => { const t = h('textarea', { rows: 3, spellcheck: 'false', placeholder, 'aria-label': label }); t.value = value.join('\n'); return t; };
        const org = (d.orgDomains || [])[0] || 'your-district.example';
        const teachers = area(d.teacherGroups, `teachers@${org}\nstaff@${org}`, 'Teacher groups');
        const students = area(d.studentGroups, `students@${org}`, 'Student groups');
        const domains = area(d.allowedDomains, `${org}\npartner-school.example`, 'Allowed Classroom domains');
        const project = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const save = h('button', { class: 'btn primary', type: 'button' }, 'Save');
        save.addEventListener('click', async () => {
            err.textContent = ''; save.disabled = true; acting++; const bt = busyStart();
            try { await api('/api/classroom', { method: 'POST', body: { teacherGroups: teachers.value, studentGroups: students.value, allowedDomains: domains.value, projectId: project.value } }); toast('Saved: Google Classroom invitations are judged by these within a minute; the groups are read now.'); project.value = ''; render(); }
            catch (e) { err.textContent = e.message; }
            finally { save.disabled = false; acting--; busyEnd(bt); }
        });
        pageBusy = () => !!(project.value || teachers.value !== d.teacherGroups.join('\n') || students.value !== d.studentGroups.join('\n') || domains.value !== d.allowedDomains.join('\n'));
        const set = d.teacherGroups.length || d.studentGroups.length || d.allowedDomains.length;
        const g = d.groups;
        const read = !(d.teacherGroups.length || d.studentGroups.length) ? 'No groups set.'
            : !d.directoryAdmin ? 'The groups can\'t be read: DIRECTORY_ADMIN isn\'t set (deploy/settings.env).'
            : !g ? 'Not read yet: they are read with the next Classroom email, or after Save.'
            : `${g.error ? 'The last read failed: ' + g.error + '. ' : ''}${g.teachers != null ? `${num(g.teachers)} teacher${g.teachers === 1 ? '' : 's'}` : 'no teacher group'}, ${g.students != null ? `${num(g.students)} student${g.students === 1 ? '' : 's'}` : 'no student group'}, read ${when(g.at)} (every 12 hours).`;
        return [serviceTitle('Google Classroom', 'on', set ? 'invitations checked against your groups' : 'invitations checked against the directory (no groups set)'),
            h('p', { class: 'sub', text: 'Scam "classes" and rogue classes reach students through Google Classroom\'s own invitation emails, which come from Google and pass its checks. These settings apply only to those invitations (to join a class or to co-teach); nothing else is judged by them.' }),
            h('section', { class: 'card' }, h('h2', { text: 'What happens to a Classroom invitation' }), h('ul', { class: 'rules-list' },
                h('li', { text: 'From a personal account (gmail.com…): flagged and moved, as since 0.5.17.' }),
                h('li', { text: 'From an account of one of your domains that isn\'t allowed to run classes (a students-only domain left off the list below): suspicious, for review.' }),
                h('li', { text: 'From an account of your own domains that isn\'t in a teacher group (a student\'s class, for example): suspicious, for review.' }),
                h('li', { text: 'From an account at another organization that isn\'t an allowed Classroom domain: suspicious; flagged and moved when it is sent to someone in a student group.' }),
                h('li', { text: 'When Classroom shows only the teacher\'s name: suspicious if the name isn\'t a teacher\'s (in your teacher groups, or in your directory when no teacher group is set).' }),
                h('li', { text: 'From a teacher of an allowed domain of yours, or an allowed outside domain: nothing.' }))),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Groups and domains' }),
                h('div', { class: 'policy-form sb-form' },
                    field('Teacher groups (Google Groups of your domains, one per line)', teachers, 'Who may run classes. Groups inside them count too.'),
                    field('Student groups', students, 'Whose invitations from outside count more (they are the ones scam classes look for).'),
                    field('Domains allowed to run classes (yours that may, and outside schools and programs)', domains, `List each of your own domains whose accounts may run classes (${(d.orgDomains || []).join(', ')}): once one is listed, a domain of yours left off, such as a students-only one, can't, and its classes are flagged. With none of yours listed, all of them may. A personal mail provider never can be.`),
                    field('Google Cloud project ID, to confirm', project),
                    d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}.` }) : null,
                    h('div', { class: 'actions' }, save), err),
                h('dl', { class: 'kv' }, kvRow('Groups last read', read), d.by ? kvRow('Last changed', `${d.by}, ${when(d.at)}`) : null),
                h('p', { class: 'small muted', text: 'The groups are read as DIRECTORY_ADMIN with the access the service already has for its admin and moderator groups; their members are kept in memory only, never stored.' }))];
    }
    async function phishTrainingPage() {
        const d = await api('/api/phish-training');
        if (editingRule && !d.rules.some(r => r.id === editingRule)) editingRule = null;
        const on = d.rules.length > 0 || d.domains.length > 0;
        const link = (text, href) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', text });
        const field = (label, input, note) => h('label', { class: 'project' }, h('span', { text: label }), input, note ? h('span', { class: 'small muted', text: note }) : null);
        const projectInput = () => h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        // Add a rule.
        const preset = h('select', { 'aria-label': 'Vendor' }, d.presets.map(p => h('option', { value: p.id, text: p.name })));
        const name = h('input', { type: 'text', autocomplete: 'off', placeholder: 'KnowBe4', 'aria-label': 'Name' });
        const header = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'X-KB4TOKEN', 'aria-label': 'Header' });
        const value = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: 'the vendor\'s secret token', 'aria-label': 'Secret value', 'data-lpignore': 'true', 'data-1p-ignore': 'true' });
        const ips = h('textarea', { rows: 3, spellcheck: 'false', placeholder: '192.0.2.10\n198.51.100.0/26', 'aria-label': 'Sending addresses' });
        const hint = h('div', { class: 'small muted' });
        const usePreset = () => { const p = d.presets.find(x => x.id === preset.value) || {}; header.value = p.header || ''; name.value = p.id === 'custom' ? '' : p.name.replace(/ \(.*$/, ''); hint.textContent = p.help || ''; };
        preset.addEventListener('change', usePreset); usePreset();
        const project = projectInput();
        const err = h('div', { class: 'policy-error', role: 'alert' });
        const add = h('button', { class: 'btn primary', type: 'button' }, 'Add the rule');
        add.addEventListener('click', async () => {
            err.textContent = ''; add.disabled = true; acting++; const bt = busyStart();
            const secret = value.value; value.value = '';            // (not left in the page)
            try { await api('/api/phish-training/rule', { method: 'POST', body: { name: name.value, header: header.value, value: secret, ips: ips.value, projectId: project.value } }); toast('Rule added: emails it matches are let through unchecked (within a minute everywhere).'); render(); }
            catch (e) { err.textContent = e.message; }
            finally { add.disabled = false; acting--; busyEnd(bt); }
        });
        // (0.5.61) Edit a rule: its fields filled in; the secret value is kept unless a new one is typed or it is removed.
        const editing = d.rules.find(r => r.id === editingRule) || null;
        let editForm = null, editBusy = () => false;
        if (editing) {
            const eName = h('input', { type: 'text', autocomplete: 'off', value: editing.name, 'aria-label': 'Name' });
            const eHeader = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', value: editing.header, 'aria-label': 'Header' });
            const eValue = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: editing.hasValue ? 'unchanged (hidden): type a new one to replace it' : 'none: type one to add it', 'aria-label': 'Secret value', 'data-lpignore': 'true', 'data-1p-ignore': 'true' });
            const eClear = h('input', { type: 'checkbox', 'aria-label': 'Remove the secret value' });
            const eIps = h('textarea', { rows: 3, spellcheck: 'false', 'aria-label': 'Sending addresses' });
            eIps.value = editing.ips.join('\n');
            const eProject = projectInput();
            const eErr = h('div', { class: 'policy-error', role: 'alert' });
            const save = h('button', { class: 'btn primary', type: 'button' }, 'Save the rule');
            const cancel = h('button', { class: 'btn', type: 'button', onclick: () => { editingRule = null; render(); } }, 'Cancel');
            save.addEventListener('click', async () => {
                eErr.textContent = ''; save.disabled = true; acting++; const bt = busyStart();
                const secret = eValue.value; eValue.value = '';           // (not left in the page)
                try {
                    await api('/api/phish-training/rule/edit', { method: 'POST', body: { id: editing.id, name: eName.value, header: eHeader.value, value: secret, clearValue: eClear.checked, ips: eIps.value, projectId: eProject.value } });
                    editingRule = null; toast('Rule saved (within a minute everywhere).'); render();
                } catch (e) { eErr.textContent = e.message; }
                finally { save.disabled = false; acting--; busyEnd(bt); }
            });
            editBusy = () => !!(eValue.value || eProject.value || eName.value !== editing.name || eHeader.value !== editing.header || eIps.value !== editing.ips.join('\n') || eClear.checked);
            editForm = h('div', { class: 'policy-form sb-form', id: 'edit-rule' },
                field('Name (for the counts and Activity)', eName), field('Header', eHeader),
                field('Secret value', eValue, editing.hasValue ? 'Kept as it is unless you type a new one. With a new header it has to be typed again: it is kept only as a one-way hash of both.' : 'The token or custom value the vendor puts in that header.'),
                editing.hasValue ? h('label', { class: 'small' }, eClear, ' Remove the secret value (then the sending addresses are needed)') : null,
                field('Sending addresses (one per line; ranges allowed)', eIps, 'Gmail must have received the email from one of these. Leave empty if the vendor puts emails in the mailboxes directly: then a secret value is needed.'),
                field('Google Cloud project ID, to confirm', eProject),
                d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}.` }) : null,
                h('div', { class: 'actions' }, save, cancel), eErr);
        }
        // The link domains.
        const domains = h('textarea', { rows: 6, spellcheck: 'false', placeholder: 'phish-vendor-domain.example\nanother-training-domain.example', 'aria-label': 'Training link domains' });
        domains.value = d.domains.join('\n');
        const project2 = projectInput();
        const err2 = h('div', { class: 'policy-error', role: 'alert' });
        const saveDomains = h('button', { class: 'btn primary', type: 'button' }, 'Save the domains');
        saveDomains.addEventListener('click', async () => {
            err2.textContent = ''; saveDomains.disabled = true; acting++; const bt = busyStart();
            try { await api('/api/phish-training/domains', { method: 'POST', body: { domains: domains.value, projectId: project2.value } }); toast('Saved: an email whose links all go to these domains is let through unchecked.'); render(); }
            catch (e) { err2.textContent = e.message; }
            finally { saveDomains.disabled = false; acting--; busyEnd(bt); }
        });
        pageBusy = () => !!(value.value || ips.value || project.value || project2.value || domains.value !== d.domains.join('\n') || editBusy());
        const seen = (n) => (d.seen[n] ? when(d.seen[n]) : 'not yet');
        return [serviceTitle('Human Risk Management', on ? 'info' : 'off', on ? 'training emails are let through' : 'training emails are checked like any email'),
            h('p', { class: 'sub', text: 'Your phishing-training service\'s test emails (KnowBe4, Wizer and the like) are let through: not checked, not moved, not recorded, only counted, so a training test measures whether people spot phishing without help. Off until you add a rule or domains.' }),
            h('section', { class: 'card' }, h('dl', { class: 'kv' },
                kvRow('Let through', `${num(d.today)} today, ${num(d.week)} in the last 7 days.`),
                kvRow('Recognized by', on ? `${num(d.rules.length)} header rule${d.rules.length === 1 ? '' : 's'}, ${num(d.domains.length)} link domain${d.domains.length === 1 ? '' : 's'}.` : 'Nothing yet.'),
                d.by ? kvRow('Last changed', `By ${d.by}, ${when(d.at)}. Changes are noted in Health → Activity → What admins did.`) : null)),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Header rules' }),
                h('div', { class: 'sub', text: 'The vendor adds a header to its training emails. A header name alone is public, so a real phishing email could copy it: each rule also needs the vendor\'s secret token (or your own custom header\'s value), or the vendor\'s sending addresses, or both. A secret value is kept only as a one-way hash and never shown again.' }),
                d.rules.length ? dataTable([
                    { name: 'Name', get: r => r.name }, { name: 'Header', get: r => h('code', { text: r.header }) },
                    // (0.6.219) A token alone travels in every training email's headers: anyone who received one can copy it.
                    { name: 'Secret value', get: r => (r.hasValue ? (r.ips.length ? 'set (hidden)' : h('div', {}, 'set (hidden)', h('div', { class: 'small muted', text: 'Every training email carries this token, so anyone who got one could copy it. Add the vendor\'s sending addresses too when its emails come through them.' }))) : 'none') },
                    { name: 'Sending addresses', get: r => (r.ips.length ? r.ips.slice(0, 3).join(', ') + (r.ips.length > 3 ? ` +${r.ips.length - 3}` : '') : 'any (direct injection works)') },
                    { name: 'Last matched', get: r => {
                        // (0.6.32) Its header seen in an email the rule didn't match, and why: an address the rule doesn't list, say.
                        const miss = (d.missed || {})[r.id];
                        return miss ? h('div', {}, seen(r.name), h('div', { class: 'small training-miss' }, alertIcon('Header seen, not matched'),
                            ` Header seen ${num(miss.count)} time${miss.count === 1 ? '' : 's'} without a match (last ${when(miss.last)}): ${miss.why}. ${miss.ip && /sending addresses/.test(miss.why) ? `If ${miss.ip} is the vendor's, add it to the rule (Edit).` : 'Check the rule (Edit).'}`)) : seen(r.name);
                    } },
                    { name: '', get: r => h('div', { class: 'actions' },
                        h('button', { class: 'btn', type: 'button', 'aria-label': `Edit the rule ${r.name}`, onclick: () => { editingRule = r.id; render(); } }, 'Edit'),
                        confirmForm('Remove', '/api/phish-training/rule/remove', () => ({ id: r.id }), () => `Rule "${r.name}" removed.`)) }], d.rules) : h('div', { class: 'empty', text: 'No rule yet.' }),
                editForm ? h('h3', { text: `Edit the rule "${editing.name}"` }) : null, editForm,
                h('h3', { text: 'Add a rule' }),
                h('div', { class: 'policy-form sb-form' },
                    field('Vendor', preset), hint, field('Name (for the counts and Activity)', name), field('Header', header),
                    field('Secret value', value, 'The token or custom value the vendor puts in that header. Leave empty only if you give sending addresses.'),
                    field('Sending addresses (one per line; ranges allowed)', ips, 'Gmail must have received the email from one of these. Leave empty if the vendor puts emails in the mailboxes directly (KnowBe4 DMI, Wizer DED): then use the secret value.'),
                    field('Google Cloud project ID, to confirm', project),
                    d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}.` }) : null,
                    h('div', { class: 'actions' }, add), err)),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Training link domains' }),
                h('div', { class: 'sub', text: 'An email is a training email when it has links and every one of them goes to these domains or their subdomains (a security gateway\'s rewrite unwrapped first). One link anywhere else and it is checked as usual, so a phishing email can\'t hide behind a training link. (0.6.219) Nor is an email matched by its links when it also gives another way to reach the sender: a Reply-To at another domain, a phone number, or an email address at another domain in its text. For your vendor\'s reply-to or callback exercises, use a header rule. Root domains, one per line. Shared platforms, link shorteners, personal email and well-known companies\' domains are refused: anyone can host pages there.' }),
                h('div', { class: 'policy-form sb-form' }, domains, field('Google Cloud project ID, to confirm', project2), h('div', { class: 'actions' }, saveDomains), err2)),
            h('section', { class: 'card spaced' }, h('h2', { text: 'How to set it up' }),
                h('ol', { class: 'steps' },
                    h('li', {}, h('b', { text: 'Use both identifiers when you can. ' }), 'A header rule with a secret value catches every training email, also those without links; the link domains keep working if the vendor changes its header.'),
                    h('li', {}, h('b', { text: 'KnowBe4: ' }), 'in KSAT, Account Settings → Phishing, turn on ', h('b', { text: 'Enable PST Header Token' }), ' (or Add Custom Header) and copy it; choose "KnowBe4 (PST header token)" above and paste it as the secret value. Copy the root domains from ', h('b', { text: 'Phishing → Domains' }), ' into the link domains. KnowBe4 adds new domains hidden: list each before you show it. ', link('KnowBe4: Account Settings, Phishing', 'https://support.knowbe4.com/hc/en-us/articles/12732930359699-KnowBe4-Console-Account-Settings-Phishing'), ' · ', link('Manage Phish Link Domains', 'https://support.knowbe4.com/hc/en-us/articles/360061705153-Manage-Phish-Link-Domains'), '.'),
                    h('li', {}, h('b', { text: 'Wizer: ' }), 'its header (X-TestPhish) is public: choose "Wizer" above and paste its sending addresses, and copy all its phishing domains into the link domains. With Direct Email Delivery, skip the header rule and rely on the domains. ', link('Wizer IPs and domains', 'https://learn.wizer-training.com/knowledge/wizer-ips-and-domains'), '.'),
                    h('li', {}, h('b', { text: 'Another vendor: ' }), 'its Google Workspace allow-listing guide names the header (use a secret value if it offers one), its sending addresses and its phishing domains.'),
                    h('li', {}, h('b', { text: 'Gmail too: ' }), 'this setting only keeps S.P.R.U.C.E from checking training emails. Gmail\'s own filters need the vendor\'s allow-listing as well (its Google Workspace guide: a content compliance rule on the header, or its addresses in the inbound gateway or allowlist).'),
                    h('li', {}, h('b', { text: 'Test: ' }), 'send a training test to yourself. The count above goes up, and Mail → Messages shows nothing for it. Mail → Check an email says so for a pasted training email.'),
                    h('li', {}, h('b', { text: 'Tell your staff ' }), 'that training emails get no help from S.P.R.U.C.E: that is the point of the test. Keep the secret token private; if it leaks, make a new one in the vendor\'s console and replace the rule.')))];
    }

    // --- Settings → Link clicks (0.5.35; optional, off by default) ---------------------------------------
    // (0.6.72) Settings → Backup: every saved setting in one file (src/settings-backup.js), and its import. The API keys only
    // when ticked, encrypted with a passphrase typed here (never kept); an import is read first, shows what each section
    // would change, and applies the sections ticked, with the project ID typed.
    const BACKUP_SECTIONS = [
        ['policy', 'Policy', 'The mode, the AI lines, the optional services on or off, Trusted senders, the allowed link domains, how long records are kept, how long answers are kept for Proposed weights, Skip review, who is checked, where updates come from, the worker capacity.'],
        ['senders', 'Sender lists', 'Spam senders (and the ones taken off it), Brand senders, Company domains, proven companies, Promotional senders kept, spam people took back.'],
        ['remembered', 'Remembered answers', 'The answers kept for the same email sent again.'],
        ['phishTraining', 'Human Risk Management', 'The rules that recognize your phishing-training emails, and their link domains.'],
        ['lookalikes', 'Look-alike marks', 'The look-alikes of your domain an admin marked as yours, harmless or a threat.'],
        ['switches', 'Switches', 'The weekly summary, Link clicks, User reports, the retraining export: on or off.'],
        ['keys', 'API keys', 'Safe Browsing, Spamhaus, abuse.ch and Lumu, encrypted with your passphrase. Only when you tick it.']];
    const BACKUP_PARTS = { spamSenders: 'Spam senders', spamSendersRemoved: 'Taken off Spam senders', brandSenders: 'Brand senders', confirmedDomains: 'Company domains',
        provenDomains: 'Proven companies', nearCopies: 'Near-copy answers', promoKept: 'Promotional senders kept', promoSpam: 'Promotional senders sent to Spam', staffNameSenders: 'Accounts that send under staff names', spamRescued: 'Spam people took back', rememberedSafe: 'Remembered answers', dmarcExceptions: 'DMARC exceptions' };
    async function backupPage() {
        const projectField = () => h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'project-id', 'aria-label': 'Google Cloud project ID' });
        const passField = (label) => h('input', { type: 'password', autocomplete: 'new-password', 'aria-label': label, minlength: '12' });
        // Export
        const withKeys = h('input', { type: 'checkbox' });
        const pass1 = passField('Passphrase'), pass2 = passField('The passphrase again'), project = projectField();
        const keyBox = h('div', { class: 'policy-form sb-form', hidden: true },
            h('div', { class: 'alert warning small', role: 'note' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                h('div', { class: 'grow' }, 'The keys are encrypted with this passphrase (AES-256): without it, nobody can read them, including you. It isn\'t kept anywhere: write it down somewhere safe, away from the file. Keep the file off email and shared drives.')),
            h('label', { class: 'project' }, h('span', { text: 'Passphrase (at least 12 characters)' }), pass1),
            h('label', { class: 'project' }, h('span', { text: 'The same passphrase again' }), pass2),
            h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), project));
        withKeys.addEventListener('change', () => { keyBox.hidden = !withKeys.checked; });
        const exportErr = h('div', { class: 'policy-error', role: 'alert' });
        const exportBtn = h('button', { class: 'btn primary', type: 'button', title: 'Every setting saved on this dashboard as a JSON file' }, 'Download JSON');
        exportBtn.addEventListener('click', async () => {
            exportErr.textContent = '';
            if (withKeys.checked && pass1.value.length < 12) { exportErr.textContent = 'The passphrase needs at least 12 characters.'; return; }
            if (withKeys.checked && pass1.value !== pass2.value) { exportErr.textContent = 'The two passphrases aren\'t the same.'; return; }
            exportBtn.disabled = true; acting++; const bt = busyStart();
            try {
                const o = await api('/api/settings-backup/export', { method: 'POST', body: withKeys.checked ? { includeKeys: true, passphrase: pass1.value, passphrase2: pass2.value, projectId: project.value } : { includeKeys: false } });
                const url = URL.createObjectURL(new Blob([JSON.stringify(o.file, null, 1)], { type: 'application/json' }));
                const a = h('a', { href: url, download: o.name }); document.body.append(a); a.click(); a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 30000);
                pass1.value = ''; pass2.value = '';
                toast(o.file.keys ? `Saved ${o.name}, with the API keys encrypted. Keep the passphrase apart from the file.` : `Saved ${o.name} (no API keys in it).`);
            } catch (e) { exportErr.textContent = e.message; }
            finally { exportBtn.disabled = false; acting--; busyEnd(bt); }
        });
        // Import
        const fileIn = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'Settings file' });
        const previewBox = h('div', { role: 'status' });
        let fileText = null;
        const word = (v) => (v === true ? 'on' : v === false ? 'off' : Array.isArray(v) ? (v.length ? `${num(v.length)} entr${v.length === 1 ? 'y' : 'ies'}` : 'none') : v === null || v === undefined || v === '' ? 'not set' : String(v));
        const showPreview = (p) => {
            previewBox.textContent = '';
            const ticks = new Map();
            const head = h('p', { class: 'small' }, `Made ${p.exportedAt ? when(Date.parse(p.exportedAt)) : 'on an unknown day'}${p.exportedBy ? ` by ${p.exportedBy}` : ''}${p.version ? `, version ${p.version}` : ''}.`);
            const other = p.otherDistrict ? h('div', { class: 'alert warning small', role: 'note' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                h('div', { class: 'grow' }, `This file is from another organization (${p.orgDomains.join(', ')}). Its Sender lists and remembered answers are theirs: import only what you mean to share.`)) : null;
            const rows = p.sections.map(sec => {
                const box = h('input', { type: 'checkbox', checked: !!sec.changed });
                ticks.set(sec.id, box);
                let detail;
                if (sec.id === 'policy') detail = [sec.changes.length ? h('ul', { class: 'small' }, sec.changes.map(c => h('li', {}, `${c.key}: ${word(c.from)} → ${word(c.to)}`))) : h('div', { class: 'small muted', text: 'Nothing would change.' }),
                    sec.waits.length ? h('div', { class: 'small' }, h('b', { text: 'Not imported (make these on their page): ' }), sec.waits.map(w => `${w.key} → ${word(w.to)} (${w.why})`).join('; '), '.') : null];
                else if (sec.id === 'phishTraining') detail = h('div', { class: 'small', text: sec.parts.length ? `${num(sec.parts[0].rules || 0)} rule${sec.parts[0].rules === 1 ? '' : 's'} and ${num(sec.parts[0].domains || 0)} link domain${sec.parts[0].domains === 1 ? '' : 's'} in the file; ${sec.changed ? 'different from the ones saved here' : 'the same as the ones saved here'}.` : 'Nothing in the file.' });
                else if (sec.parts) detail = h('ul', { class: 'small' }, sec.parts.map(x => h('li', {}, `${BACKUP_PARTS[x.name] || x.name}: ${num(x.entries)} in the file; ${num(x.added)} added, ${num(x.changed)} changed, ${num(x.removed)} removed`,
                    // (0.6.173) Which entries would be added, and which the lists' checks leave out (and why).
                    x.addedKeys && x.addedKeys.length ? h('div', { class: 'muted', text: `Added: ${x.addedKeys.join(', ')}${x.added > x.addedKeys.length ? ', …' : ''}` }) : null,
                    x.refusedCount ? h('div', { text: `Left out (${num(x.refusedCount)}): ${(x.refused || []).map(r => `${r.key} (${r.why})`).join('; ')}${x.refusedCount > (x.refused || []).length ? '; …' : ''}` }) : null)));
                else if (sec.id === 'lookalikes') detail = h('div', { class: 'small', text: sec.marks.length ? sec.marks.map(m => `${m.domain} → ${m.status}`).join('; ') : 'Nothing would change.' });
                else if (sec.id === 'switches') detail = h('div', { class: 'small', text: sec.changes.length ? sec.changes.map(c => `${c.label} ${c.to ? 'on' : 'off'}`).join('; ') : 'Nothing would change.' });
                else if (sec.id === 'keys') detail = h('div', { class: 'small', text: `${sec.names.length ? sec.names.join(', ') : 'No keys'}, encrypted: type the passphrase the file was made with. Each key is tested before it is saved.` });
                return h('div', { class: 'backup-row' }, h('label', { class: 'choice' }, box, h('b', { text: sec.label })), detail);
            });
            const keysIn = p.sections.some(x => x.id === 'keys');
            const pass = passField('The file\'s passphrase'), proj = projectField();
            const err = h('div', { class: 'policy-error', role: 'alert' });
            const go = h('button', { class: 'btn primary', type: 'button' }, 'Import the ticked sections');
            go.addEventListener('click', async () => {
                err.textContent = '';
                const sections = [...ticks].filter(([, b]) => b.checked).map(([id]) => id);
                if (!sections.length) { err.textContent = 'Tick at least one section.'; return; }
                if (!window.confirm(`Import ${sections.length} section${sections.length === 1 ? '' : 's'}? Each one ticked becomes what the file holds. Export the current settings first if you may want them back.`)) return;
                go.disabled = true; acting++; const bt = busyStart();
                try {
                    const o = await api('/api/settings-backup/import', { method: 'POST', body: { file: fileText, sections, passphrase: keysIn ? pass.value : '', projectId: proj.value } });
                    pass.value = '';
                    forgetReviewLists();
                    const label = Object.fromEntries(BACKUP_SECTIONS.map(([id, l]) => [id, l]));
                    previewBox.textContent = '';
                    previewBox.append(h('h3', { text: 'Imported' }), h('ul', { class: 'small' }, o.done.map(d => h('li', {}, h('b', { text: `${label[d.id]}: ` }),
                        d.error ? h('span', { class: 'bad-text', text: `not imported: ${d.error}` })
                            : d.id === 'policy' ? `${d.changed.length ? `changed ${d.changed.join(', ')}` : 'nothing changed'}${d.waits.length ? `; left for their page: ${d.waits.map(w => `${w.key} (${w.why})`).join('; ')}` : ''}${d.failed.length ? `; failed: ${d.failed.join('; ')}` : ''}`
                            : d.id === 'keys' ? `${d.saved.length ? `saved ${d.saved.join(', ')}` : 'none saved'}${d.failed.length ? `; failed: ${d.failed.join('; ')}` : ''}`
                            : d.id === 'lookalikes' ? `${num(d.marked)} marked`
                            : d.id === 'switches' ? `${d.turned.length ? d.turned.join(', ') : 'nothing changed'}${d.failed.length ? `; failed: ${d.failed.join('; ')}` : ''}`
                            : `replaced with the file's${Object.values(d.refused || {}).length ? `; left out by the lists' checks: ${Object.values(d.refused).flat().map(r => `${r.key} (${r.why})`).join('; ')}` : ''}`))));
                    toast('Imported. Activity → What admins did records it, and the admins were alerted.');
                } catch (e) { err.textContent = e.message; go.disabled = false; }
                finally { acting--; busyEnd(bt); }
            });
            previewBox.append(...[head, other, h('div', { class: 'backup-rows' }, rows)].filter(Boolean),
                h('div', { class: 'policy-form sb-form' },
                    keysIn ? h('label', { class: 'project' }, h('span', { text: 'The file\'s passphrase (for the API keys)' }), pass) : null,
                    h('label', { class: 'project' }, h('span', { text: 'Google Cloud project ID, to confirm' }), proj),
                    h('div', { class: 'actions' }, go), err));
        };
        fileIn.addEventListener('change', async () => {
            previewBox.textContent = ''; fileText = null;
            const f = fileIn.files && fileIn.files[0];
            if (!f) return;
            if (f.size > 8 * 1024 * 1024) { previewBox.append(h('div', { class: 'policy-error', text: 'That file is over 8 MB: it isn\'t a settings file.' })); return; }
            fileText = await f.text();
            acting++; const bt = busyStart();
            try { const o = await api('/api/settings-backup/preview', { method: 'POST', body: { file: fileText } }); showPreview(o.preview); }
            catch (e) { previewBox.append(h('div', { class: 'policy-error', role: 'alert', text: e.message })); }
            finally { acting--; busyEnd(bt); }
        });
        return [h('h1', { text: 'Backup' }),
            h('p', { class: 'sub', text: 'Every setting saved on this dashboard in one file, to keep or to move to another installation, and the import that puts it back.' }),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Export' }),
                h('ul', { class: 'small backup-what' }, BACKUP_SECTIONS.map(([, l, w]) => h('li', {}, h('b', { text: `${l}. ` }), w))),
                h('div', { class: 'small muted', text: 'Not in it: the emails\' records, Activity and the statistics (what the service found and did), the answers log behind Health → Proposed weights (what the answers were, not a setting: an installation the file is imported into starts its own from its own answers; how long it is kept is in the Policy section), deploy/settings.env (kept by install.sh in Cloud Shell), and the AI model (downloaded with each update).' }),
                h('label', { class: 'choice backup-keys' }, withKeys, h('span', { text: 'Include the API keys, encrypted with a passphrase' })),
                keyBox, h('div', { class: 'actions' }, exportBtn), exportErr),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Import' }),
                h('div', { class: 'small', text: 'Choose a file the Export made. It is read first: you see what each section would change, and tick the ones to import. Each ticked section becomes what the file holds. A change the Policy page asks you to agree to (enforce mode, the AI alone moving staff email, Skip review, who is checked, where updates come from) is never made by an import: it is listed, to be made on its page.' }),
                h('div', { class: 'actions' }, fileIn), previewBox)];
    }
    async function clicksPage() {
        const d = await api('/api/clicks');
        const cl = d.clickLogs || {}, hl = d.health, t = d.test;
        // (0.6.62) Always DIRECTORY_ADMIN (deploy/settings.env): the account the service already acts as.
        const reader = d.directoryAdmin || '';
        const testOut = h('div', { class: 'small', role: 'status' });
        const testBtn = h('button', { class: 'btn', type: 'button' }, 'Test');
        testBtn.addEventListener('click', async () => {
            testBtn.disabled = true; testOut.textContent = 'Reading the last day of your own mailbox\'s Gmail log…';
            try {
                const o = await api('/api/clicks/test', { method: 'POST', body: {} });
                if (!o.ok && o.why) { testOut.textContent = ''; testOut.append(h('b', { class: 'bad-text', text: `${o.why} ` }), h('span', { text: o.fix || '' })); return; }
                // (0.6.287) Test reads the mailbox of the admin who pressed it (one that gets mail)
                const whose = o.mailbox ? `${o.mailbox}'s log` : 'the log';
                testOut.textContent = !o.ok ? `Google refused: ${o.error}` : !o.events ? `Google answered, with no events in ${whose} for the last day: if that mailbox got or read mail today, this Workspace edition has no Gmail logs in the Reports API (Admin console → Reporting → Audit and investigation → Gmail log events shows whether it has them).`
                    : o.named ? `Working: ${num(o.events)} events in ${whose} in the last day, ${num(o.named)} naming their email. Clicks can be matched to emails.` : `Google answered with ${num(o.events)} events, but none names its email: clicks can't be matched to emails in this domain.`;
            } catch (e) { testOut.textContent = `Couldn't test: ${e.message}`; }
            finally { testBtn.disabled = false; }
        });
        const status = !cl.on ? 'Off' : hl && !hl.ok ? `On, but Gmail's logs couldn't be read (${when(hl.at)}): ${hl.error}` : hl ? `On: last read ${when(hl.at)} (${num(hl.checked)} emails).` : 'On: nothing to read yet (no re-checked mail).';
        const sw = cl.on ? confirmForm('Turn off', '/api/clicks', () => ({ on: false }), () => 'Link clicks is off: Gmail\'s logs are no longer read.')
            : confirmForm('Turn on', '/api/clicks', () => ({ on: true }), () => 'Link clicks is on: Gmail\'s logs are read for the re-checked mail.', h('div', { class: 'small muted', text: `Gmail's logs are read as ${reader || 'DIRECTORY_ADMIN'} (DIRECTORY_ADMIN in deploy/settings.env).` }));
        const clState = !cl.on ? 'off' : hl && !hl.ok ? 'bad' : 'on';
        return [serviceTitle('Link clicks', clState, SERVICE_WORDS[clState]),
            h('p', { class: 'sub', text: 'Who opened an email found to be phishing after it was delivered, or waiting in Review, or answered Phishing, and who clicked a link in it, from Gmail\'s own logs. Off by default.' }),
            (cl.on && hl && !hl.ok) ? h('div', { class: 'alert critical', role: 'alert' }, alertIcon('Alert'), h('div', { class: 'grow' }, h('b', { text: 'Link clicks is on, but Gmail\'s logs can\'t be read. ' }), hl.error)) : null,
            h('section', { class: 'card optional-note' }, h('h2', { text: 'Optional: the service works without it' }),
                h('div', { class: 'sub', text: 'Re-checking delivered mail doesn\'t need it. Without it, Mail → Found later still lists who got each email and whether it had been opened (Gmail\'s unread mark when it was re-checked). Turned on, it adds, for each re-checked email, each email waiting in Review and each answered Phishing (the last 3 days; 0.6.286, 0.6.287):' }),
                h('ul', { class: 'benefits' },
                    h('li', {}, h('b', { text: 'A link clicked. ' }), 'Whether each person clicked a link in it (or in an attachment\'s preview), and when: the people whose password may have been given away. A click found in re-checked mail is an alert: the admins are emailed; in Review and on the email\'s page, the email says who clicked.'),
                    h('li', {}, h('b', { text: 'When it was opened. ' }), 'The time each person first opened it, not only whether it was read.')),
                h('div', { class: 'small muted', text: 'Gmail\'s logs can take a few hours to show a click: each email is looked at again every 3 hours, 4 times. Nothing is sent outside Google; only those emails\' own events are kept on their records.' })),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Status' }), h('dl', { class: 'kv' },
                kvRow('Link clicks', status),
                kvRow('Logs read as', reader ? `${reader} (DIRECTORY_ADMIN in deploy/settings.env, the account the service acts as for the directory)` : 'DIRECTORY_ADMIN isn\'t set in deploy/settings.env'),
                t ? kvRow('Last test', t.ok ? `${when(t.at)} by ${t.by}${t.mailbox ? ` (${t.mailbox === t.by ? 'their own' : `${t.mailbox}'s`} log)` : ''}: ${num(t.events)} events, ${num(t.named)} naming their email.` : `${when(t.at)} by ${t.by}: refused (${t.error}).`) : null,
                cl.by ? kvRow('Changed', `${cl.on ? 'Turned on' : 'Turned off'} by ${cl.by}, ${when(cl.at)}.`) : null),
                h('div', { class: 'policy-form sb-form' },
                    h('div', { class: 'actions' }, testBtn), testOut,
                    d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}; made-up logs are read.` }) : null),
                h('div', { class: 'actions' }, sw)),
            h('section', { class: 'card spaced' }, h('h2', { text: 'What it needs' }),
                h('ol', { class: 'steps' },
                    h('li', {}, h('b', { text: 'A Google Workspace edition with Gmail logs in the Reports API ' }), '(Gmail log events, not in every edition). To check: Admin console → Reporting → Audit and investigation → Gmail log events; if it is there and shows events, the logs exist. The Test button above says what Google answers.'),
                    h('li', {}, h('b', { text: 'One more scope on the service\'s domain-wide delegation: ' }), h('code', { text: 'https://www.googleapis.com/auth/admin.reports.audit.readonly' }), '. Admin console → Security → Access and data control → API controls → Manage Domain Wide Delegation → the service\'s client ID → Edit, add it to the line, Authorize (docs/INSTALL.md, "Link clicks").'),
                    h('li', {}, h('b', { text: 'The Reports privilege on the directory admin\'s role: ' }), `Admin console → Account → Admin roles → SPRUCE group reader (the role ${reader || 'DIRECTORY_ADMIN'} has) → Privileges → Admin console privileges → tick Reports → Save. The service reads the logs with it; nothing is changed.`),
                    h('li', {}, 'Test, then Turn on (with the project ID). Changes are noted in Health → Activity → What admins did.')))];
    }

    // (0.6.60) Settings → User reports (off by default): Gmail's own "Report phishing" reports, read from Google's Alert
    // Center as an admin, go to Review → Reported.
    async function userReportsPage() {
        const d = await api('/api/user-reports');
        const ur = d.userReports || {}, hl = d.health, t = d.test;
        // (0.6.62) Always DIRECTORY_ADMIN (deploy/settings.env): the account the service already acts as.
        const reader = d.directoryAdmin || '';
        const testOut = h('div', { class: 'small', role: 'status' });
        const testBtn = h('button', { class: 'btn', type: 'button' }, 'Test');
        testBtn.addEventListener('click', async () => {
            testBtn.disabled = true; testOut.textContent = 'Reading the last 7 days of "User reported phishing" alerts…';
            try {
                const o = await api('/api/user-reports/test', { method: 'POST', body: {} });
                if (!o.ok && o.why) { testOut.textContent = ''; testOut.append(h('b', { class: 'bad-text', text: `${o.why} ` }), h('span', { text: o.fix || '' })); return; }
                testOut.textContent = !o.ok ? `Google refused: ${o.error}` : o.alerts ? `Working: ${num(o.alerts)} "User reported phishing" alert${o.alerts === 1 ? '' : 's'} in the last 7 days, naming ${num(o.emails)} email${o.emails === 1 ? '' : 's'}.` : 'Working: Google answered, with no "User reported phishing" alerts in the last 7 days.';
            } catch (e) { testOut.textContent = `Couldn't test: ${e.message}`; }
            finally { testBtn.disabled = false; }
        });
        const f = (hl && hl.found) || {};
        const status = !ur.on ? 'Off' : hl && !hl.ok ? `On, but the Alert Center couldn't be read (${when(hl.at)}): ${hl.error}` : hl ? `On: last read ${when(hl.at)}: ${num(hl.alerts)} new alert${hl.alerts === 1 ? '' : 's'}, ${num((f.added || 0) + (f.marked || 0))} email${(f.added || 0) + (f.marked || 0) === 1 ? '' : 's'} put in Review → Reported${f.notWatched ? ` (${num(f.notWatched)} in mailboxes the service doesn't check)` : ''}${f.notFound ? ` (${num(f.notFound)} no longer in the mailbox)` : ''}.` : 'On: read at the next hourly run.';
        const sw = ur.on ? confirmForm('Turn off', '/api/user-reports', () => ({ on: false }), () => 'User reports is off: the Alert Center is no longer read.')
            : confirmForm('Turn on', '/api/user-reports', () => ({ on: true }), () => 'User reports is on: reports are read every hour (the last day\'s too) into Review → Reported.', h('div', { class: 'small muted', text: `The Alert Center is read as ${reader || 'DIRECTORY_ADMIN'} (DIRECTORY_ADMIN in deploy/settings.env). Nothing is moved or changed there.` }));
        const urState = !ur.on ? 'off' : hl && !hl.ok ? 'bad' : 'on';
        return [serviceTitle('User reports', urState, SERVICE_WORDS[urState]),
            h('p', { class: 'sub', text: 'When someone clicks Gmail\'s own "Report phishing" on an email, it goes to Review → Reported, so an admin sees what people report. Off by default.' }),
            (ur.on && hl && !hl.ok) ? h('div', { class: 'alert critical', role: 'alert' }, alertIcon('Alert'), h('div', { class: 'grow' }, h('b', { text: 'User reports is on, but the Alert Center can\'t be read. ' }), hl.error)) : null,
            h('section', { class: 'card optional-note' }, h('h2', { text: 'How it works' }),
                h('ul', { class: 'benefits' },
                    h('li', {}, h('b', { text: 'No new button. ' }), 'People use the "Report phishing" Gmail already has (the ⋮ menu of an open email). Gmail moves the email to their Spam folder and tells Google, as always.'),
                    h('li', {}, h('b', { text: 'Every report, reviewed. ' }), 'Google raises a "User reported phishing" alert in its Alert Center. Every hour the service reads the new ones and puts each reported email of a mailbox it checks in Review → Reported, with what the checks made of it (an email the checks had let through is read and checked again, and recorded).'),
                    h('li', {}, h('b', { text: 'Your answer counts as usual. ' }), 'Phishing or Spam confirms it and trains the AI; Safe (false alarm) records a false report. Nothing is moved by a report or its answer: Gmail already moved it.')),
                h('div', { class: 'small muted', text: 'The Alert Center can take a few minutes to raise an alert, and the service reads it at the next hourly run. Only the reported emails\' Message-IDs and recipients are read from the alerts.' })),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Status' }), h('dl', { class: 'kv' },
                kvRow('User reports', status),
                kvRow('Read as', reader ? `${reader} (DIRECTORY_ADMIN in deploy/settings.env, the account the service acts as for the directory)` : 'DIRECTORY_ADMIN isn\'t set in deploy/settings.env'),
                t ? kvRow('Last test', t.ok ? `${when(t.at)} by ${t.by}: ${num(t.alerts)} alerts in 7 days, ${num(t.emails)} emails.` : `${when(t.at)} by ${t.by}: refused (${t.error}).`) : null,
                ur.by ? kvRow('Changed', `${ur.on ? 'Turned on' : 'Turned off'} by ${ur.by}, ${when(ur.at)}.`) : null),
                h('div', { class: 'policy-form sb-form' },
                    h('div', { class: 'actions' }, testBtn), testOut,
                    d.demoProjectId ? h('div', { class: 'small muted', text: `Demo mode: the project ID is ${d.demoProjectId}; nothing is read from Google.` }) : null),
                h('div', { class: 'actions' }, sw)),
            h('section', { class: 'card spaced' }, h('h2', { text: 'What it needs' }),
                h('ol', { class: 'steps' },
                    h('li', {}, h('b', { text: 'The Alert Center API turned on in the service\'s project: ' }), 'deploy/install.sh does it (version 0.6.60 or later). Settings → Update can\'t, so run install.sh once from Cloud Shell.'),
                    h('li', {}, h('b', { text: 'One more scope on the service\'s domain-wide delegation: ' }), h('code', { text: 'https://www.googleapis.com/auth/apps.alerts' }), '. Admin console → Security → Access and data control → API controls → Manage Domain Wide Delegation → the service\'s client ID → Edit: add it to the line, then Authorize.'),
                    h('li', {}, h('b', { text: 'The Alert Center privilege on the directory admin\'s role: ' }), `Admin console → Account → Admin roles → SPRUCE group reader (the role ${reader || 'DIRECTORY_ADMIN'} has) → Privileges → Admin console privileges → Security → Alert Center → tick View access → Save. The service reads the alerts with it, and changes nothing there.`),
                    h('li', {}, 'Test, then Turn on (with the project ID). Changes are noted in Health → Activity → What admins did.')))];
    }

    // --- Help (0.5.46) -------------------------------------------------------------------------------------
    // The installed version's own docs (the server reads them from the image: /api/help), and Credits & license.
    async function helpDocPage(id) {
        const d = await api(`/api/help?doc=${encodeURIComponent(id)}`);
        return [h('h1', { text: d.title }),
            h('p', { class: 'sub' }, `This version's own ${d.source}. `, h('a', { href: '#/help', text: 'How it works' }), ' · ', h('a', { href: '#/helparchitecture', text: 'Architecture deep dive' }), ' · ', h('a', { href: '#/credits', text: 'Credits & license' })),
            h('section', { class: 'card help-doc' }, markdown(d.markdown))];
    }
    const DONATE_URL = 'https://www.paypal.com/donate/?hosted_button_id=NA8SK5RBLWGW6';
    async function creditsPage() {
        const d = await api('/api/session');
        const link = (text, href) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', text });
        const item = (name, href, what) => h('li', {}, link(name, href), ` ${what}`);
        return [h('h1', { text: 'Credits & license' }),
            h('section', { class: 'card' },
                h('p', {}, h('b', { text: 'S.P.R.U.C.E Mail Protection Service' }), ` for Google Workspace · version ${d.version}. The checks and the AI model (${d.model.name} ${d.model.version}) come from the S.P.R.U.C.E+ browser extension (Spam & Phishing Risk URL Checker Extension+).`),
                h('p', { class: 'credits' },
                    h('b', { text: 'Lead developer & author: ' }), 'the S.P.R.U.C.E+ project (', link('thecodewarrior2', 'https://github.com/thecodewarrior2'), ')', h('br'),
                    h('b', { text: 'Design, code, review and security hardening of the service: ' }), 'Claude (Anthropic)', h('br'),
                    h('b', { text: 'The extension it grew from: ' }), 'AI assisted with Google Gemini; reviewed and redesigned with Claude (Anthropic); inspired by ', link('Trocker', 'https://github.com/trockerapp/trocker'), ' and the open-source privacy community.'),
                h('p', { class: 'small muted', text: 'Provided as is, as a best-effort layer of protection, without any warranty. It works with your Google Workspace\'s own email security and your people\'s care, never instead of them.' }),
                d.donateButton !== false ? h('div', { class: 'donate-box' },
                    // (0.6.269) The same PayPal link as a QR code (public/donate-qr.svg, made from DONATE_URL), to donate from a phone.
                    h('a', { class: 'donate-qr', href: DONATE_URL, target: '_blank', rel: 'noopener noreferrer', title: 'Donate with PayPal' }, h('img', { src: 'donate-qr.svg', width: '132', height: '132', alt: 'QR code: donate to S.P.R.U.C.E with PayPal' })),
                    h('div', {},
                        h('p', { class: 'donate-row' }, link('♥ Donate', DONATE_URL)),
                        h('p', { class: 'small muted', text: 'S.P.R.U.C.E is free, with no ads and no tracking. Donations support its development.' }),
                        h('p', { class: 'small muted', text: 'Or scan the code with your phone\'s camera to donate with PayPal.' }))) : null),
            h('section', { class: 'card spaced' }, h('h2', { text: 'Built on' }),
                h('p', { class: 'small muted', text: 'Open-source libraries, used under their licenses (each package\'s own license file):' }),
                h('ul', { class: 'plain-list' },
                    item('ONNX Runtime', 'https://onnxruntime.ai', '(MIT): runs the AI model.'),
                    item('pdf.js', 'https://mozilla.github.io/pdf.js/', 'by Mozilla (Apache-2.0): PDF attachments.'),
                    item('jsQR', 'https://github.com/cozmo/jsQR', '(Apache-2.0), pngjs (MIT) and jpeg-js (BSD-3-Clause): QR codes in pictures.'),
                    item('fflate', 'https://github.com/101arrowz/fflate', '(MIT): Office files and archives.'),
                    item('mailparser', 'https://github.com/nodemailer/mailparser', '(MIT) and htmlparser2 (MIT): reading emails and web pages.'),
                    item('Google Cloud client libraries', 'https://github.com/googleapis/google-cloud-node', '(Apache-2.0): Firestore and Google sign-in.')),
                h('p', { class: 'small muted', text: 'Data, used under their publishers\' terms (Settings → About shows each list\'s state):' }),
                h('ul', { class: 'plain-list' },
                    item('OpenPhish', 'https://openphish.com', 'community phishing feed (OpenPhish Terms of Use).'),
                    item('Phishing Army', 'https://phishing.army', 'blocklist (CC BY-NC 4.0).'),
                    item('HaGeZi DNS Blocklists', 'https://github.com/hagezi/dns-blocklists', 'Threat Intelligence Feeds (GPL-3.0; used, not redistributed).'),
                    item('TweetFeed', 'https://tweetfeed.live', 'by Daniel López, researchers\' reports (CC0 1.0).'),
                    item('Sefinek Blacklisted-Emails', 'https://github.com/sefinek/Blacklisted-Emails', '(MIT): scam sender addresses.'),
                    item('Cloudflare Security DNS', 'https://developers.cloudflare.com/1.1.1.1/', 'and Cloudflare\'s public resolver: blocked sites; the look-alike watch.'),
                    item('Google Safe Browsing', 'https://safebrowsing.google.com', '(optional, your key).'),
                    item('Spamhaus', 'https://www.spamhaus.com', 'Data Query Service (optional, your key; no AI training on its data).'),
                    item('abuse.ch', 'https://abuse.ch', 'URLhaus, ThreatFox and MalwareBazaar (optional, your key; not-for-profit use; no AI training on its data).'),
                    item('Lumu', 'https://lumu.io', 'Defender API: your district\'s own incidents (optional, your key; no AI training on its data).'),
                    item('Tranco', 'https://tranco-list.eu', 'research ranking of the most visited sites (Le Pochat et al., NDSS 2019; free with credit): a popular shop never counts as a new storefront.'),
                    item('IANA', 'https://www.iana.org/domains/root/db', 'registry directory (RDAP): when domains were registered.'),
                    item('TinyPhishLLM', 'https://github.com/thecodewarrior2/TinyPhishLLM', 'holds the phish-tiny AI model (its own public repository; each version of the service pins one commit).')),
                h('p', { class: 'small muted', text: 'Phishing-technique research from public reports by security researchers (SANS ISC, Barracuda, Trustwave, Hoxhunt, KnowBe4, Malware on Tap and others).' })),
            h('section', { class: 'card spaced' }, h('h2', { text: 'License' }),
                h('p', { class: 'small', text: 'The service\'s own code has no open-source license yet (package.json: UNLICENSED). Its third-party components keep their own licenses, listed above.' }),
                h('p', { class: 'small muted', text: 'Google Workspace, Gmail and Google Cloud are trademarks of Google LLC. Other product names are trademarks of their owners. This service is not affiliated with or endorsed by any of them.' }))];
    }

    // --- Routing ---------------------------------------------------------------------------------
    // (0.6.205) Pages put together: each part is its own page as before, its title a heading. fold: each part a row that
    // opens when asked for (Threat feeds), and stays open while the page is redrawn; show: the part an old address named.
    const joinedOpen = new Set();
    async function partNodes(fn) {
        const nodes = [].concat(await fn(new URLSearchParams())).flat(Infinity).filter(Boolean);
        // One h1 to a page: each part's own title (at its top, or inside its header) becomes a heading of the second level.
        const demote = (el) => { const h2 = h('h2', { class: 'join-title' }); h2.append(...el.childNodes); return h2; };
        return nodes.map(n => {
            if (n.tagName === 'H1') return demote(n);
            if (n.querySelectorAll) for (const x of n.querySelectorAll('h1')) x.replaceWith(demote(x));
            return n;
        });
    }
    async function joinedPage(title, sub, parts, { fold = false, show = null } = {}) {
        if (show) joinedOpen.add(show);
        const out = [h('h1', { text: title }), h('p', { class: 'sub', text: sub })];
        const states = parts.some(p => p[4]) ? await settingsData() : null;   // (0.6.211: a part may ask its own)   // (0.6.208) a state chip at the start of each row
        for (const [key, label, line, fn, stateOf] of parts) {
            if (!fold) { out.push(h('section', { class: 'join-part', id: `part-${key}` }, await partNodes(fn))); continue; }
            const body = h('div', { class: 'join-body' });
            const row = h('details', { class: 'card join-row', id: `part-${key}` }, h('summary', {}, stateOf ? serviceChip(await stateOf(states)) : null, h('span', { class: 'join-name', text: label }), h('span', { class: 'join-line small muted', text: line })), body);
            let loaded = false;
            const load = async () => {
                if (loaded) return;
                loaded = true;
                body.replaceChildren(h('p', { class: 'small muted', text: 'Loading…' }));
                // (0.6.208) A row with its chip: the chip moved there from beside the part's title.
                try { body.replaceChildren(...await partNodes(fn)); if (stateOf) body.querySelectorAll('.title-row > .title-state').forEach(b => b.remove()); } catch (e) { loaded = false; body.replaceChildren(h('div', { class: 'alert critical', role: 'alert' }, `Couldn't load it: ${e.message}`)); }
            };
            row.addEventListener('toggle', () => { if (row.open) { joinedOpen.add(key); load(); } else joinedOpen.delete(key); });
            if (joinedOpen.has(key)) { row.open = true; await load(); }
            out.push(row);
        }
        if (show) setTimeout(() => { const el = document.getElementById(`part-${show}`); if (el) el.scrollIntoView({ block: 'start' }); }, 60);
        return out;
    }
    // (0.6.211) Google Safe Browsing has its own page under Google Services.
    const FEEDS = [['spamhaus', 'Spamhaus', 'Lists of senders and sites that send spam or phishing.', spamhausPage, (d) => optionalState(d, 'spamhaus')],
        ['abusech', 'abuse.ch', 'Lists of sites that spread malware, and MalwareBazaar\'s known malware files.', abusechPage, (d) => optionalState(d, 'abusech')],
        ['lumu', 'Lumu', 'Catches a click on a phishing link, and finds the email behind it.', () => optionalPage('lumu'), (d) => optionalState(d, 'lumu')],
        ['ftc', 'Reported numbers (FTC & FCC)', 'Phone numbers reported for scams, for the numbers in each email.', () => optionalPage('ftc'), (d) => optionalState(d, 'ftc')],
        // (0.6.210)
        ['otx', 'AlienVault OTX', 'Known malware files, when you inspect an email\'s attachments.', () => optionalPage('otx'), (d) => optionalState(d, 'otx')]];
    const feedsPage = (show) => joinedPage('Threat feeds', 'Outside lists the checks use. Open one to see whether it is on, how it is doing, and to change it.', FEEDS, { fold: true, show });
    const staffReportsPage = (show) => joinedPage('Staff reports & clicks', 'What your people report with Gmail\'s own "Report phishing", and the links they click in mail found to be phishing.',
        [['userreports', 'User reports', 'Gmail\'s "Report phishing", into Review → Reported.', userReportsPage, async () => { const x = await api('/api/user-reports'); return !(x.userReports || {}).on ? 'off' : x.health && !x.health.ok ? 'bad' : 'on'; }],
         ['clicks', 'Link clicks', 'Who clicked a link in phishing mail (found later, in Review, or answered Phishing), from Gmail\'s logs.', clicksPage, async () => { const x = await api('/api/clicks'); return !(x.clickLogs || {}).on ? 'off' : x.health && !x.health.ok ? 'bad' : 'on'; }]], { fold: true, show });
    const backupRetrainingPage = (show) => joinedPage('Backup & retraining', 'Every setting in one file to keep or move, and the examples that help retrain the AI.',
        [['backup', 'Backup', 'Every setting in one file: export it to keep, import it to move or restore.', backupPage],
         ['retraining', 'Retraining export', 'Whether the examples admins marked can be downloaded for retraining the AI.', retraining, (d) => (d.trainingExport && d.trainingExport.enabled ? 'info' : 'off')]], { fold: true, show });
    // (0.6.272) Settings → Ask the docs (Gemini): on or off, the cost limits, the model and its prices, and this month's use
    // (src/ask.js). Off until an admin turns it on with the project ID.
    const usd = (n) => `$${(Number(n) || 0).toFixed((Number(n) || 0) < 1 && n ? 3 : 2)}`;
    async function askDocsPage() {
        const d = await api('/api/ask');
        const s = d.settings, u = d.usage;
        const share = s.monthlyLimit ? Math.min(1, u.monthCost / s.monthlyLimit) : 0;
        const meter = h('div', { class: 'ask-meter', role: 'img', 'aria-label': `${Math.round(share * 100)}% of this month's limit used` }, h('span', { class: share >= 0.9 ? 'full' : '' }));
        meter.firstChild.style.width = `${Math.max(share ? 2 : 0, Math.round(share * 100))}%`;
        const out = [serviceTitle('Ask the docs (Gemini)', s.on ? 'on' : 'off', s.on ? 'questions in the menu are answered by Gemini' : 'no box in the menu'),
            h('p', { class: 'sub', text: 'A box in the menu where admins and moderators ask about the service in their own words. Gemini, on Vertex AI in this Google Cloud project, answers from the sections of this version\'s docs that match the question (the Help docs, the changelog and the AI model\'s own docs), and names them. Each question costs a little; the limits below stop it before it costs more than you allow.' })];
        if (d.demo) out.push(h('div', { class: 'alert info', role: 'status' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: 'i' }), h('div', { class: 'grow', text: 'Demo mode: no AI is called. A question shows the docs that would be sent.' })));
        out.push(h('section', { class: 'card spaced' }, h('h2', { text: 'This month' }),
            h('p', { class: 'sub', text: 'Estimated from the tokens Gemini reports and the prices below; Google\'s bill (Health → Cloud billing) is the real one. Months and days are UTC, as Google bills them.' }),
            h('div', { class: 'ask-spend' }, h('b', { text: usd(u.monthCost) }), ` of ${usd(s.monthlyLimit)} this month`, meter),
            h('dl', { class: 'kv' },
                kvRow('Questions', `${num(u.monthQuestions)} this month, ${num(u.dayQuestions)} today`),
                kvRow('Today', s.dailyLimit ? `${usd(u.dayCost)} of ${usd(s.dailyLimit)}` : `${usd(u.dayCost)} (no daily limit)`),
                kvRow('Tokens', `${num(u.monthIn)} sent, ${num(u.monthOut)} answered`),
                u.refused ? kvRow('Refused at a limit', num(u.refused)) : null)));
        const on = h('input', { type: 'checkbox', checked: s.on });
        const inp = (value, attrs = {}) => h('input', Object.assign({ type: 'text', value: String(value), autocomplete: 'off', spellcheck: 'false' }, attrs));
        const monthly = inp(s.monthlyLimit, { inputmode: 'decimal' }), daily = inp(s.dailyLimit || '', { inputmode: 'decimal', placeholder: 'none' });
        const model = inp(s.model), location = inp(s.location);
        const inP = inp(s.inputPrice, { inputmode: 'decimal' }), outP = inp(s.outputPrice, { inputmode: 'decimal' });
        const lab = (text, input) => h('label', { class: 'project' }, h('span', { text }), input);
        const fields = h('div', {},
            h('label', { class: 'choice' }, on, ' On: answer questions with Gemini (off: the menu\'s box only searches)'),
            lab('Monthly limit (US dollars)', monthly), lab('Daily limit (US dollars; empty: none)', daily),
            h('details', { class: 'ask-advanced' }, h('summary', { text: 'Model and prices' }),
                h('p', { class: 'small muted' }, `Defaults: ${d.defaults.model} at ${d.defaults.location}, $${d.defaults.inputPrice} sent and $${d.defaults.outputPrice} answered per million tokens (Google's list in December 2026; about $0.003 to $0.004 a question). A regional location costs about 10% more than global. Prices change and Google retires each model about a year after its release: check `,
                    h('a', { href: 'https://cloud.google.com/vertex-ai/generative-ai/pricing', target: '_blank', rel: 'noopener noreferrer', text: 'Google\'s price list' }), ' and ',
                    h('a', { href: 'https://cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions', target: '_blank', rel: 'noopener noreferrer', text: 'the models\' retirement dates' }),
                    ', and set the prices of the model you choose here, or the limits are measured wrongly.'),
                lab('Model (Vertex AI)', model), lab('Location (global, or a region such as us-central1)', location), lab('Input price (US dollars per million tokens)', inP), lab('Output price (US dollars per million tokens, thinking included)', outP)));
        out.push(h('section', { class: 'card spaced' }, h('h2', { text: 'Settings' }),
            h('dl', { class: 'kv' },
                kvRow('Answers', s.on ? 'On: Gemini answers questions from the docs' : 'Off: no box in the menu (nothing is sent to Gemini); Help and Settings have their own search'),
                kvRow('Cost limits', `${usd(s.monthlyLimit)} a month${s.dailyLimit ? `, ${usd(s.dailyLimit)} a day` : ', no daily limit'}`),
                kvRow('Model', `${s.model} (${s.location}), $${s.inputPrice} / $${s.outputPrice} per million tokens in / out`),
                s.by ? kvRow('Last changed', `${when(s.at)} by ${s.by}`) : null),
            isModerator() || !d.projectKnown ? null : confirmForm('Save', '/api/ask/settings', () => ({ on: on.checked, monthlyLimit: monthly.value.trim(), dailyLimit: daily.value.trim(), model: model.value.trim(), location: location.value.trim(), inputPrice: inP.value.trim(), outputPrice: outP.value.trim() }),
                (o) => { askState.on = !!(o.settings && o.settings.on); showAskPanel(); return `Ask the docs: ${o.settings.on ? 'on' : 'off'}, ${usd(o.settings.monthlyLimit)} a month.`; }, fields, 'Change…')));
        out.push(h('section', { class: 'card spaced' }, h('h2', { text: 'What is sent, and what is kept' }),
            h('ul', { class: 'ask-notes' },
                h('li', { text: 'Sent to Gemini: the question, the last few questions and answers of the same conversation, and up to eight sections of the docs. Never an email, a list or any setting of yours.' }),
                h('li', { text: 'Vertex AI runs in this Google Cloud project, under Google Cloud\'s terms: Google doesn\'t train its models on what is sent.' }),
                h('li', { text: 'Kept: nothing of the questions or answers; only this month\'s and today\'s counts, tokens and estimated cost, for the limits.' }),
                h('li', { text: 'Don\'t paste an email into the box: ask about the service, not about someone\'s message. Answers can be wrong; each names the sections it used, to check.' }),
                h('li', { text: 'Needs the Vertex AI API and the Vertex AI User role for the service (deploy/install.sh from Cloud Shell, since 0.6.272).' }))));
        return out;
    }
    // (0.6.205) Settings → Overview: each setting area as a tile, in a line, with where to change it.
    async function setupPage() {
        const d = await settingsData();
        const P = d.policy || {}, val = (k) => ((P[k] || {}).value !== undefined ? P[k].value : d[k]);
        const trusted = ((P.allowDomains && P.allowDomains.value) || d.allowDomains || []).length;
        // (0.6.212) A tile whose area is on or off starts its line with the same chip as its page.
        const hrm = await api('/api/phish-training').catch(() => null);
        const askOn = await api('/api/ask/state').then(x => x.on).catch(() => null);
        const tile = (href, title, line, chip) => h('a', { class: 'card setup-tile', href }, h('h2', { text: title }), h('p', { class: 'small' }, chip || null, chip ? ' ' : null, line));
        const stateChip = (state) => serviceChip(state);
        const group = (title, tiles) => h('section', { 'aria-label': title }, h('h2', { class: 'setup-group', text: title }), h('div', { class: 'setup-grid' }, tiles));
        return [h('h1', { text: 'Settings overview' }), h('p', { class: 'sub', text: 'What the service does, and who and what it trusts. Pick an area.' }),
            group('Protection', [
                tile('#/settings', 'Policy', `${val('mode') === 'enforce' ? 'flagged mail is moved to Spam.' : 'nothing is moved, only recorded.'} The AI alone moves mail at ${pct(val('aiThreshold'))}.`,
                    h('span', { class: `pol-pill ${pillOf('mode', val('mode')).state}`, text: pillOf('mode', val('mode')).text })),
                tile('#/allowlist', 'Sender lists', `Trusted senders (${num(trusted)} domain${trusted === 1 ? '' : 's'}), spam senders, DMARC exceptions and the other lists.`),
                tile('#/lookalikes', 'Look-alikes', 'Domains made to look like yours, and the ones that are really yours.', stateChip(d.lookalikeWatch === false ? 'off' : 'on')),
                tile('#/feeds', 'Threat feeds', 'Spamhaus, abuse.ch, Lumu, reported numbers (FTC & FCC) and AlienVault OTX.')]),
            group('Google Services', [
                tile('#/classroom', 'Google Classroom', 'Google Classroom\'s own notices, recognized as genuine.', stateChip('on')),
                tile('#/staffreports', 'Staff reports & clicks', 'What your people report with Gmail, and the phishing links they click.'),
                tile('#/safebrowsing', 'Google Safe Browsing', 'Google\'s list of dangerous sites, for the links in each email.', stateChip(safeBrowsingState(d))),
                tile('#/askdocs', 'Ask the docs (Gemini)', 'Questions about the service answered from its docs, with a cost limit.', askOn === null ? null : stateChip(askOn ? 'on' : 'off'))]),
            group('Organization', [
                tile('#/mailboxes', 'Mailboxes', 'Whose mail is checked.'),
                tile('#/summary', 'Weekly summary', 'The email the admins get each week.', stateChip(d.digest && d.digest.enabled ? 'on' : 'off')),
                tile('#/phishtraining', 'Human Risk Management', 'Your phishing-training mail, let through and recognized.', hrm ? stateChip(hrm.rules.length || hrm.domains.length ? 'on' : 'off') : null)]),
            group('System', [
                tile('#/backup', 'Backup & retraining', 'Keep every setting in one file; help retrain the AI.'),
                tile('#/update', 'Update', 'Install a newer version.'),
                tile('#/about', 'About', 'The version, the lists, and the model.')])];
    }
    const PERIOD_PAGES = new Set(['review', 'campaigns', 'users', 'messages', 'rechecked', 'health', 'readiness', 'status', 'trainingexport']);
    const ROUTES0 = { resources: resourcesPage, billing: billingPage, performance: performancePage, statistics: statisticsPage, answered: answeredPage, weights: weightsPage, combined: combinedPage, dmarc: dmarcPage, trainingexport: trainingPage, overview, review, campaigns, users, messages, message, check, rechecked, movedback: movedBack, lookalikes, health, readiness, activity, status, settings, allowlist, mailboxes, summary, retraining, safebrowsing: safeBrowsingPage, spamhaus: spamhausPage, lumu: () => optionalPage('lumu'), ftc: () => optionalPage('ftc'), abusech: abusechPage, clicks: clicksPage, userreports: userReportsPage, phishtraining: phishTrainingPage, classroom: classroomPage, backup: backupPage, update: updatePage, about,
        // Help (0.5.46)
        help: () => helpDocPage('howitworks'), helpdashboard: () => helpDocPage('dashboard'), helpalerts: () => helpDocPage('alerts'), helpprivacy: () => helpDocPage('privacy'),
        helpworkspace: () => helpDocPage('workspace'), helpinstall: () => helpDocPage('install'), helpsettings: () => helpDocPage('settings'), helpcosts: () => helpDocPage('costs'),
        helparchitecture: () => helpDocPage('architecture'), credits: creditsPage,
        helpquickstart: () => helpDocPage('quickstart'), helpfeatures: () => helpDocPage('features'), helpdecides: () => helpDocPage('decides'), helpsignals: () => helpDocPage('signals'),
        // (0.6.272)
        helpscaling: () => helpDocPage('scaling'), helpmodel: () => helpDocPage('model'), helpadultmodel: () => helpDocPage('adultmodel'), helpmodelrepo: () => helpDocPage('modelrepo'),
        helpmodelchanges: () => helpDocPage('modelchanges'), helpretraining: () => helpDocPage('retraining'), helpchangelog: () => helpDocPage('changelog'), askdocs: askDocsPage };
    // (0.6.205) The joined pages; the old addresses of their parts open them at that part.
    const ROUTES = Object.assign(ROUTES0, { setup: setupPage, feeds: (p) => feedsPage(p.get('open')),
        safebrowsing: safeBrowsingPage, spamhaus: () => feedsPage('spamhaus'), abusech: () => feedsPage('abusech'), lumu: () => feedsPage('lumu'), ftc: () => feedsPage('ftc'), otx: () => feedsPage('otx'),
        staffreports: () => staffReportsPage(null), userreports: () => staffReportsPage('userreports'), clicks: () => staffReportsPage('clicks'),
        // (0.6.211) Human Risk Management and Google Classroom, each its own page (#/training: the old address)
        training: phishTrainingPage, phishtraining: phishTrainingPage, classroom: classroomPage,
        backup: () => backupRetrainingPage(null), retraining: () => backupRetrainingPage('retraining') });
    // (0.6.0) The menu on the left: Today, Review, Mail, Health, Settings, and Help at its foot (0.6.201: no Threats;
    // its Campaigns and Re-checked are in Mail, its Look-alikes in Settings → Protection).
    // Mail, Health, Settings and Help each have their pages in a menu beside the page (Settings' in four groups).
    // The pages keep their own addresses (#/review, #/health…), so links to them still work; an email's page
    // belongs to Mail → Messages. The classic tabs: docs/DASHBOARD-ROLLBACK.md.
    const SECTIONS = {
        // (0.6.205) Google quarantine (Google's own Admin console page) is with the mail, not a section of its own.
        mail: { label: 'Mail', groups: [[null, [['messages', 'Emails'], ['check', 'Check an email'], ['campaigns', 'Campaigns'], ['rechecked', 'Found later'], ['movedback', 'Moved back'], ['users', 'People'], ['https://admin.google.com/ac/moderation', 'Google quarantine']]]] },
        // (0.6.205) In three groups: is it working, is it right, and the tuning few need.
        health: { label: 'Health', groups: [['Service', [['status', 'Service status'], ['resources', 'Resources'], ['billing', 'Cloud billing'], ['performance', 'Performance'], ['activity', 'Activity']]],
            ['Accuracy', [['readiness', 'Ready for Enforce?'], ['health', 'Model health'], ['statistics', 'Statistics'], ['answered', 'Answered by day'], ['dmarc', 'DMARC & reputation']]],
            ['Advanced tuning', [['weights', 'Proposed weights'], ['combined', 'Combined score'], ['trainingexport', 'Retraining examples']]]] },
        // (0.6.205) An overview first; the five threat feeds on one page; small pages that belong together, together.
        settings: { label: 'Settings', groups: [[null, [['setup', 'Overview']]],
            ['Protection', [['settings', 'Policy'], ['allowlist', 'Sender lists'], ['lookalikes', 'Look-alikes'], ['feeds', 'Threat feeds']]],
            ['Google Services', [['classroom', 'Google Classroom'], ['staffreports', 'Staff reports & clicks'], ['safebrowsing', 'Google Safe Browsing'], ['askdocs', 'Ask the docs (Gemini)']]],
            ['Organization', [['mailboxes', 'Mailboxes'], ['summary', 'Weekly summary'], ['phishtraining', 'Human Risk Management']]],
            ['System', [['backup', 'Backup & retraining'], ['update', 'Update'], ['about', 'About']]]] },
        // (0.6.272) In four groups, with the AI models' own docs, scaling, retraining and the changelog.
        help: { label: 'Help', groups: [[null, [['helpquickstart', 'Quickstart'], ['help', 'How it works'], ['helpfeatures', 'Features'], ['helpdecides', 'How it decides'], ['helpsignals', 'Signals and rules'], ['helpdashboard', 'The dashboard'], ['helpalerts', 'Alerts']]],
            ['Running it', [['helpprivacy', 'Your privacy'], ['helpworkspace', 'Google Workspace settings'], ['helpinstall', 'Install, upgrade & troubleshooting'], ['helpsettings', 'Settings reference'], ['helpcosts', 'Costs'], ['helpscaling', 'Scaling'], ['helparchitecture', 'Architecture deep dive']]],
            ['The AI models', [['helpmodel', 'phish-tiny'], ['helpadultmodel', 'Adult pictures'], ['helpmodelrepo', 'TinyPhishLLM'], ['helpmodelchanges', 'Model changelog'], ['helpretraining', 'Retraining']]],
            ['About', [['helpchangelog', 'Changelog'], ['credits', 'Credits & license']]]] }
    };
    const pagesOf = (section) => SECTIONS[section].groups.flatMap(([, pages]) => pages);
    // (0.6.1) What a moderator doesn't see: Health and Settings, and Settings → Look-alikes (the service refuses them too).
    const ADMIN_ONLY_SECTIONS = ['health', 'settings'], ADMIN_ONLY_PAGES = ['lookalikes'];
    const adminOnly = (place) => ADMIN_ONLY_SECTIONS.includes(place.section) || ADMIN_ONLY_PAGES.includes(place.page);
    function applyRole() {
        const mod = isModerator();
        for (const a of document.querySelectorAll('.nav a, .tabbar a')) if (ADMIN_ONLY_SECTIONS.includes(a.dataset.tab)) a.hidden = mod;
        document.body.classList.toggle('moderator', mod);
    }
    // (0.6.205) The pages that are now a part of another: their old addresses open that page at that part.
    const PAGE_OF = { message: 'messages', spamhaus: 'feeds', abusech: 'feeds', lumu: 'feeds', ftc: 'feeds', otx: 'feeds', clicks: 'staffreports', userreports: 'staffreports', training: 'phishtraining', retraining: 'backup' };
    function placeOf(name) {
        const page = PAGE_OF[name] || name;
        const section = Object.keys(SECTIONS).find(k => pagesOf(k).some(([p]) => p === page));
        return { page, section, tab: section || page };
    }
    // (0.6.208) An address or domain that may wrap only after @ . - + (not in the middle of a word), for narrow table columns.
    function breakable(text) {
        return String(text).split(/(?<=[@.+-])/).flatMap((part, i) => i ? [h('wbr'), part] : [part]);
    }

    // (0.6.271) Search in Help and Settings: a box above the section's menu. Help searches every Help doc's sections
    // (GET /api/help/search) and opens the doc at the heading found. Settings searches its own pages, the Policy
    // groups and their settings, the parts of the joined pages (SETTINGS_INDEX, here), and the dashboard guide's
    // Settings chapter and the Settings reference (the same search, two docs), and opens the page at that part.
    const HELP_ROUTE = { howitworks: 'help' };
    const helpRoute = (doc) => HELP_ROUTE[doc] || `help${doc}`;
    // The Settings guide's sections (docs/DASHBOARD.md, "## Settings") → the page each is about.
    const GUIDE_PAGES = { 'Policy': 'settings', 'Sender lists': 'allowlist', 'Look-alikes': 'lookalikes', 'Mailboxes': 'mailboxes', 'Weekly summary': 'summary',
        'Retraining': 'backup?part=retraining', 'Backup': 'backup?part=backup', 'Spamhaus': 'feeds?part=spamhaus', 'Lumu': 'feeds?part=lumu',
        'Human Risk Management': 'phishtraining', 'Link clicks': 'staffreports?part=clicks', 'Update': 'update', 'About': 'about',
        'Ask the docs (Gemini)': 'askdocs' };
    // Every setting a search can find: [route, title, where, words]. The Policy groups list their settings' names.
    function settingsIndex() {
        const TILES = { setup: 'Every setting area, at a glance', settings: 'What is moved to Spam, and when: the mode, the AI lines, the brake',
            allowlist: 'Trusted senders, spam senders, DMARC exceptions and the other lists', lookalikes: 'Domains made to look like yours, and the ones that are really yours',
            feeds: 'Spamhaus, abuse.ch, Lumu, reported numbers (FTC & FCC) and AlienVault OTX', classroom: 'Google Classroom\'s own notices, recognized as genuine',
            staffreports: 'What your people report with Gmail, and the phishing links they click', safebrowsing: 'Google\'s list of dangerous sites, for the links in each email',
            askdocs: 'Ask the docs: Gemini (Vertex AI) answers questions from the docs; on or off, monthly and daily cost limits, model, prices',
            mailboxes: 'Whose mail is checked: the pilot, the default, or the whole domain', summary: 'The email the admins get each week',
            phishtraining: 'Your phishing-training mail, let through and recognized', backup: 'Keep every setting in one file; help retrain the AI',
            update: 'Install a newer version', about: 'The version, the lists, and the model' };
        const out = [];
        for (const [group, pages] of SECTIONS.settings.groups) for (const [p, label] of pages) out.push([`settings-page:${p}`, `#/${p}`, label, group || 'Settings', TILES[p] || '']);
        const GROUP_WORDS = { skip: 'Skip review: signs sent straight to Spam without review (strict spam)', trash: 'Send to Trash: the AI\'s Trash line, the rules\' Trash score, kinds sent to the Trash',
            labels: 'Gmail labels in readers\' mailboxes: Phishing, Spam, Adult content, Sextortion, Suspicious, Promotional, Moved, Moved back',
            capacity: 'Worker capacity: emails per instance, the most instances (WORKER_CONCURRENCY, WORKER_MAX_INSTANCES)', decides: 'What is moved, what is only marked, and what is never moved',
            brake: 'The brake: stops all moving when too much moves in an hour', mode: 'Monitor or Enforce' };
        for (const [id, label, keys] of POLICY_GROUPS) {
            const names = keys.map(k => (POLICY_ROWS.find(r => r.key === k) || {}).label).filter(Boolean);
            out.push([`settings-pol:${id}`, `#/settings?part=pol-${id}`, label, 'Settings → Policy', [GROUP_WORDS[id], names.join(' · ')].filter(Boolean).join(' · ')]);
        }
        for (const [key, label, line] of FEEDS) out.push([`settings-feed:${key}`, `#/feeds?part=${key}`, label, 'Settings → Threat feeds', line]);
        out.push(['settings-part:userreports', '#/staffreports?part=userreports', 'User reports', 'Settings → Staff reports & clicks', 'Gmail\'s "Report phishing", into Review → Reported'],
            ['settings-part:clicks', '#/staffreports?part=clicks', 'Link clicks', 'Settings → Staff reports & clicks', 'Who clicked a link in phishing mail (found later, in Review, or answered Phishing), from Gmail\'s logs'],
            ['settings-part:backup', '#/backup?part=backup', 'Backup', 'Settings → Backup & retraining', 'Every setting in one file: export it to keep, import it to move or restore'],
            ['settings-part:retraining', '#/backup?part=retraining', 'Retraining export', 'Settings → Backup & retraining', 'Whether the examples admins marked can be downloaded for retraining the AI']);
        return out.map(([id, href, title, where, text]) => ({ id, href, title, where, text }));
    }
    // The same rule as the service's: every word in the title, the place or the text; a word in the title counts more.
    function matchIndex(index, q) {
        const words = [...new Set(String(q).toLowerCase().match(/[a-z0-9]+(?:[.\-_@][a-z0-9]+)*/g) || [])].slice(0, 8);
        if (!words.length) return [];
        return index.map(e => {
            const title = e.title.toLowerCase(), rest = `${e.where} ${e.text}`.toLowerCase();
            if (!words.every(w => title.includes(w) || rest.includes(w))) return null;
            return Object.assign({ score: 30 + words.reduce((n, w) => n + (title.includes(w) ? 12 : 3), 0) }, e);
        }).filter(Boolean).sort((a, b) => b.score - a.score);
    }
    const sideSearches = {};   // section → { q, results, error }: kept while the dashboard is open, so a result opened keeps the list
    async function runSideSearch(section, q) {
        if (section === 'help') {
            const d = await api(`/api/help/search?q=${encodeURIComponent(q)}`);
            return d.results.map(r => ({ href: `#/${helpRoute(r.doc)}${r.slug ? `?h=${encodeURIComponent(r.slug)}` : ''}`, title: r.heading, where: [r.docTitle].concat(r.path.slice(-1)).filter((x, i, a) => a.indexOf(x) === i).join(' → '), text: r.snippet }));
        }
        const own = matchIndex(settingsIndex(), q);
        const d = await api(`/api/help/search?q=${encodeURIComponent(q)}&doc=dashboard,settings`).catch(() => ({ results: [] }));
        const docs = d.results.filter(r => r.doc === 'settings' || r.path[0] === 'Settings' || r.heading === 'Settings').map(r => {
            const page = r.doc === 'dashboard' && GUIDE_PAGES[r.heading];
            return page ? { href: `#/${page}`, title: r.heading, where: 'Settings guide', text: r.snippet }
                : { href: `#/${helpRoute(r.doc)}${r.slug ? `?h=${encodeURIComponent(r.slug)}` : ''}`, title: r.heading, where: `Help → ${r.docTitle}`, text: r.snippet };
        });
        const seen = new Set(own.map(r => r.href));
        return own.concat(docs.filter(r => !seen.has(r.href) || r.where !== 'Settings guide')).slice(0, 25);
    }
    function sideSearchBox(section) {
        const st = sideSearches[section] || (sideSearches[section] = { q: '', results: null, error: null });
        const label = section === 'help' ? 'Search Help' : 'Search Settings';
        const id = `side-search-${section}`;
        const input = h('input', { type: 'search', id, value: st.q, placeholder: section === 'help' ? 'Search the help…' : 'Search settings…', autocomplete: 'off', spellcheck: 'false', 'aria-describedby': `${id}-count` });
        input.defaultValue = st.q;   // a query kept from before isn't a change in progress (live updates)
        const count = h('div', { class: 'side-search-count small muted', id: `${id}-count`, role: 'status' });
        const list = h('ul', { class: 'side-results' });
        const show = () => {
            list.replaceChildren();
            if (!st.q.trim()) { count.textContent = ''; return; }
            if (st.error) { count.textContent = `Couldn't search: ${st.error}`; return; }
            if (!st.results) { count.textContent = 'Searching…'; return; }
            count.textContent = st.results.length ? `${st.results.length} found` : 'Nothing found. Try fewer or other words.';
            const here = currentHash();
            list.append(...st.results.map(r => h('li', {}, h('a', { href: r.href, 'aria-current': r.href === here ? 'true' : null,
                onclick: (e) => { if (r.href === currentHash()) { e.preventDefault(); render(); } } },
                h('span', { class: 'side-result-title', text: r.title }), r.where ? h('span', { class: 'side-result-where small muted', text: r.where }) : null,
                r.text ? h('span', { class: 'side-result-text small', text: r.text }) : null))));
        };
        let timer = null, seq = 0;
        const go = () => {
            clearTimeout(timer);
            const q = input.value;
            st.q = q; st.error = null; st.results = null;
            input.defaultValue = q;
            if (!q.trim()) { show(); return; }
            show();
            timer = setTimeout(async () => {
                const mine = ++seq;
                try { const res = await runSideSearch(section, q); if (mine === seq && st.q === q) { st.results = res; show(); } }
                catch (e) { if (mine === seq) { st.error = e.message; show(); } }
            }, 250);
        };
        input.addEventListener('input', go);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && input.value) { e.preventDefault(); input.value = ''; go(); }
            else if (e.key === 'Enter') { e.preventDefault(); const a = list.querySelector('a'); if (a) a.click(); }
            else if (e.key === 'ArrowDown') { const a = list.querySelector('a'); if (a) { e.preventDefault(); a.focus(); } }
        });
        list.addEventListener('keydown', (e) => {
            if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
            const links = [...list.querySelectorAll('a')], i = links.indexOf(document.activeElement);
            if (i < 0) return;
            e.preventDefault();
            if (e.key === 'ArrowUp' && i === 0) input.focus(); else (links[i + (e.key === 'ArrowDown' ? 1 : -1)] || links[i]).focus();
        });
        show();
        return h('div', { class: 'side-search', role: 'search' }, h('label', { class: 'sr-only', for: id, text: label }),
            h('span', { class: 'side-search-icon', 'aria-hidden': 'true', text: '⌕' }), input, count, list);
    }
    // (0.6.271) A page opened at a part (?part=…: a folded row, opened) or a Help heading (?h=…): there, briefly marked.
    function showTarget(params) {
        const part = params.get('part'), head = params.get('h');
        const el = (part && document.getElementById(`part-${part}`)) || (head && document.getElementById(`h-${head}`));
        if (!el) return;
        if (el.tagName === 'DETAILS' && !el.open) el.open = true;
        setTimeout(() => {
            el.scrollIntoView({ block: 'start' });
            el.classList.remove('found-here'); void el.offsetWidth; el.classList.add('found-here');
            if (el.tabIndex >= 0 || el.getAttribute('tabindex') === '-1') el.focus({ preventScroll: true });
            else { const s = el.querySelector('summary'); if (s) s.focus({ preventScroll: true }); }
        }, 60);
    }

    function withSideMenu(section, page, nodes) {
        const s = SECTIONS[section];
        const menu = h('nav', { class: 'side', 'aria-label': s.label },
            s.groups.map(([title, pages], gi) => { const hid = title ? `side-${section}-${gi}` : null; return h('div', { class: 'side-grp', role: title ? 'group' : null, 'aria-labelledby': hid }, title ? h('div', { class: 'side-group', id: hid, text: title }) : null,
                pages.filter(([p]) => !(isModerator() && ADMIN_ONLY_PAGES.includes(p))).map(([p, label]) => (/^https:/.test(p)
                    ? h('a', { href: p, class: 'side-external', target: '_blank', rel: 'noopener noreferrer' }, label, h('span', { 'aria-hidden': 'true', text: ' ↗' }), h('span', { class: 'sr-only', text: ' (opens Google\'s Admin console in a new window)' }))
                    : h('a', { href: `#/${p}`, 'data-page': p, 'aria-current': p === page ? 'page' : null, text: label })))); }));
        const search = section === 'help' || section === 'settings' ? sideSearchBox(section) : null;
        return h('div', { class: 'with-side' }, h('div', { class: 'side-col' }, search, menu), h('div', { class: 'side-page' }, nodes));
    }
    // The phone's menu: a drawer over the page (the menu button, or More in the tab bar), closed by a choice,
    // a tap outside or Escape.
    function setDrawer(open) {
        const side = $('#sidebar');
        if (!side) return;
        side.classList.toggle('open', open);
        $('#scrim').hidden = !open;
        for (const b of [$('#menuBtn'), $('#moreBtn')]) if (b) b.setAttribute('aria-expanded', String(open));
        if (open) { const a = side.querySelector('a'); if (a) a.focus(); }
    }
    let pageBusy = () => false;   // a page sets it when live updates should wait (emails ticked on Messages, a form being filled in)
    let rendering = 0;
    // quiet: a live update (no loading fade, the scroll position kept, and on failure the page stays).
    async function render(opts = {}) {
        if (opts.quiet) return renderPage(opts);
        const bt = busyStart('Loading the page…');
        try { return await renderPage(opts); } finally { busyEnd(bt); }
    }
    async function renderPage({ quiet = false } = {}) {
        const [path, query] = (currentHash().replace(/^#\/?/, '') || 'overview').split('?');
        const name = ROUTES[path] ? path : 'overview';
        const place = placeOf(name);
        for (const a of document.querySelectorAll('.nav a, .tabbar a, .help-link')) { if (a.dataset.tab === place.tab) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
        setDrawer(false);
        for (const b of document.querySelectorAll('.range')) b.setAttribute('aria-pressed', String(Number(b.dataset.days) === days));
        // (0.6.39) The period buttons only on the pages they change (Activity has its own).
        const filters = $('.top .filters'); if (filters) filters.hidden = !PERIOD_PAGES.has(name);
        const id = ++rendering;
        if (!quiet) { view().classList.add('loading'); hideTip(); }
        pageBusy = () => false;
        const scrollY = window.scrollY;
        try {
            let nodes = isModerator() && adminOnly(place)
                ? [h('h1', { text: 'For administrators' }), h('div', { class: 'alert warning', role: 'status' }, h('span', { class: 'icon', 'aria-hidden': 'true', text: '!' }),
                    h('div', { class: 'grow' }, h('b', { text: 'This page is for the service\'s administrators.' }), ' As a moderator you can review emails: ', h('a', { href: '#/review', text: 'go to Review' }), '.'))]
                : await (async () => { const params = new URLSearchParams(query || ''); if (params.get('part')) joinedOpen.add(params.get('part')); return [].concat(await ROUTES[name](params)).flat(Infinity).filter(Boolean); })();
            if (id !== rendering) return;
            if (place.section) nodes = [withSideMenu(place.section, place.page, nodes)];
            view().textContent = '';
            view().append(...nodes);
            { const h1 = view().querySelector('h1'); pageName = h1 ? h1.textContent.trim() : ''; showTitle(); }
            foldIntro(view());
            if (quiet) window.scrollTo(0, scrollY);
            else showTarget(new URLSearchParams(query || ''));
            liveDone(null);
        } catch (e) {
            if (id !== rendering) return;
            if (quiet) { liveDone(e); return; }
            view().textContent = '';
            view().append(h('div', { class: 'alert critical', role: 'alert' }, h('span', { class: 'icon', text: '⚠️' }), h('div', {}, h('b', { text: 'Couldn\'t load this page. ' }), e.message)));
        } finally { if (id === rendering) view().classList.remove('loading'); }
    }

    // The period buttons, within how long records are kept (Settings → Policy): with 35 days, Last 90 days
    // becomes Last 35 days. The first button at or over the period is capped to it, the longer ones are hidden,
    // and a period no longer offered moves to the longest one left at or under it (else the shortest).
    function fitRanges(keep) {
        const k = Math.round(Number(keep));
        if (!(k > 0)) return;
        const buttons = [...document.querySelectorAll('.range')];
        buttons.forEach(b => { if (!b.dataset.wanted) b.dataset.wanted = b.dataset.days; });
        let shown = false;
        for (const b of buttons) {
            const want = Number(b.dataset.wanted);
            b.hidden = shown && want > k;
            if (!b.hidden) { b.dataset.days = String(Math.min(want, k)); b.textContent = `Last ${Math.min(want, k)} days`; }
            if (want >= k) shown = true;
        }
        const allowed = buttons.filter(b => !b.hidden).map(b => Number(b.dataset.days));
        if (!allowed.includes(days)) days = allowed.filter(n => n <= days).pop() || allowed[0];
        for (const b of buttons) b.setAttribute('aria-pressed', String(Number(b.dataset.days) === days));
    }
    // (0.6.11) Light, dark, or the system's setting: chosen with the switcher in the menu, kept in this browser
    // (theme.js applies it before the page is drawn). Charts read their colors when drawn, so the page is drawn again.
    const THEMES = ['system', 'light', 'dark'];
    function themeNow() { const t = document.documentElement.getAttribute('data-theme'); return t === 'light' || t === 'dark' ? t : 'system'; }
    function showTheme() { for (const b of document.querySelectorAll('[data-theme-choice]')) b.setAttribute('aria-pressed', String(b.dataset.themeChoice === themeNow())); }
    function setTheme(t) {
        if (!THEMES.includes(t)) return;
        if (t === 'system') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', t);
        try { if (t === 'system') localStorage.removeItem('spruce.theme'); else localStorage.setItem('spruce.theme', t); } catch (e) { /* not kept: this page only */ }
        showTheme();
        render({ quiet: true });
    }
    async function boot() {
        for (const b of document.querySelectorAll('.range')) b.addEventListener('click', () => setDays(b.dataset.days));
        if (MEMORY) document.addEventListener('click', (e) => { const a = e.target.closest && e.target.closest('a[href^="#/"]'); if (a) { e.preventDefault(); go(a.getAttribute('href')); } });
        else window.addEventListener('hashchange', render);
        window.addEventListener('scroll', hideTip, { passive: true });
        for (const b of document.querySelectorAll('[data-theme-choice]')) b.addEventListener('click', () => setTheme(b.dataset.themeChoice));
        showTheme();
        showKeys();
        showDetails();
        // (0.6.204) The top bar's height, so Review's answers stay in view just below it.
        { const top = document.querySelector('.top'); if (top && window.ResizeObserver) new ResizeObserver(() => document.documentElement.style.setProperty('--top-h', `${top.offsetHeight}px`)).observe(top); }
        if ($('#detailsToggle')) $('#detailsToggle').addEventListener('click', () => {
            detailsOn = !detailsOn;
            try { localStorage.setItem('spruce.details', detailsOn ? 'on' : 'off'); } catch (e) { /* not kept */ }
            showDetails();
            render({ quiet: true });
        });
        // Following the system: its change redraws the charts in the new colors.
        if (window.matchMedia) { const mq = window.matchMedia('(prefers-color-scheme: dark)'); const redraw = () => { if (themeNow() === 'system') render({ quiet: true }); }; if (mq.addEventListener) mq.addEventListener('change', redraw); }
        for (const b of [$('#menuBtn'), $('#moreBtn')]) if (b) b.addEventListener('click', () => setDrawer(!$('#sidebar').classList.contains('open')));
        if ($('#scrim')) $('#scrim').addEventListener('click', () => setDrawer(false));
        document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && $('#sidebar') && $('#sidebar').classList.contains('open')) setDrawer(false); });
        // The review queue's keys (not while typing, nor with Ctrl, Alt or Cmd).
        document.addEventListener('keydown', (e) => {
            if (!keysOn || !reviewKeys || !/^#\/?(review|message)/.test(currentHash()) || e.ctrlKey || e.metaKey || e.altKey || acting || popupOpen()) return;
            // (0.6.39) A ticked box keeps the keys working (only typing in a field stops them).
            if (e.target && (/^(TEXTAREA|SELECT)$/.test(e.target.tagName) || (e.target.tagName === 'INPUT' && !/^(checkbox|radio)$/.test(e.target.type)))) return;
            const f = reviewKeys[String(e.key).toLowerCase()];
            if (f) { e.preventDefault(); f(); }
        });
        refreshPending();
        // Live updates (not in the clickable mockup, whose data never changes).
        if (!MEMORY && $('#live')) {
            $('#live').hidden = false;
            $('#liveToggle').addEventListener('click', () => {
                live = !live;
                try { localStorage.setItem('spruce.live', live ? 'on' : 'off'); } catch (e) { /* not kept */ }
                showLive();
                if (live) liveTick();
            });
            document.addEventListener('visibilitychange', liveTick);
            setInterval(liveTick, 5000);
            showLive();
        }
        try {
            const st = await api('/api/session');
            applyRole();
            $('#who').textContent = st.admin || '';
            showMode(st.mode);
            initAsk();
            fitRanges(st.retentionDays);
            if (st.demo) $('.top-right').prepend(h('span', { class: 'demo-flag', text: 'DEMO · made-up data' }));
            $('#foot').textContent = `Checks and AI model from S.P.R.U.C.E+ (${st.model.name} ${st.model.version}). Records keep the sender, subject and the checks' findings, never email bodies, and are deleted after ${st.retentionDays} days.`;
        } catch (e) { /* the view shows the error */ }
        render();
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
