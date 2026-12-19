'use strict';
// (0.6.272) Ask the docs: a question answered by Gemini (Vertex AI, in this project) from this version's own docs only.
//
// The question's words find the most relevant sections of the Help docs, the changelog and the AI model's own docs
// (src/help-search.js, rankSections); only those sections and the question (and the last few questions and answers of
// the same conversation) are sent to Gemini, with the instruction to answer from them alone and to name the sections
// it used. Nothing about any email is sent, and neither questions nor answers are kept: only the day's and the month's
// question counts, tokens and estimated cost (state askUsage), for the limits.
//
// Off until an admin turns it on (Settings → Ask the docs, with the project ID). The admins set a monthly cost limit
// (and, if they want, a daily one) in US dollars; the cost is estimated from the tokens Gemini reports and the prices
// per million tokens set there (Google's price list may change: the admins keep them up to date). A question is refused
// when what it could cost at most would pass a limit.
//
// Needs (deploy/install.sh, installLevel 15): the API aiplatform.googleapis.com and, for the service's account,
// Vertex AI User (roles/aiplatform.user). It calls Vertex AI as the service itself: no key.
const { GoogleAuth } = require('google-auth-library');
const hs = require('./help-search');

const DEFAULTS = Object.freeze({
    on: false,
    // Gemini 3.5 Flash-Lite: generally available (July 2026; Google keeps it until July 2027 or later), and enough for
    // answers from given text. Gemini 2.5 Flash, Google's earlier choice, was retired on October 20, 2026.
    model: 'gemini-3.5-flash-lite',
    location: 'global',     // the global endpoint: Gemini 3 and later cost about 10% more at a regional one
    monthlyLimit: 5,        // US dollars a month; never above MAX_LIMIT
    dailyLimit: 0,          // US dollars a day; 0: none (only the monthly one)
    inputPrice: 0.30,       // US dollars per million input tokens (3.5 Flash-Lite, global, standard: Google's list, December 2026)
    outputPrice: 2.50       // US dollars per million output tokens, the answer and its reasoning (the same list)
});
const MAX_LIMIT = 1000;
const MAX_QUESTION = 1000;          // characters
const MAX_HISTORY = 4;              // earlier turns sent with a question
const MAX_CONTEXT = 32000;          // characters of docs sent with a question (about 8,000 tokens)
const MAX_OUTPUT_TOKENS = 1200;
const MODEL_RE = /^[a-z0-9][a-z0-9.\-]{1,62}$/;
const LOCATION_RE = /^[a-z0-9-]{2,30}$/;

// The settings as kept (state askDocs), with what is missing from DEFAULTS.
function settingsOf(saved) { return Object.assign({}, DEFAULTS, saved || {}); }

// A change from Settings → Ask the docs: { on, model, location, monthlyLimit, dailyLimit, inputPrice, outputPrice },
// any of them. → { settings } or { error }.
function changed(current, body) {
    const out = settingsOf(current);
    const num = (v, name, min, max) => {
        const n = Number(v);
        if (!Number.isFinite(n) || n < min || n > max) throw new Error(`${name}: a number from ${min} to ${max}.`);
        return Math.round(n * 1e4) / 1e4;
    };
    try {
        if (body.on !== undefined) out.on = body.on === true || body.on === 'true';
        if (body.model !== undefined) { const m = String(body.model).trim(); if (!MODEL_RE.test(m)) throw new Error('Model: a Vertex AI model ID such as gemini-3.5-flash-lite.'); out.model = m; }
        if (body.location !== undefined) { const l = String(body.location).trim(); if (!LOCATION_RE.test(l)) throw new Error('Location: global, or a Vertex AI region such as us-central1.'); out.location = l; }
        if (body.monthlyLimit !== undefined) out.monthlyLimit = num(body.monthlyLimit, 'Monthly limit', 0.01, MAX_LIMIT);
        if (body.dailyLimit !== undefined) out.dailyLimit = body.dailyLimit === '' || body.dailyLimit === null ? 0 : num(body.dailyLimit, 'Daily limit', 0, MAX_LIMIT);
        if (body.inputPrice !== undefined) out.inputPrice = num(body.inputPrice, 'Input price', 0.001, 100);
        if (body.outputPrice !== undefined) out.outputPrice = num(body.outputPrice, 'Output price', 0.001, 200);
    } catch (e) { return { error: `${e.message} Nothing was changed.` }; }
    if (out.dailyLimit && out.dailyLimit > out.monthlyLimit) return { error: 'The daily limit can\'t be more than the monthly one. Nothing was changed.' };
    return { settings: out };
}

const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
const monthOf = (ms) => new Date(ms).toISOString().slice(0, 7);
const costOf = (s, inTok, outTok) => (inTok * s.inputPrice + outTok * s.outputPrice) / 1e6;
// The usage as kept: { day, month, dayQuestions, dayCost, monthQuestions, monthCost, monthIn, monthOut, refused }, moved to
// today and this month (UTC: the limits follow Google's billing days, not the dashboard's time zone).
function usageNow(saved, now) {
    const u = Object.assign({ day: '', month: '', dayQuestions: 0, dayCost: 0, monthQuestions: 0, monthCost: 0, monthIn: 0, monthOut: 0, refused: 0 }, saved || {});
    if (u.month !== monthOf(now)) Object.assign(u, { month: monthOf(now), monthQuestions: 0, monthCost: 0, monthIn: 0, monthOut: 0, refused: 0 });
    if (u.day !== dayOf(now)) Object.assign(u, { day: dayOf(now), dayQuestions: 0, dayCost: 0 });
    return u;
}
// What a question could cost at most: its prompt (about 4 characters a token) and the longest answer allowed.
const worstCost = (s, promptChars) => costOf(s, Math.ceil(promptChars / 3.5), MAX_OUTPUT_TOKENS + 1024);
// Why a question can't be asked now, or null.
function limitReached(s, u, worst) {
    if (u.monthCost + worst > s.monthlyLimit) return `This month's limit for Ask the docs ($${s.monthlyLimit.toFixed(2)}) is reached ($${u.monthCost.toFixed(2)} used). An admin can raise it in Settings → Ask the docs; Help's search still works.`;
    if (s.dailyLimit && u.dayCost + worst > s.dailyLimit) return `Today's limit for Ask the docs ($${s.dailyLimit.toFixed(2)}) is reached. It starts again tomorrow (UTC), or an admin can raise it in Settings → Ask the docs; Help's search still works.`;
    return null;
}

// The sections to send: the best-ranked, each cut to its most relevant paragraphs, up to MAX_CONTEXT characters.
function contextFor(docs, question, history) {
    const q = [question].concat((history || []).filter(t => t.role === 'user').map(t => t.text).slice(-1)).join(' ');
    const ranked = hs.rankSections(docs, q, { limit: 12 });
    const out = [];
    let size = 0;
    for (const r of ranked) {
        const text = hs.excerpt(r.text, q, 6000);
        if (!text.trim()) continue;
        if (size + text.length > MAX_CONTEXT && out.length >= 3) break;
        out.push(Object.assign({}, r, { text: text.slice(0, Math.max(800, MAX_CONTEXT - size)) }));
        size += text.length;
        if (out.length >= 8) break;
    }
    return out;
}
const INSTRUCTIONS = [
    'You answer questions from the administrators of S.P.R.U.C.E Mail Protection Service, an email phishing and spam filter a school district runs in its own Google Cloud project, and about phish-tiny, the small AI model it uses.',
    'Answer only from the numbered documentation sections given with the question. If they do not hold the answer, say so plainly and suggest where in the dashboard or the docs to look; never guess or make up settings, numbers, versions or steps.',
    'Be brief and practical: a few sentences or a short list. Name dashboard places as they appear (for example Settings → Policy → Safety brake).',
    'After each fact, cite the section it came from as [1], [2] and so on, using the section numbers given.',
    'Plain text with simple Markdown only (paragraphs, lists, **bold**, `code`); no HTML, no tables, no links.',
    'Never ask for or repeat the content of anyone\'s email, names or addresses. If a question includes email content, answer the general question without repeating it.'
].join('\n');
function requestBody(question, sections, history) {
    const docs = sections.map((s, i) => `[${i + 1}] ${s.docTitle} → ${[...s.path, s.heading].filter((x, j, a) => x && a.indexOf(x) === j).join(' → ')}\n${s.text}`).join('\n\n---\n\n');
    const turns = (history || []).slice(-MAX_HISTORY).map(t => ({ role: t.role === 'model' ? 'model' : 'user', parts: [{ text: String(t.text || '').slice(0, 2000) }] }));
    return {
        systemInstruction: { parts: [{ text: INSTRUCTIONS }] },
        contents: turns.concat([{ role: 'user', parts: [{ text: `Documentation sections:\n\n${docs}\n\n===\n\nQuestion: ${question}` }] }]),
        generationConfig: { temperature: 0.2, maxOutputTokens: MAX_OUTPUT_TOKENS }
    };
}

// The Vertex AI call: generateContent on the model, as the service's own account.
function createVertex({ fetch: f = fetch, googleAuth = null } = {}) {
    let auth = googleAuth;
    return async function generate({ project, location, model, body }) {
        auth = auth || new GoogleAuth({ scopes: ['https://www.googleapis.com/auth/cloud-platform'] });
        const t = await (await auth.getClient()).getAccessToken();
        const host = location === 'global' ? 'aiplatform.googleapis.com' : `${location}-aiplatform.googleapis.com`;
        const url = `https://${host}/v1/projects/${encodeURIComponent(project)}/locations/${encodeURIComponent(location)}/publishers/google/models/${encodeURIComponent(model)}:generateContent`;
        const res = await f(url, { method: 'POST', headers: { authorization: `Bearer ${t.token || t}`, 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(60000) });
        const text = await res.text();
        if (!res.ok) {
            let why = text;
            try { why = JSON.parse(text).error.message || text; } catch (e) { /* not JSON */ }
            const err = new Error(String(why).slice(0, 600));
            err.status = res.status;
            throw err;
        }
        return JSON.parse(text);
    };
}
// Google's refusal, in words an admin can act on.
function explain(e, s) {
    const st = e.status;
    if (st === 403) return `Vertex AI refused the service (HTTP 403: ${e.message}). Run deploy/install.sh from Cloud Shell once more (0.6.272 turns on the Vertex AI API and gives the service the Vertex AI User role).`;
    if (st === 404) return `Vertex AI has no model ${s.model} at ${s.location} for this project (HTTP 404): Google may have retired it. Choose its successor in Settings → Ask the docs → Model and prices (Google's "Model versions and lifecycle" page lists them), and its prices.`;
    if (st === 429) return 'Vertex AI is busy or this project\'s quota is used up for now (HTTP 429). Try again in a minute.';
    return `Vertex AI didn't answer (${st ? `HTTP ${st}: ` : ''}${e.message}).`;
}

// { cfg, store, docs: () => [{ id, title, sections }], generate, now }
function createAsk({ cfg, store, docs, generate = null, now = () => Date.now() }) {
    const gen = generate || (cfg.demo ? null : createVertex());
    const settings = async () => settingsOf(await store.getState('askDocs').catch(() => null));
    const usage = async () => usageNow(await store.getState('askUsage').catch(() => null), now());
    let chain = Promise.resolve();   // usage is updated one question at a time (this instance)
    const addUsage = (fn) => (chain = chain.then(async () => { const u = await usage(); fn(u); await store.setState('askUsage', u); return u; }, () => null));
    return {
        settings, usage,
        async view() { const s = await settings(), u = await usage(); return { settings: s, usage: u, defaults: DEFAULTS, maxLimit: MAX_LIMIT, demo: !!cfg.demo, projectKnown: !!cfg.project || !!cfg.demo }; },
        async change(body, by) {
            const before = await settings();
            const c = changed(before, body);
            if (c.error) return Object.assign(c, { status: 400 });
            c.settings.by = by; c.settings.at = now();
            await store.setState('askDocs', c.settings);
            const s = c.settings, words = [];
            if (s.on !== before.on) words.push(s.on ? 'turned on Ask the docs (Gemini on Vertex AI answers questions from the docs)' : 'turned off Ask the docs');
            if (s.monthlyLimit !== before.monthlyLimit || s.dailyLimit !== before.dailyLimit) words.push(`set Ask the docs' cost limits: $${s.monthlyLimit.toFixed(2)} a month${s.dailyLimit ? `, $${s.dailyLimit.toFixed(2)} a day` : ', no daily limit'}`);
            if (s.model !== before.model || s.location !== before.location) words.push(`set Ask the docs' model: ${s.model} (${s.location})`);
            if (s.inputPrice !== before.inputPrice || s.outputPrice !== before.outputPrice) words.push(`set Ask the docs' prices: $${s.inputPrice} input, $${s.outputPrice} output per million tokens`);
            if (words.length) await store.addEvent({ kind: 'settings', admin: true, by, text: `${by} ${words.join('; ')}.` });
            return this.view();
        },
        // { question, history: [{ role: 'user' | 'model', text }] } → { answer, sources, usage } or { error, status }
        async ask({ question, history }) {
            const s = await settings();
            const q = String(question || '').replace(/\s+/g, ' ').trim().slice(0, MAX_QUESTION);
            if (!q) return { error: 'Type a question.', status: 400 };
            if (!s.on) return { error: 'Ask the docs is off. An admin can turn it on in Settings → Ask the docs; Help\'s search works without it.', status: 409, off: true };
            const hist = Array.isArray(history) ? history.filter(t => t && typeof t.text === 'string').slice(-MAX_HISTORY) : [];
            const sections = contextFor(docs(), q, hist);
            if (!sections.length) return { answer: 'I couldn\'t find anything about that in the docs. Try other words, or Help\'s search.', sources: [], usage: await usage() };
            const body = requestBody(q, sections, hist);
            const why = limitReached(s, await usage(), worstCost(s, JSON.stringify(body).length));
            if (why) { await addUsage(u => { u.refused++; }); return { error: why, status: 429, limit: true }; }
            const sources = sections.map((x, i) => ({ n: i + 1, doc: x.doc, docTitle: x.docTitle, heading: x.heading, slug: x.slug }));
            if (!gen) {   // demo mode: no Vertex AI; a made-up answer naming the sections found
                const u = await addUsage(x => { x.dayQuestions++; x.monthQuestions++; x.dayCost += 0.002; x.monthCost += 0.002; x.monthIn += 6000; x.monthOut += 300; });
                return { answer: `(Demo: no AI is called.) The docs that best match your question are ${sources.slice(0, 3).map(x => `**${x.heading}** in ${x.docTitle} [${x.n}]`).join(', ')}. With Ask the docs on in a real installation, Gemini answers from these sections only.`, sources: sources.slice(0, 3), usage: u, demo: true };
            }
            let res;
            try { res = await gen({ project: cfg.project, location: s.location, model: s.model, body }); }
            catch (e) { return { error: explain(e, s), status: 502 }; }
            const meta = res.usageMetadata || {};
            const inTok = Number(meta.promptTokenCount) || Math.ceil(JSON.stringify(body).length / 4);
            const outTok = (Number(meta.candidatesTokenCount) || 0) + (Number(meta.thoughtsTokenCount) || 0);
            const cost = costOf(s, inTok, outTok);
            const u = await addUsage(x => { x.dayQuestions++; x.monthQuestions++; x.dayCost += cost; x.monthCost += cost; x.monthIn += inTok; x.monthOut += outTok; });
            const cand = (res.candidates || [])[0] || {};
            const answer = ((cand.content || {}).parts || []).map(p => p.text || '').join('').trim();
            if (!answer) return { error: cand.finishReason === 'SAFETY' ? 'Gemini declined to answer that question.' : 'Gemini gave no answer. Try asking another way.', status: 502, usage: u };
            // only the sections the answer cites, in the order of their numbers
            const cited = new Set([...answer.matchAll(/\[(\d{1,2})\]/g)].map(m => Number(m[1])));
            return { answer, sources: sources.filter(x => cited.has(x.n)), usage: u, cost };
        }
    };
}

module.exports = { createAsk, createVertex, settingsOf, changed, usageNow, limitReached, worstCost, costOf, contextFor, requestBody, DEFAULTS, MAX_LIMIT, MAX_OUTPUT_TOKENS };
