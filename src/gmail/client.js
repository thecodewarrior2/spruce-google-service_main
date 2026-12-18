'use strict';
// The few Gmail and Directory API calls the service makes, over plain HTTPS. Every Gmail call names the
// user it is for (quotaUser), so quota is counted per mailbox and not all against the service account.
const { SCOPES } = require('./auth');
const timing = require('../timing');

const GMAIL = 'https://gmail.googleapis.com/gmail/v1/users';
// (0.6.44) How long one Gmail call may take before it is given up (and tried again, up to its tries).
const CALL_TIMEOUT_MS = 20000;
// (0.6.78) A read's first try is given up sooner: re-checks showed Gmail fetches taking 21 s on average, just past
// CALL_TIMEOUT_MS, as if a first try hung and the next one answered at once. A read that hangs is now tried again after
// FIRST_TRY_MS; the later tries keep CALL_TIMEOUT_MS (a large email may need it). Writes keep CALL_TIMEOUT_MS throughout.
const FIRST_TRY_MS = 8000;
const DIRECTORY = 'https://admin.googleapis.com/admin/directory/v1/users';
const GROUPS = 'https://admin.googleapis.com/admin/directory/v1/groups';
const REPORTS = 'https://admin.googleapis.com/admin/reports/v1/activity/users';
const ALERTS = 'https://alertcenter.googleapis.com/v1beta1/alerts';
const MAX_LISTED = 4000;   // messages listed from a mailbox's history at a time (the rest, next time)

class GoogleApiError extends Error {
    constructor(status, body, what) { super(`${what}: HTTP ${status} ${String(body).slice(0, 300)}`); this.status = status; }
}

class GmailClient {
    constructor(auth, opts = {}) { this.auth = auth; this.fetch = opts.fetch || fetch; this.labelIds = new Map(); this.timeoutMs = opts.timeoutMs || CALL_TIMEOUT_MS; this.firstTryMs = opts.firstTryMs || FIRST_TRY_MS; this.onTrouble = opts.onTrouble || null; }

    // One API call as user (or as an admin, with another scope and base), tried up to `tries` times while Google
    // is busy, waiting about 1 s, then 2 s between tries.
    async call(user, method, path, { query = {}, body, scope = SCOPES.gmail, base = `${GMAIL}/${encodeURIComponent(user)}` } = {}, tries = 3) {
        // A value given as a list is sent as the parameter repeated (historyTypes=a&historyTypes=b).
        const q = new URLSearchParams();
        for (const [k, v] of Object.entries(Object.assign({ quotaUser: user }, query))) for (const x of [].concat(v)) q.append(k, x);
        for (let i = 0; ; i++) {
            const token = await this.auth.tokenFor(user, scope);
            const limit = method === 'GET' && i === 0 ? Math.min(this.timeoutMs, this.firstTryMs) : this.timeoutMs;
            const t0 = Date.now();
            // (0.6.44) A call Google leaves hanging is given up after this.timeoutMs (CALL_TIMEOUT_MS) and tried again, like a busy one:
            // before, one stuck connection held an admin's answer (and everything waiting on it) until the request's limit.
            // (0.6.239) `limit` is how long Gmail may take to START answering. Once it has, the answer's body (a large email:
            // attachments, pictures) gets this.timeoutMs of its own to arrive. Before, one timer covered both, and the body
            // was read outside this try: a large email that took more than the first try's 8 s to download failed with
            // "The operation was aborted due to timeout", not tried again here, and the whole message waited a minute or
            // more for Pub/Sub to deliver it again (Health → Errors and gaps showed it as "couldn't be checked").
            const ctl = new AbortController();
            const hang = (ms) => setTimeout(() => ctl.abort(new DOMException(`no answer within ${ms} ms`, 'TimeoutError')), ms);
            let timer = hang(limit), started = false, res, text, json;
            try {
                res = await this.fetch(`${base}${path}?${q}`, { method, headers: Object.assign({ authorization: `Bearer ${token}` }, body ? { 'content-type': 'application/json' } : {}), body: body ? JSON.stringify(body) : undefined, signal: ctl.signal });
                started = true;
                clearTimeout(timer); timer = hang(this.timeoutMs);
                if (res.ok) json = res.status === 204 ? null : await res.json();
                else text = await res.text();
            } catch (e) {
                const hung = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
                // (0.6.243) Counted for Health → Performance: 'download' (a body that stalled) or 'hang' (no answer started)
                if (hung && this.onTrouble) { try { this.onTrouble(started ? 'download' : 'hang'); } catch (e2) { /* counted only */ } }
                if (hung) timing.note(started ? `Gmail: the answer took more than ${Math.round(this.timeoutMs / 1000)} s to download, tried again` : `Gmail: no answer within ${Math.round(limit / 1000)} s, tried again`, Date.now() - t0);
                if (hung && i < tries - 1) continue;
                throw hung ? new GoogleApiError(504, started ? `Gmail's answer took more than ${this.timeoutMs / 1000} s to download` : `no answer from Gmail within ${this.timeoutMs / 1000} s`, `${method} ${path}`) : e;
            } finally { clearTimeout(timer); }
            if (res.ok) return json;
            // Busy or rate-limited (Gmail answers 403 rateLimitExceeded / userRateLimitExceeded too): wait, try again.
            const busy = res.status === 429 || res.status >= 500 || (res.status === 403 && /rateLimitExceeded/i.test(text));
            if (busy && this.onTrouble) { try { this.onTrouble('busy'); } catch (e2) { /* counted only */ } }
            if (busy) timing.note(`Gmail: busy (${res.status}), waited and tried again`, Date.now() - t0);
            if (busy && i < tries - 1) { await new Promise(r => setTimeout(r, 1000 * 2 ** i + Math.random() * 500)); continue; }
            throw new GoogleApiError(res.status, text, `${method} ${path}`);
        }
    }
    profile(user) { return this.call(user, 'GET', '/profile'); }
    // Since a history id: new messages in the Inbox (ids), and messages that got the Inbox label back
    // (inboxed: the user moved them out of Spam, or "Not spam"; inboxedAt: the history id of that
    // change). historyId: where the next call starts. Throws GoogleApiError 404 when the id is too old.
    // At most about MAX_LISTED messages at a time: past that, historyId is the last change read (not the
    // mailbox's newest), so the rest is read next time instead of skipped (more: true).
    async addedSince(user, startHistoryId) {
        const ids = new Set(), inboxed = new Set(), inboxedAt = {};
        let pageToken, lastHistoryId = startHistoryId, lastRead = null;
        do {
            const r = await this.call(user, 'GET', '/history', { query: Object.assign({ startHistoryId, historyTypes: ['messageAdded', 'labelAdded'], labelId: 'INBOX', maxResults: '500' }, pageToken ? { pageToken } : {}) });
            for (const h of r.history || []) {
                for (const m of h.messagesAdded || []) if (m.message && m.message.id) ids.add(m.message.id);
                for (const l of h.labelsAdded || []) if (l.message && l.message.id && (l.labelIds || []).includes('INBOX')) { inboxed.add(l.message.id); if (h.id) inboxedAt[l.message.id] = String(h.id); }
                if (h.id) lastRead = String(h.id);
            }
            if (r.historyId) lastHistoryId = r.historyId;
            pageToken = r.nextPageToken;
        } while (pageToken && ids.size + inboxed.size < MAX_LISTED);
        const more = !!pageToken;
        return Object.assign({ ids: [...ids], inboxed: [...inboxed], inboxedAt, historyId: more ? (lastRead || startHistoryId) : lastHistoryId }, more ? { more } : {});
    }
    // A message whole (format raw: its RFC 822 bytes), with its thread, labels and dates.
    async raw(user, id) {
        const t0 = Date.now();
        const r = await this.call(user, 'GET', `/messages/${encodeURIComponent(id)}`, { query: { format: 'raw' } });
        timing.note('Gmail: the download itself (with any tries again)', Date.now() - t0);
        return { id: r.id, threadId: r.threadId, labelIds: r.labelIds || [], historyId: r.historyId ? String(r.historyId) : null, internalDate: Number(r.internalDate) || null, raw: Buffer.from(String(r.raw || ''), 'base64url') };
    }
    // (0.6.241) A message's headers, all of them in order, without its body (format metadata): for a copy of an email whose
    // body is already in memory (src/gmail/copy-bodies.js).
    async metadata(user, id) {
        const t0 = Date.now();
        const r = await this.call(user, 'GET', `/messages/${encodeURIComponent(id)}`, { query: { format: 'metadata' } });
        timing.note('Gmail: the headers alone (a copy whose body is in memory)', Date.now() - t0);
        return { id: r.id, threadId: r.threadId, labelIds: r.labelIds || [], historyId: r.historyId ? String(r.historyId) : null, internalDate: Number(r.internalDate) || null,
            headers: ((r.payload && r.payload.headers) || []).map(h => ({ name: String(h.name || ''), value: String(h.value == null ? '' : h.value) })) };
    }
    // A message's labels now (to check a held email is still in the Inbox before moving it).
    async labels(user, id) {
        const r = await this.call(user, 'GET', `/messages/${encodeURIComponent(id)}`, { query: { format: 'minimal' } });
        return r.labelIds || [];
    }
    // Message ids matching a Gmail search (q), a page at a time: { ids, next }.
    // (0.6.60) includeSpamTrash: Spam and Trash too (Gmail's search leaves them out otherwise).
    async search(user, q, { max = 100, pageToken = null, includeSpamTrash = false } = {}) {
        const r = await this.call(user, 'GET', '/messages', { query: Object.assign({ q, maxResults: String(max) }, pageToken ? { pageToken } : {}, includeSpamTrash ? { includeSpamTrash: 'true' } : {}) });
        return { ids: (r.messages || []).map(m => m.id), next: r.nextPageToken || null };
    }
    // (0.6.98) Whether a search finds anything, and Gmail's estimate of how much (one call, one result): for a sender's history.
    async searchCount(user, q) {
        const r = await this.call(user, 'GET', '/messages', { query: { q, maxResults: '1' } });
        return { any: !!(r.messages && r.messages.length), estimate: Number(r.resultSizeEstimate) || 0 };
    }
    // From, Subject, Message-ID and labels of a message, without its body.
    async headers(user, id) {
        const r = await this.call(user, 'GET', `/messages/${encodeURIComponent(id)}`, { query: { format: 'metadata', metadataHeaders: ['From', 'Subject', 'Message-ID'] } });
        const get = (n) => ((r.payload && r.payload.headers) || []).find(x => String(x.name).toLowerCase() === n.toLowerCase());
        return { id: r.id, threadId: r.threadId, labelIds: r.labelIds || [], internalDate: Number(r.internalDate) || null, from: get('From') ? get('From').value : '', subject: get('Subject') ? get('Subject').value : '', messageId: get('Message-ID') ? get('Message-ID').value : '' };
    }
    // Puts a message straight into a mailbox (the weekly summary): no sending, nothing leaves Google.
    insert(user, raw, labelIds = ['INBOX', 'UNREAD']) {
        return this.call(user, 'POST', '/messages', { query: { internalDateSource: 'dateHeader' }, body: { raw: Buffer.from(raw).toString('base64url'), labelIds } });
    }
    // How many emails a conversation (thread) holds (0.5.33: a "RE:" answering nothing this mailbox has).
    async threadSize(user, threadId) {
        const r = await this.call(user, 'GET', `/threads/${encodeURIComponent(threadId)}`, { query: { format: 'minimal', fields: 'messages(id)' } });
        return (r.messages || []).length;
    }
    // (0.6.85) The same, and whether the mailbox's owner sent one of its emails (Gmail's SENT label): { size, readerWrote }.
    async threadInfo(user, threadId) {
        const r = await this.call(user, 'GET', `/threads/${encodeURIComponent(threadId)}`, { query: { format: 'minimal', fields: 'messages(id,labelIds)' } });
        const m = r.messages || [];
        return { size: m.length, readerWrote: m.some(x => (x.labelIds || []).includes('SENT')) };
    }
    // (0.6.7) A label refused (400/404: its owner deleted our label) makes this mailbox's label ids be asked again
    // at the next try; before, every move in that mailbox failed until the instance restarted.
    modify(user, id, add = [], remove = []) {
        return this.call(user, 'POST', `/messages/${encodeURIComponent(id)}/modify`, { body: { addLabelIds: add, removeLabelIds: remove } }).catch((e) => {
            if (e && (e.status === 400 || e.status === 404)) for (const k of [...this.labelIds.keys()]) if (k.startsWith(`${user}|`)) this.labelIds.delete(k);
            throw e;
        });
    }
    // (0.6.264) The Trash (Send to Trash, an admin's Move to Trash) and out of it again (Release, Restore). gmail.modify
    // allows both: no new scope. Gmail deletes what is in the Trash after 30 days.
    trash(user, id) { return this.call(user, 'POST', `/messages/${encodeURIComponent(id)}/trash`, { body: {} }); }
    untrash(user, id) { return this.call(user, 'POST', `/messages/${encodeURIComponent(id)}/untrash`, { body: {} }); }
    // (0.6.266) Settings → Policy → Gmail labels: this mailbox's labels, name → id (one call), and a label deleted (Gmail takes it
    // off every email that has it). gmail.modify allows both: no new scope.
    async existingLabels(user) {
        const out = new Map();
        for (const l of (await this.call(user, 'GET', '/labels')).labels || []) out.set(l.name, l.id);
        return out;
    }
    async deleteLabel(user, id) {
        await this.call(user, 'DELETE', `/labels/${encodeURIComponent(id)}`);
        for (const k of [...this.labelIds.keys()]) if (k.startsWith(`${user}|`)) this.labelIds.delete(k);
    }
    // The id of a label of ours ("SPRUCE/Moved"), made if the mailbox doesn't have it yet. (0.6.7) Asked once at a
    // time per mailbox and label (two emails at once both made it: one failed), and found again if another
    // instance made it meanwhile (409).
    // (0.6.119) create: false only looks (null when the mailbox doesn't have it): what a check or a removal uses, so that
    // nothing but an actual move or an opt-in label ever makes one. A check on a retried email made SPRUCE/Moved in every
    // mailbox where an email was tried again, in monitor mode too.
    labelId(user, name, { create = true } = {}) {
        const key = `${user}|${name}`;
        if (this.labelIds.has(key)) return this.labelIds.get(key);
        if (!create) {
            return (async () => {
                const l = ((await this.call(user, 'GET', '/labels')).labels || []).find(x => x.name === name);
                if (l) this.labelIds.set(key, Promise.resolve(l.id));
                return l ? l.id : null;
            })();
        }
        const p = (async () => {
            const find = async () => ((await this.call(user, 'GET', '/labels')).labels || []).find(x => x.name === name);
            let l = await find();
            if (!l) {
                try { l = await this.call(user, 'POST', '/labels', { body: { name, labelListVisibility: 'labelShow', messageListVisibility: 'show' } }); }
                catch (e) { if (e && e.status === 409) l = await find(); if (!l) throw e; }
            }
            return l.id;
        })();
        this.labelIds.set(key, p);
        p.catch(() => { if (this.labelIds.get(key) === p) this.labelIds.delete(key); });
        return p;
    }
    // Gmail notifies the Pub/Sub topic of the mailbox's Inbox changes (a watch lasts 7 days: renewed by the daily
    // and hourly jobs); stop ends it.
    watch(user, topicName) { return this.call(user, 'POST', '/watch', { body: { topicName, labelIds: ['INBOX'], labelFilterBehavior: 'INCLUDE' } }); }
    stop(user) { return this.call(user, 'POST', '/stop'); }
    // Users of an organizational unit and its sub-units (acting as a Workspace admin).
    async usersInOu(admin, ouPath) {
        const out = [];
        let pageToken;
        do {
            const r = await this.call(admin, 'GET', '', { scope: SCOPES.directory, base: DIRECTORY,
                query: Object.assign({ customer: 'my_customer', query: `orgUnitPath='${ouPath.replace(/'/g, '')}'`, maxResults: '500', projection: 'basic' }, pageToken ? { pageToken } : {}) });
            for (const u of r.users || []) if (!u.suspended && u.primaryEmail) out.push(u.primaryEmail.toLowerCase());
            pageToken = r.nextPageToken;
        } while (pageToken);
        return out;
    }
    // (0.5.53) Every active mailbox of the organization's own domains (Settings → Mailboxes, "the whole domain"):
    // acting as a Workspace admin with the Users → Read privilege and the admin.directory.user.readonly scope (the
    // ones the colleague-name check uses). Suspended and archived users are left out, and anyone whose primary
    // address isn't at one of orgDomains. Addresses only.
    async domainUsers(admin, orgDomains = []) {
        const out = new Set();
        const domains = orgDomains.length ? orgDomains : [null];
        for (const domain of domains) {
            let pageToken;
            do {
                const r = await this.call(admin, 'GET', '', { scope: SCOPES.directory, base: DIRECTORY,
                    query: Object.assign(domain ? { domain } : { customer: 'my_customer' }, { maxResults: '500', projection: 'basic', fields: 'users(primaryEmail,suspended,archived),nextPageToken' }, pageToken ? { pageToken } : {}) });
                for (const u of r.users || []) {
                    const email = String(u.primaryEmail || '').toLowerCase();
                    if (!email || u.suspended || u.archived) continue;
                    if (orgDomains.length && !orgDomains.includes(email.split('@')[1] || '')) continue;
                    out.add(email);
                }
                pageToken = r.nextPageToken;
            } while (pageToken);
        }
        return [...out];
    }
    // The full names of the organization's users (acting as a Workspace admin: the Users → Read privilege and
    // the admin.directory.user.readonly scope), for the colleague-name check. Names only, never stored: the
    // service keeps a one-way hash of each (see Service.colleagueNames).
    async userNames(admin) {
        const out = [];
        let pageToken;
        do {
            const r = await this.call(admin, 'GET', '', { scope: SCOPES.directory, base: DIRECTORY,
                query: Object.assign({ customer: 'my_customer', maxResults: '500', projection: 'basic', fields: 'users(name/fullName,primaryEmail,aliases,creationTime,suspended,archived),nextPageToken' }, pageToken ? { pageToken } : {}) });
            // (the address only to know each person's own name: their own name in their mail is no "colleague named")
            // (0.6.94) and the aliases: mail from an alias is the same person's (src/staff-names.js)
            // (0.6.133) Not a suspended or archived account's: a student account closed years ago made the name a "colleague's"
            // on a notification about that person's teacher account at another of your domains.
            for (const u of r.users || []) if (u.name && u.name.fullName && !u.suspended && !u.archived) out.push({ name: String(u.name.fullName), email: String(u.primaryEmail || '').toLowerCase(), aliases: [].concat(u.aliases || []).map(a => String(a).toLowerCase()).slice(0, 30), createdAt: u.creationTime ? Date.parse(u.creationTime) || null : null });
            pageToken = r.nextPageToken;
        } while (pageToken);
        return out;
    }
    // Gmail's log events for one mailbox (the Admin SDK Reports API, acting as a Workspace admin with the
    // Reports privilege and the admin.reports.audit.readonly scope; 0.5.35, Settings → Link clicks):
    // eventName delivery, between two times (Google requires both, at most 30 days apart), with filters
    // such as event_info.mail_event_type==15. At most max events.
    async gmailEvents(admin, mailbox, { startTime, endTime, filters = '', max = 3000 } = {}) {
        const out = [];
        // (at most 30 days before endTime, less a minute)
        const start = Math.max(Number(startTime) || 0, Number(endTime) - 30 * 24 * 3600 * 1000 + 60000);
        let pageToken;
        do {
            const r = await this.call(admin, 'GET', `/${encodeURIComponent(mailbox)}/applications/gmail`, { scope: SCOPES.reports, base: REPORTS,
                query: Object.assign({ eventName: 'delivery', startTime: new Date(start).toISOString(), endTime: new Date(Number(endTime)).toISOString(), maxResults: '1000' }, filters ? { filters } : {}, pageToken ? { pageToken } : {}) });
            out.push(...(r.items || []));
            pageToken = r.nextPageToken;
        } while (pageToken && out.length < max);
        return out.slice(0, max);
    }
    // (0.6.60) Google's Alert Center alerts (acting as a Workspace admin with the apps.alerts scope; Settings → User
    // reports): filter such as type="User reported phishing" AND createTime >= "…", oldest first. At most max.
    async alerts(admin, { filter = '', max = 200 } = {}) {
        const out = [];
        let pageToken;
        do {
            const r = await this.call(admin, 'GET', '', { scope: SCOPES.alerts, base: ALERTS,
                query: Object.assign({ pageSize: '100', orderBy: 'createTime asc' }, filter ? { filter } : {}, pageToken ? { pageToken } : {}) });
            out.push(...(r.alerts || []));
            pageToken = r.nextPageToken;
        } while (pageToken && out.length < max);
        return out.slice(0, max);
    }
    // Whether an address is in a group, directly or through a group inside it (acting as a Workspace admin).
    async hasMember(admin, groupEmail, email) {
        try {
            const r = await this.call(admin, 'GET', `/${encodeURIComponent(groupEmail)}/hasMember/${encodeURIComponent(email)}`, { scope: SCOPES.groupMembers, base: GROUPS });
            return !!(r && r.isMember);
        } catch (e) {
            // An address Google doesn't know is not a member; a group it doesn't know is an error to show.
            if (e instanceof GoogleApiError && (e.status === 400 || e.status === 404) && !/groupKey/i.test(e.message)) return false;
            throw e;
        }
    }
    // Members of a group, with the members of groups inside it (acting as a Workspace admin). Only
    // active user accounts in the organization's own domains: a group can hold outside addresses and
    // suspended accounts, and their mail is not ours to read.
    // found (optional) is filled in with what the group listed and why entries were left out: entries,
    // inactive, outside (with outsideDomains), everyone ("all users in the organization" entries, which
    // aren't expanded), groups (groups inside it: their members are listed too).
    async groupMembers(admin, groupEmail, orgDomains = [], found = null) {
        const out = new Set();
        const f = found || {};
        Object.assign(f, { entries: 0, inactive: 0, outside: 0, outsideDomains: [], everyone: 0, groups: 0 });
        const outsideDomains = new Set();
        let pageToken;
        do {
            const r = await this.call(admin, 'GET', `/${encodeURIComponent(groupEmail)}/members`, { scope: SCOPES.groupMembers, base: GROUPS,
                query: Object.assign({ includeDerivedMembership: 'true', maxResults: '200' }, pageToken ? { pageToken } : {}) });
            for (const m of r.members || []) {
                f.entries++;
                const email = String(m.email || '').toLowerCase();
                if (m.type === 'GROUP') { f.groups++; continue; }
                if (m.type === 'CUSTOMER') { f.everyone++; continue; }
                if (m.type !== 'USER' || !email) continue;
                if (m.status && m.status !== 'ACTIVE') { f.inactive++; continue; }
                const domain = email.split('@')[1] || '';
                if (orgDomains.length && !orgDomains.includes(domain)) { f.outside++; outsideDomains.add(domain); continue; }
                out.add(email);
            }
            pageToken = r.nextPageToken;
        } while (pageToken);
        f.outsideDomains = [...outsideDomains].sort();
        return [...out];
    }
}

module.exports = { GmailClient, GoogleApiError };
