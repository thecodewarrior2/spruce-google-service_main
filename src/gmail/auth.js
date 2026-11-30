'use strict';
// Access tokens to act as a user of the domain (domain-wide delegation), WITHOUT a key file: the
// service's own Cloud Run identity asks Google's IAM to sign the token request for the delegated
// service account (iamcredentials signJwt). No private key is ever downloaded or stored, so there is
// none to leak; the right to sign is an IAM role that can be revoked at any time (docs/DEPLOY.md).
const { GoogleAuth } = require('google-auth-library');
const timing = require('../timing');

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
// (0.6.109) A sign-in request Google leaves hanging: given up after TOKEN_FIRST_MS and tried again at once, with TOKEN_CALL_MS.
const TOKEN_FIRST_MS = 10000, TOKEN_CALL_MS = 20000, TOKEN_TRIES = 2;
const SCOPES = {
    gmail: 'https://www.googleapis.com/auth/gmail.modify',
    directory: 'https://www.googleapis.com/auth/admin.directory.user.readonly',
    groupMembers: 'https://www.googleapis.com/auth/admin.directory.group.member.readonly',
    // Gmail's logs (Admin SDK Reports API), only when Settings → Link clicks is turned on (0.5.35).
    reports: 'https://www.googleapis.com/auth/admin.reports.audit.readonly',
    // Google's Alert Center, only when Settings → User reports is turned on (0.6.60): Gmail's "Report phishing" reports.
    alerts: 'https://www.googleapis.com/auth/apps.alerts'
};

class DelegatedAuth {
    constructor(cfg, opts = {}) {
        this.sa = cfg.delegatedServiceAccount;
        this.fetch = opts.fetch || fetch;
        this.google = opts.googleAuth || new GoogleAuth({ scopes: ['https://www.googleapis.com/auth/cloud-platform'] });
        this.cache = new Map();          // `${scope}|${user}` → { token, exp }
        this.asking = new Map();         // the same key → the request under way (in memory only, never stored)
        this.tokenFirstMs = opts.tokenFirstMs || TOKEN_FIRST_MS;
        this.tokenCallMs = opts.tokenCallMs || TOKEN_CALL_MS;
    }
    // One request at a time per mailbox: calls that need the same new token at once share it (a campaign
    // reaches a mailbox with several notifications), instead of each asking IAM and Google.
    // A token is used until 5 minutes before it expires (an hour after it was made).
    async tokenFor(user, scope = SCOPES.gmail) {
        const key = `${scope}|${user}`;
        const hit = this.cache.get(key);
        if (hit && hit.exp - Date.now() > 5 * 60 * 1000) { timing.note('Gmail: access token for the mailbox', 0, 'memory'); return hit.token; }
        const t0 = Date.now();
        if (!this.asking.has(key)) this.asking.set(key, this.newToken(user, scope, key).finally(() => this.asking.delete(key)));
        try { return await this.asking.get(key); } finally { timing.note('Gmail: access token for the mailbox', Date.now() - t0, 'network'); }
    }
    async newToken(user, scope, key) {
        const now = Math.floor(Date.now() / 1000);
        const payload = JSON.stringify({ iss: this.sa, sub: user, scope, aud: TOKEN_URL, iat: now, exp: now + 3600 });
        const own = await (await this.google.getClient()).getAccessToken();
        // (0.6.44) Each request given up after 20 s: a hanging one held every call for this mailbox.
        // (0.6.109) Tried once more at once when Google doesn't answer (before, the email waited a minute for its next try, and
        // the error read only "The operation was aborted due to timeout", as if the email were the problem).
        const signed = await this.post(`https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${encodeURIComponent(this.sa)}:signJwt`, {
            method: 'POST', headers: { authorization: `Bearer ${own.token || own}`, 'content-type': 'application/json' }, body: JSON.stringify({ payload })
        }, `signing ${user}'s sign-in (Google IAM)`);
        if (!signed.ok) throw new Error(`signJwt for ${this.sa}: HTTP ${signed.status} ${(await signed.text()).slice(0, 200)}`);
        const { signedJwt } = await signed.json();
        const res = await this.post(TOKEN_URL, {
            method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: signedJwt }).toString()
        }, `getting ${user}'s access token (Google sign-in)`);
        if (!res.ok) throw new Error(`token for ${user}: HTTP ${res.status} ${(await res.text()).slice(0, 200)} (is domain-wide delegation set up for ${scope}?)`);
        const j = await res.json();
        this.cache.set(key, { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 });
        if (this.cache.size > 20000) this.cache.delete(this.cache.keys().next().value);
        return j.access_token;
    }
    // One request to Google's sign-in services: given up after tokenFirstMs, then tokenCallMs, TOKEN_TRIES tries in all.
    async post(url, opts, what) {
        for (let i = 0; ; i++) {
            const limit = i === 0 ? Math.min(this.tokenFirstMs, this.tokenCallMs) : this.tokenCallMs;
            try { return await this.fetch(url, Object.assign({}, opts, { signal: AbortSignal.timeout(limit) })); }
            catch (e) {
                const hung = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
                if (hung) timing.note(`Gmail: no answer from Google's sign-in within ${Math.round(limit / 1000)} s`, limit);
                if (hung && i < TOKEN_TRIES - 1) continue;
                if (hung) throw new Error(`no answer from Google while ${what} (${TOKEN_TRIES} tries; Google's side, not the email's: it is tried again)`);
                throw e;
            }
        }
    }
}

module.exports = { DelegatedAuth, SCOPES };
