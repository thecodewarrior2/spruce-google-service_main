# Roadmap

What the service doesn't do yet, roughly in the order it would help.

1. **More of the extension's network checks.** Cloudflare Security, Safe Browsing, the phishing lists and
   site age are in (0.2.0), brand ownership checks too (0.5.64). Still out:
   - **Other DNS threat resolvers** (Quad9, Control D).

   Done since: **short-link expansion** (0.6.111, `FOLLOW_LINKS`: off by default; Settings → Policy, "Follow links")
   and **Safe Browsing's Update API** with local hash prefixes (0.6.140), so most link addresses are never sent.
2. **Retraining from real mail.** In since 0.3.2: the retraining export (Health → Retraining examples) and
   `docs/RETRAINING.md`. Training with the district's examples is done: its retraining exports were used for
   phish-tiny 0.19.0 and later (the latest, phish-tiny 0.35.0 (in 0.6.294; input format 6 since 0.34.0 in 0.6.283; format 5 in 0.6.254; format 4, the facts beyond the email, since 0.30.0 in 0.6.89); a spam answer since 0.26.0). Still to do: a held-out set that
   grows with each round.
3. **Campaign actions** are in (0.3.0). Still out: a campaign search over more than the last 7 days.
4. **Notifications.** Email alerts to IT are in (0.3.0: brakes, paused campaigns, large campaigns, Gmail
   gone quiet, failed jobs). Still out: chat alerts, and an optional daily digest to users of what was
   moved for them.
5. **Beyond 10,000 mailboxes:** dashboard rollups instead of every record in memory, the watch renewal
   spread over the day, a load test on a spare project. The plan, measured and with sources:
   `docs/SCALING.md`.
6. **Real admin quarantine** (Design B): an inbound gateway that adds a verdict header and a Gmail
   content-compliance rule that sends matching mail to an admin quarantine. Only if moving after
   delivery proves not to be enough.
