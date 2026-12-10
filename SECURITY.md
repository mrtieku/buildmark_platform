# Buildmark Platform: Security Architecture and Operating Procedure

Honest status first: what is **built and tested in code**, what **needs infrastructure** you must set up, and what is **not built**.

## 1. Built and tested (22 automated API tests + a live three-user browser test)
| Control | How it works |
|---|---|
| Named-person tokens | Each token belongs to one person and one role (`role:token:person`). Audit entries read `lead_founder (md)`, so actions are attributable. |
| Role-based access | Every internal endpoint checks the role against `policy.ROLE_ACCESS`. A Founder sees only Overview and the Founders' pack (403 elsewhere). |
| Visibility policy | Public output uses a field whitelist. Free text is screened by an advisory regex list (amounts, percentages incl. "per cent", returns, invitations, prices, notes, guarantees). **It is evadable, so every public post still needs a human approval.** The Command Centre's copy of the patterns is generated from `policy.py` and tested for drift. |
| Legal gate (C14) | Public posts and deals stay locked (423) until the securities-lawyer gate is cleared. |
| Gate clearance | Needs written evidence (reference or link, stored and hashed in the audit), the Lead Founder, and a second, **different person** in a privileged role. One person holding two tokens is refused. |
| Kill switch | `POST /internal/lock` freezes every internal endpoint (503). It **fails closed**: if the state cannot be read, internal endpoints return 503. Unlock needs two different people. |
| Failed-login defence | 5 failures from one address in 15 minutes: 24-hour block and an ALERT (optional webhook). The client address is the Nth entry from the right of `X-Forwarded-For` (`BUILDMARK_TRUSTED_PROXIES`), so a spoofed left-hand value cannot evade the block. |
| Rate and size limits | Enquiry form 3/min; desk questions 10/min and a daily cap (`BUILDMARK_AGENT_DAILY`); every text field has a maximum length. Enquiries are purged after 90 days (Act 843 minimisation). |
| CORS | Only origins in `BUILDMARK_CORS`; a wildcard stops start-up. |
| Encryption at rest | `state.json` is encrypted (Fernet: AES-128-CBC + HMAC) and written atomically. Production refuses to start without the key, tokens, CORS list and an audit sink. `BUILDMARK_DEV` is refused in production. |
| Tamper-evident audit | Hash-chained entries; `/internal/audit` reports `intact` and whether the chain matches the append-only sink. The chain alone can be recomputed by someone with write access, so the **sink is mandatory in production**. |
| Command Centre | Live mode reads and writes founders, levies, gates, documents, approvals and audit through the API (shared by everyone). The token stays in the tab's session storage only, is excluded from exports, and imports cannot change the API address. Without a connection it runs as a clearly labelled demo. |
| Consent for names | An office-holder's name appears on the public site only after the Lead Founder sets `public_name` for that person. |
| Desks (AI agents) | Deputies only: read-only role-filtered data, drafts and approval-queue items. No agent can sign, spend, vote, admit or publish. |

## 2. Needs infrastructure (not code): do these before storing real data
1. **Hide the Command Centre.** Put it behind Cloudflare Access (or Tailscale), requiring each Director's company email plus a hardware key or passkey. This is the real login; the role selector in the HTML is a demo only.
2. **Public site behind Cloudflare** (free tier): proxy on, WAF on. Host it separately from the API and the Command Centre (separate accounts/servers).
3. **Append-only log storage**: point `BUILDMARK_AUDIT_SINK` at a WORM/Object-Lock location (for example S3 Object Lock) so a breach cannot erase the trail.
4. **Backups**: run `scripts/backup.py` every Friday; the Finance Director puts the drive in the fireproof safe. Test a restore every quarter.
5. **Devices**: screen lock, disk encryption and remote wipe for every founder's phone/laptop (Google Workspace endpoint management or similar).
6. **Insurance**: D&O and cyber liability once the Company has cash.

## 3. Not built or still limited (do not assume it exists)
- **Login is bearer tokens, not single sign-on.** Tokens do not expire; rotate them at least quarterly and whenever a device is lost. Put the app behind Cloudflare Access or an identity provider for real identity and hardware-key/passkey login. Do not hand-write WebAuthn.
- **Deals data** (BSIN Register, PSN Tracker, SPV Tracker) is not yet in the API; use Cap Table Model v10 and keep deals locked until C14 is genuinely cleared.
- **Hosting caveat:** many free hosting plans (including Render's free web service) have **no persistent disk**, so `state.json` is lost on redeploy or restart. Use a plan with a persistent disk or move the state to a managed database before real data goes in, and keep the Friday backup.
- One server instance and one worker only (`--workers 1`); the failed-login and rate counters live in memory and reset on restart. Cloudflare's WAF is the main defence at scale.
- Desk questions send a role-filtered snapshot to the model provider. Record that in your Data Protection Commission registration and keep the daily cap.
- Document signing with hardware keys, just-in-time access and anomaly detection are later phases and not needed for twelve founders.

## 4. Corrections to common advice
- "Verifying the device's MAC address" is not a real control (MAC addresses are easily spoofed). Use device certificates or an access service's device-posture checks.
- Fernet is AES-128 with authentication, which is strong. If a policy requires AES-256, switch to AES-256-GCM.
- "Military-grade" claims and comparisons with banks are marketing. Measure instead: MFA on, data encrypted, backups restorable, logs immutable, access reviewed quarterly.

## 5. Founder Security SOP (adopt by Board resolution; Chief of Staff keeps the signed copy)
1. Company matters go through company email and the Command Centre, not personal WhatsApp groups.
2. Any invoice or change of bank details arriving by email is confirmed by the Finance Director with a call to the supplier's known number before payment. No exceptions.
3. Bank payments follow the dual-signature mandate (CEO/MD and Finance Director); anything over GHS 5,000 needs a verbal check with the CEO/MD.
4. Lost device: report to the Finance Director within one hour; the device is wiped remotely.
5. Break-glass envelope (master token, safe combination, lawyer's contact) is held by the external Company Secretary, opened only on a death certificate or certified incapacity.
6. Personal data (IDs, photos, next of kin) is kept only in the encrypted store; the Company is registered with the Data Protection Commission (Act 843).
7. Every six months someone independent tries to break in and the findings are fixed. The Non-Executive Directors review the audit log at the Annual Founders' Review.

## 6. Public-site copy rules (Act 929 publication hold)
The public site may state what the Company is, how it is governed in plain words, where it is in its journey, and how to contact it privately. It must not mention ownership percentages or equity pools, returns, "multiplying" capital, capital raising, partners' value, prices, notes or seats, and it must not name an individual or show a contact address that does not yet exist. Any redesign keeps this copy and changes only the visuals.
