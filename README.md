# Buildmark Platform (prototype)

| Folder | What it is |
|---|---|
| `public-site/index.html` | The public website. Information only; no offers. Works standalone or fed by `/public/profile`. |
| `command-center/index.html` | The internal Command Centre: overview, founders and levies, gates, documents, public-visibility control, deals (locked), desks, audit. Browser-only demo data store. |
| `api/` | FastAPI backend: role-based access, visibility policy, gates, approval queue, escalating levies, kill switch, audit chain, desks. |
| `agents/agents.json` | The seven desks (deputies to the heads) and the principles that bind them. |
| `tests/` | 22 API tests (`pytest`), plus `tests/browser_e2e.py` (live API, three users in real browsers). |
| `SECURITY.md` | What is built, what needs infrastructure, what is not built, and the Founder Security SOP. |

## Run locally
```
pip install -r requirements.txt
cd api
BUILDMARK_DEV=1 uvicorn main:app --workers 1     # dev tokens: dev-lead, dev-cfo, dev-cos, dev-dir, dev-founder
cd .. && python -m pytest -q tests
```
Serve `command-center/` and `public-site/` from any static host, list their origins in `BUILDMARK_CORS`, open the Command Centre, go to Desks and connect with your personal token. For the LLM desks set `ANTHROPIC_API_KEY`.

Tokens are configured as `BUILDMARK_TOKENS=role:token:person,...` (one named person per token).

## Production (summary)
Copy `.env.example` to `.env`, generate `BUILDMARK_ENC_KEY` with `python scripts/genkey.py`, set long random tokens, build the Docker image, and put the API and Command Centre behind Cloudflare Access. See `SECURITY.md`.

## Rules the software enforces
- The public site shows only the whitelist; offers, returns, prices, notes and amounts are blocked.
- Nothing goes public and no deal unlocks until the securities-lawyer gate (C14) is cleared by the Lead Founder and a second approver.
- Agents draft and prepare; humans decide.
- Levies escalate (late 20/40/60/100; absent 50/100/150/250) and are tracked separately from contributions.
- Notes (BSIN, PSN) carry zero Units and never touch the 70/5/25 Cap Table.

## Before real data
1. Put the Command Centre behind Cloudflare Access or similar.
2. Use persistent storage (see SECURITY.md, section 3) and set `BUILDMARK_ENC_KEY`, `BUILDMARK_AUDIT_SINK`, `BUILDMARK_TOKENS`, `BUILDMARK_CORS`.
3. Keep gate C14 open until a lawyer's written advice exists.
