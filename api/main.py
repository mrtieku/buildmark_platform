"""Buildmark Platform API (prototype, v0.3).
Run:  uvicorn main:app --workers 1   (from the api folder; one worker keeps the state file consistent)
Public endpoints are whitelisted. Internal endpoints need a person's token. Agents never act alone.
"""
import json, os, time, uuid, pathlib, datetime, hmac, hashlib, collections, threading, functools
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import policy
try:
    from dotenv import load_dotenv; load_dotenv()      # secrets come from .env, never from code
except ImportError:
    pass
try:
    from cryptography.fernet import Fernet
except ImportError:
    Fernet = None

BASE = pathlib.Path(__file__).parent
STATE_FILE = pathlib.Path(os.environ.get("BUILDMARK_STATE", BASE / "data" / "state.json"))
SEED = BASE / "data" / "seed.json"
AGENTS = json.loads((BASE.parent / "agents" / "agents.json").read_text(encoding="utf8"))
ENV = os.environ.get("BUILDMARK_ENV", "dev")
STORE_LOCK = threading.RLock()

# ---------- production start-up checks (fail fast, never fail open) ----------
if ENV == "prod":
    if os.environ.get("BUILDMARK_DEV") == "1": raise RuntimeError("BUILDMARK_DEV must not be set in production")
    for need_var in ("BUILDMARK_ENC_KEY", "BUILDMARK_TOKENS", "BUILDMARK_AUDIT_SINK", "BUILDMARK_CORS"):
        if not os.environ.get(need_var): raise RuntimeError(f"{need_var} is required in production")

def _fernet():
    key = os.environ.get("BUILDMARK_ENC_KEY")
    if not key:
        if ENV == "prod": raise RuntimeError("BUILDMARK_ENC_KEY is required in production")
        return None
    if Fernet is None: raise RuntimeError("cryptography package is required for encryption at rest")
    return Fernet(key.encode())

def load():
    with STORE_LOCK:
        if STATE_FILE.exists():
            raw = STATE_FILE.read_bytes(); f = _fernet()
            if f and raw[:1] != b"{": raw = f.decrypt(raw)
            return json.loads(raw.decode("utf8"))
        s = json.loads(SEED.read_text(encoding="utf8"))
        for f_ in s["founders"]:
            f_.update({"name": None, "months_perfect": 0, "grace_or_sweat_used": False, "late": 0, "absent": 0, "levies_paid": 0})
        s.update({"approvals": [], "audit": [], "legal_cleared": False, "system_locked": False, "enquiries": [], "agent_usage": {}})
        return s

def save(s):
    with STORE_LOCK:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps(s, indent=2).encode("utf8"); f = _fernet()
        tmp = STATE_FILE.with_suffix(".tmp"); tmp.write_bytes(f.encrypt(data) if f else data)
        os.replace(tmp, STATE_FILE)                      # atomic: never a half-written state file

def locked(fn):
    @functools.wraps(fn)
    def w(*a, **k):
        with STORE_LOCK: return fn(*a, **k)
    return w

# ---------- tamper-evident audit ----------
def _h(prev, entry): return hashlib.sha256((prev + json.dumps(entry, sort_keys=True)).encode()).hexdigest()
def _label(who): return f"{str(who)} ({who.person})" if getattr(who, "person", None) and who.person != str(who) else str(who)

def audit(s, who, action, detail=""):
    entry = {"t": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "who": _label(who), "action": action, "detail": detail}
    prev = s["audit"][-1]["hash"] if s["audit"] else "GENESIS"
    entry["prev"] = prev; entry["hash"] = _h(prev, {k: entry[k] for k in ("t", "who", "action", "detail")})
    s["audit"].append(entry)
    sink = os.environ.get("BUILDMARK_AUDIT_SINK")        # mount an append-only / WORM location here
    if sink:
        with open(sink, "a", encoding="utf8") as fh: fh.write(json.dumps(entry) + "\n")

def verify_chain(entries):
    prev = "GENESIS"
    for e in entries:
        if e["prev"] != prev or e["hash"] != _h(prev, {k: e[k] for k in ("t", "who", "action", "detail")}): return False
        prev = e["hash"]
    return True

def sink_matches(entries):
    sink = os.environ.get("BUILDMARK_AUDIT_SINK")
    if not sink or not entries: return None
    try:
        last = [l for l in open(sink, encoding="utf8").read().splitlines() if l][-1]
        return json.loads(last)["hash"] == entries[-1]["hash"]
    except Exception:
        return False

app = FastAPI(title="Buildmark Platform API", version="0.3")
_origins = [o.strip() for o in os.environ.get("BUILDMARK_CORS", "").split(",") if o.strip()]
if "*" in _origins: raise RuntimeError("Wildcard CORS is not allowed")
app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type", "X-Second-Approver"])

# ---------- abuse controls (in-memory, one instance; use Cloudflare/WAF in front for scale) ----------
FAILS = collections.defaultdict(list); BLOCKED = {}; HITS = collections.defaultdict(list)
FAIL_LIMIT, FAIL_WINDOW, BLOCK_SECS = 5, 900, 24 * 3600

def client_ip(request: Request):
    """Behind N trusted proxies each APPENDS the address it saw, so the client is the Nth entry from the right.
    Anything to the left of that is attacker-controlled and ignored."""
    n = int(os.environ.get("BUILDMARK_TRUSTED_PROXIES", "1" if os.environ.get("BUILDMARK_TRUST_PROXY") == "1" else "0"))
    if n > 0:
        parts = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(parts) >= n: return parts[-n]
    return request.client.host if request.client else "unknown"

@locked
def alert(msg):
    s = load(); audit(s, "system", "ALERT", msg); save(s)
    hook = os.environ.get("BUILDMARK_ALERT_WEBHOOK")
    if hook:
        try:
            import httpx; httpx.post(hook, json={"text": "Buildmark security alert: " + msg}, timeout=5)
        except Exception:
            pass

def rate_ok(key, bucket, limit, per=60):
    now = time.time(); k = (key, bucket)
    HITS[k] = [t for t in HITS[k] if now - t < per]
    if len(HITS[k]) >= limit: return False
    HITS[k].append(now); return True

_LOCK = {"mtime": None, "locked": False}
def is_locked():
    """Kill switch check. FAILS CLOSED: if the state cannot be read, the system is treated as locked."""
    try:
        m = STATE_FILE.stat().st_mtime_ns if STATE_FILE.exists() else 0
        if m != _LOCK["mtime"]:
            _LOCK["locked"] = bool(load().get("system_locked")); _LOCK["mtime"] = m
        return _LOCK["locked"]
    except Exception:
        _LOCK["mtime"] = None
        return True

@app.middleware("http")
async def guard(request: Request, call_next):
    ip = client_ip(request); path = request.url.path
    if BLOCKED.get(ip, 0) > time.time(): return JSONResponse({"detail": "Blocked"}, status_code=429)
    if path.startswith("/internal") and path != "/internal/unlock" and is_locked():
        return JSONResponse({"detail": "System locked (or state unreadable). Contact the Lead Founder."}, status_code=503)
    resp = await call_next(request)
    resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                         "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"})
    return resp

# ---------- identity ----------
class Actor(str):
    """A role plus the named person holding the token. Behaves like the role string."""
    person = None

def tokens():
    raw = os.environ.get("BUILDMARK_TOKENS", "")
    if not raw and os.environ.get("BUILDMARK_DEV") == "1" and ENV != "prod":
        raw = "lead_founder:dev-lead:md,finance_director:dev-cfo:cfo,chief_of_staff:dev-cos:cos,director:dev-dir:ned1,founder:dev-founder:f9"
    out = {}
    for item in raw.split(","):
        p = item.split(":")
        if len(p) >= 2: out[p[1]] = (p[0], p[2] if len(p) > 2 else p[0])   # role:token[:person]
    return out

def _lookup(tok):
    found = None
    for t, rp in tokens().items():
        if hmac.compare_digest(t.encode(), tok.encode()): found = rp
    return found

def who(request: Request, authorization: Optional[str] = Header(None)):
    ip = client_ip(request); rp = _lookup((authorization or "").replace("Bearer ", "").strip())
    if not rp:
        now = time.time(); FAILS[ip] = [t for t in FAILS[ip] if now - t < FAIL_WINDOW] + [now]
        if len(FAILS[ip]) >= FAIL_LIMIT:
            BLOCKED[ip] = now + BLOCK_SECS; FAILS[ip] = []
            alert(f"{FAIL_LIMIT} failed logins from {ip}; address blocked for 24 hours")
        raise HTTPException(401, "Valid token required")
    a = Actor(rp[0]); a.person = rp[1]; return a

def need(role, area):
    if not policy.can(role, area): raise HTTPException(403, f"Role '{role}' has no access to '{area}'")

def second_approver(first, x_second_approver):
    """Two-person rule: a DIFFERENT PERSON in a privileged role must also present their own token."""
    rp = _lookup((x_second_approver or "").strip())
    if not rp or rp[1] == first.person or rp[0] not in ("lead_founder", "finance_director", "director"):
        raise HTTPException(403, "Two-person approval required: a different, privileged person's token in X-Second-Approver")
    return rp

# ---------- calculations (mirror the Cap Table Model) ----------
def levy_for(scale, n):
    return sum(scale[min(i, len(scale)) - 1] for i in range(1, n + 1))

def founder_view(s, f):
    sc = s["levy_scale"]; due = levy_for(sc["late"], f["late"]) + levy_for(sc["absent"], f["absent"])
    ok = f["months_perfect"] >= 12 and not f["grace_or_sweat_used"]
    return {**f, "levy_due": due, "levy_outstanding": due - f["levies_paid"], "bonus_units": s["units"]["bonus_per_cycle"] if ok else 0}

def gates(s):
    o = [c["id"] for c in s["compliance"] if c["gate"] and not c["done"]]
    return {"open": o, "all_clear": not o}

# ---------- PUBLIC (whitelist only) ----------
@app.get("/public/profile")
def public_profile():
    try:
        s = load()
    except Exception:
        raise HTTPException(503, "Temporarily unavailable")
    c = s["company"]
    offices = [{"office": o["office"], **({"holder": o["holder"]} if o.get("public_name") and o.get("holder") else {})} for o in s["offices"]]
    return {"company": {k: c.get(k) for k in ["name", "motto", "incorporated", "nature", "official_email"]}, "offices": offices,
            "facts": [f for f in s["public_facts"] if policy.is_publishable(f)],
            "projects": [p for p in s["published_projects"] if policy.is_publishable(p.get("text", ""))],
            "notice": "This site is for information only. It is not an offer or invitation to invest, contribute or subscribe."}

@app.get("/public/policy")
def public_policy():
    return {"forbidden_patterns": policy.FORBIDDEN_PATTERNS}

class Enquiry(BaseModel):
    name: str = Field(max_length=120); contact: str = Field(max_length=160); message: str = Field(max_length=2000)

RETENTION_DAYS = int(os.environ.get("BUILDMARK_ENQUIRY_RETENTION_DAYS", "90"))

@app.post("/public/enquiry")
@locked
def enquiry(e: Enquiry, request: Request):
    if not rate_ok(client_ip(request), "enquiry", 3): raise HTTPException(429, "Too many messages. Please try again in a minute.")
    s = load(); now = time.time()
    s["enquiries"] = [x for x in s.get("enquiries", []) if now - x["t"] < RETENTION_DAYS * 86400]   # retention limit (Act 843)
    s["enquiries"].append(e.model_dump() | {"t": now}); audit(s, "public", "enquiry", "received"); save(s)
    return {"ok": True, "reply": "Thank you. We will respond privately. This is not an offer to invest."}

# ---------- INTERNAL ----------
@app.get("/internal/summary")
def summary(role: str = Depends(who)):
    need(role, "summary"); s = load()
    return {"role": str(role), "person": role.person, "company": s["company"], "gates": gates(s),
            "compliance_done": sum(c["done"] for c in s["compliance"]), "compliance_total": len(s["compliance"]),
            "pending_approvals": sum(a["status"] == "pending" for a in s["approvals"]), "legal_cleared": s["legal_cleared"]}

@app.get("/internal/cap-table")
def cap_table(role: str = Depends(who)):
    need(role, "cap_table"); s = load(); u = s["units"]; g = u["lead_grant"] + 11 * u["other_grant"]
    return {"authorised": u["authorised"], "split": {"founders_pool": u["founders_pool"], "welfare": u["welfare"], "reserve": u["reserve"]},
            "grants_issued": g, "founders_pool_balance_to_allocate": u["founders_pool"] - g,
            "check_total": u["founders_pool"] + u["welfare"] + u["reserve"] == u["authorised"],
            "note": "Notes (BSIN, PSN) carry zero Units and never appear here."}

@app.get("/internal/founders")
def founders(role: str = Depends(who)):
    need(role, "finance"); s = load()
    return [founder_view(s, f) for f in s["founders"]]

class FounderEdit(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    levies_paid: Optional[int] = Field(None, ge=0, le=1_000_000)
    months_perfect: Optional[int] = Field(None, ge=0, le=12)
    grace_or_sweat_used: Optional[bool] = None

@app.post("/internal/founders/{fid}")
@locked
def edit_founder(fid: str, e: FounderEdit, role: str = Depends(who)):
    need(role, "finance"); s = load()
    f = next((x for x in s["founders"] if x["id"] == fid), None)
    if not f: raise HTTPException(404, "Unknown founder")
    ch = {k: v for k, v in e.model_dump().items() if v is not None}
    f.update(ch); audit(s, role, "founder-edit", f"{fid}: {','.join(ch)}"); save(s)
    return founder_view(s, f)

class Attendance(BaseModel):
    founder_id: str = Field(max_length=10)
    kind: str = Field(max_length=10)       # late | absent | excused | late- | absent- (correction)
    meeting: str = Field("", max_length=120)

@app.get("/internal/attendance")
def attendance_list(role: str = Depends(who)):
    need(role, "governance"); s = load()
    return [{k: f[k] for k in ("id", "role", "name", "late", "absent")} for f in s["founders"]]

@app.post("/internal/attendance")
@locked
def attendance(a: Attendance, role: str = Depends(who)):
    need(role, "governance"); s = load()
    f = next((x for x in s["founders"] if x["id"] == a.founder_id), None)
    if not f: raise HTTPException(404, "Unknown founder")
    if a.kind not in ("late", "absent", "excused", "late-", "absent-"): raise HTTPException(422, "kind must be late, absent, excused, late- or absent-")
    if a.kind in ("late", "absent"): f[a.kind] += 1
    elif a.kind.endswith("-") and f[a.kind[:-1]] > 0: f[a.kind[:-1]] -= 1
    audit(s, role, "attendance", f"{a.founder_id} {a.kind} {a.meeting}"); save(s)
    return {k: f[k] for k in ("id", "role", "name", "late", "absent")}

@app.get("/internal/compliance")
def compliance(role: str = Depends(who)):
    need(role, "compliance"); s = load()
    return {"gates": gates(s), "tasks": s["compliance"], "legal_cleared": s["legal_cleared"]}

class Done(BaseModel):
    done: bool = True
    evidence: str = Field("", max_length=500)

@app.post("/internal/compliance/{task_id}")
@locked
def mark(task_id: str, d: Done, role: str = Depends(who), x_second_approver: Optional[str] = Header(None)):
    need(role, "compliance"); s = load()
    t = next((c for c in s["compliance"] if c["id"] == task_id), None)
    if not t: raise HTTPException(404, "Unknown task")
    if t["gate"] and d.done:
        if str(role) != "lead_founder": raise HTTPException(403, "Only the Lead Founder can clear a gate")
        if len(d.evidence.strip()) < 10: raise HTTPException(422, "Evidence is required to clear a gate (reference or link to the signed advice or document)")
        second_approver(role, x_second_approver)
        t["evidence"] = {"text": d.evidence.strip(), "by": role.person, "at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    elif t["gate"] and str(role) != "lead_founder":
        raise HTTPException(403, "Only the Lead Founder can reopen a gate")
    t["done"] = d.done
    if task_id == "C14": s["legal_cleared"] = d.done
    audit(s, role, "compliance", f"{task_id}={d.done} evidence#{hashlib.sha256(d.evidence.encode()).hexdigest()[:10]}"); save(s)
    return t

@app.get("/internal/documents")
def documents(role: str = Depends(who)):
    need(role, "documents_founder" if str(role) == "founder" else "documents"); docs = load()["documents"]
    return [d for d in docs if d["pack"] == 1] if str(role) == "founder" else docs

class OfficeEdit(BaseModel):
    holder: str = Field("", max_length=120)
    public_name: bool = False        # the person must have agreed to be named on the public site

@app.post("/internal/offices/{idx}")
@locked
def edit_office(idx: int, e: OfficeEdit, role: str = Depends(who)):
    need(role, "publish"); s = load()
    if not 0 <= idx < len(s["offices"]): raise HTTPException(404, "Unknown office")
    if e.public_name and not e.holder.strip(): raise HTTPException(422, "A name is required to publish it")
    o = s["offices"][idx]; o["holder"] = e.holder.strip() or None; o["public_name"] = e.public_name
    audit(s, role, "office", f"{o['office']}: public_name={e.public_name}"); save(s)
    return o

@app.get("/internal/deals")
def deals(role: str = Depends(who)):
    need(role, "deals"); s = load()
    return {"locked": not s["legal_cleared"], "deals": s["deals"],
            "message": "Deals are locked until the securities lawyer's written advice is recorded (C14)." if not s["legal_cleared"] else "Unlocked: a Board resolution of at least seven Directors is still required per deal."}

# ---------- Approval queue (the only road to public) ----------
class Draft(BaseModel):
    kind: str = Field("public_post", max_length=30); text: str = Field(max_length=2000); by: str = Field("human", max_length=60)

@app.post("/internal/approvals")
@locked
def submit(d: Draft, role: str = Depends(who)):
    need(role, "approvals"); s = load()
    hits = policy.forbidden_hits(d.text) if d.kind == "public_post" else []
    item = {"id": uuid.uuid4().hex[:8], "kind": d.kind, "text": d.text, "by": d.by or str(role), "role": str(role), "status": "blocked" if hits else "pending", "policy_hits": hits}
    s["approvals"].append(item); audit(s, role, "submit", item["id"]); save(s)
    return item

@app.post("/internal/approvals/{item_id}/approve")
@locked
def approve(item_id: str, role: str = Depends(who)):
    need(role, "publish"); s = load()
    it = next((a for a in s["approvals"] if a["id"] == item_id), None)
    if not it: raise HTTPException(404, "Unknown item")
    if it["status"] != "pending": raise HTTPException(409, f"Item is {it['status']}")
    if it["kind"] == "public_post":
        if not s["legal_cleared"]: raise HTTPException(423, "Public posts are on hold until legal clearance (C14) is recorded")
        if not policy.is_publishable(it["text"]): raise HTTPException(422, "Text breaches the visibility policy")
        s["published_projects"].append({"text": it["text"], "date": datetime.date.today().isoformat()})
    it["status"] = "approved"; audit(s, role, "approve", item_id); save(s)
    return it

@app.post("/internal/approvals/{item_id}/reject")
@locked
def reject(item_id: str, role: str = Depends(who)):
    need(role, "approvals"); s = load()
    it = next((a for a in s["approvals"] if a["id"] == item_id), None)
    if not it: raise HTTPException(404, "Unknown item")
    if it["status"] == "pending": it["status"] = "rejected"; audit(s, role, "reject", item_id); save(s)
    return it

@app.get("/internal/approvals")
def list_approvals(role: str = Depends(who)):
    need(role, "approvals"); return load()["approvals"]

@app.get("/internal/audit")
def audit_log(role: str = Depends(who)):
    need(role, "audit"); s = load()
    return {"intact": verify_chain(s["audit"]), "sink_matches": sink_matches(s["audit"]), "entries": s["audit"][-200:]}

@app.post("/internal/lock")
@locked
def lock(role: str = Depends(who)):
    need(role, "publish"); s = load(); s["system_locked"] = True; audit(s, role, "LOCK", "kill switch"); save(s)
    _LOCK["mtime"] = None
    return {"locked": True}

@app.post("/internal/unlock")
@locked
def unlock(role: str = Depends(who), x_second_approver: Optional[str] = Header(None)):
    need(role, "publish"); second_approver(role, x_second_approver)
    s = load(); s["system_locked"] = False; audit(s, role, "UNLOCK", "two-person unlock"); save(s)
    _LOCK["mtime"] = None
    return {"locked": False}

@app.get("/health")
def health(): return {"ok": True}

# ---------- Agents ----------
@app.get("/internal/agents")
def list_agents(role: str = Depends(who)):
    need(role, "agents"); return [a for a in AGENTS["agents"] if str(role) in a["roles_allowed"]]

class Ask(BaseModel):
    question: str = Field(max_length=1000)

def snapshot_for(role, s):
    snap = {"company": s["company"]["name"], "gates": gates(s), "tasks_open": [c["task"] for c in s["compliance"] if not c["done"]][:12],
            "documents": [f"{d['name']} {d['version']}: {d['status']}" for d in s["documents"]]}
    if policy.can(role, "finance"):
        snap["founders"] = [{k: v for k, v in founder_view(s, f).items() if k in ("id", "role", "late", "absent", "levy_outstanding", "bonus_units")} for f in s["founders"]]
    return snap

AGENT_DAILY = int(os.environ.get("BUILDMARK_AGENT_DAILY", "50"))

@app.post("/internal/agents/{agent_id}/ask")
@locked
def ask(agent_id: str, q: Ask, request: Request, role: str = Depends(who)):
    need(role, "agents")
    agent = next((a for a in AGENTS["agents"] if a["id"] == agent_id), None)
    if not agent or str(role) not in agent["roles_allowed"]: raise HTTPException(404, "No such desk for your role")
    if not rate_ok(f"{client_ip(request)}|{role.person}", "agent", 10): raise HTTPException(429, "Too many desk questions per minute")
    s = load(); day = datetime.date.today().isoformat(); used = s.setdefault("agent_usage", {}).setdefault(day, {})
    if used.get(role.person, 0) >= AGENT_DAILY: raise HTTPException(429, "Daily desk question limit reached (cost control)")
    used[role.person] = used.get(role.person, 0) + 1
    snap = snapshot_for(role, s)
    system = (f"You are the {agent['name']}, deputy to the {agent['head']} of Buildmark Ghana Limited. Mission: {agent['mission']} "
              f"You may: {', '.join(agent['can'])}. You may NOT: {', '.join(agent['cannot'])}. " + " ".join(AGENTS["principles"]) +
              " Never invent facts. Say what a human must approve. Data (role-filtered): " + json.dumps(snap))
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        out = {"mode": "offline", "answer": "LLM not configured (set ANTHROPIC_API_KEY). Data this desk would use:", "data": snap}
    else:
        import anthropic
        msg = anthropic.Anthropic(api_key=key).messages.create(model=os.environ.get("BUILDMARK_MODEL", "claude-sonnet-4-6"), max_tokens=900, system=system, messages=[{"role": "user", "content": q.question}])
        text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text"); out = {"mode": "llm", "answer": text}
        if agent["id"] == "comms_desk":
            hits = policy.forbidden_hits(text); out["policy_hits"] = hits
            if hits: out["answer"] = "[Draft withheld: it breaches the visibility policy.] Rephrase the request."
    audit(s, role, "agent", f"{agent_id}: {q.question[:80]}"); save(s)
    out.update({"agent": agent["id"], "autonomy": agent["autonomy"], "requires": "A human must review and approve before any action."})
    return out
