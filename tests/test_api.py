import os, sys, json, pathlib, re, tempfile, importlib
ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "api"))
os.environ["BUILDMARK_DEV"] = "1"
os.environ["BUILDMARK_TRUSTED_PROXIES"] = "1"
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import main, policy

c = TestClient(main.app)
def H(t, ip="10.0.0.1", **extra):
    return {"Authorization": f"Bearer {t}", "X-Forwarded-For": ip, **extra}
EVID = "Signed advice letter ref LW/2026/041 filed in the safe"

@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    """Every test starts from clean state, clean counters, no encryption, no sink."""
    monkeypatch.setattr(main, "STATE_FILE", tmp_path / "state.json")
    monkeypatch.delenv("BUILDMARK_ENC_KEY", raising=False); monkeypatch.delenv("BUILDMARK_AUDIT_SINK", raising=False)
    for d in (main.FAILS, main.BLOCKED, main.HITS): d.clear()
    main._LOCK.update({"mtime": None, "locked": False})
    yield

def clear_c14(): return c.post("/internal/compliance/C14", json={"done": True, "evidence": EVID}, headers=H("dev-lead", **{"X-Second-Approver": "dev-cfo"}))

def test_public_has_no_forbidden_content():
    r = c.get("/public/profile", headers={"X-Forwarded-For": "10.1.0.1"}).json()
    blob = json.dumps(r)
    assert "Profit Share" not in blob and "BSIN" not in blob and "units" not in r and "founders" not in r
    for f in r["facts"]: assert policy.is_publishable(f), f

def test_internal_requires_token_and_secure_headers():
    r = c.get("/internal/summary", headers={"X-Forwarded-For": "10.2.0.1"})
    assert r.status_code == 401 and r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"

def test_role_limits_and_founder_documents():
    assert c.get("/internal/cap-table", headers=H("dev-lead")).status_code == 200
    assert c.get("/internal/cap-table", headers=H("dev-founder")).status_code == 403
    assert c.get("/internal/founders", headers=H("dev-cos")).status_code == 403
    d = c.get("/internal/documents", headers=H("dev-founder"))          # founders can read their own pack
    assert d.status_code == 200 and d.json() and all(x["pack"] == 1 for x in d.json())
    assert len(c.get("/internal/documents", headers=H("dev-lead")).json()) > len(d.json())

def test_cap_table_is_pure():
    j = c.get("/internal/cap-table", headers=H("dev-lead")).json()
    assert j["check_total"] and j["founders_pool_balance_to_allocate"] == 6325

def test_escalating_levies_with_caps_and_correction():
    for _ in range(5): c.post("/internal/attendance", json={"founder_id": "F09", "kind": "late"}, headers=H("dev-lead"))
    for _ in range(4): c.post("/internal/attendance", json={"founder_id": "F09", "kind": "absent"}, headers=H("dev-lead"))
    f = lambda: [x for x in c.get("/internal/founders", headers=H("dev-lead")).json() if x["id"] == "F09"][0]
    assert f()["levy_due"] == (20 + 40 + 60 + 100 + 100) + (50 + 100 + 150 + 250)
    c.post("/internal/attendance", json={"founder_id": "F09", "kind": "late-"}, headers=H("dev-cos"))
    assert f()["late"] == 4

def test_founder_edit_bonus_rule():
    r = c.post("/internal/founders/F10", json={"months_perfect": 12}, headers=H("dev-cfo")).json()
    assert r["bonus_units"] == 5
    r = c.post("/internal/founders/F10", json={"grace_or_sweat_used": True}, headers=H("dev-cfo")).json()
    assert r["bonus_units"] == 0
    assert c.post("/internal/founders/F10", json={"months_perfect": 13}, headers=H("dev-cfo")).status_code == 422
    assert c.post("/internal/founders/F10", json={"name": "x"}, headers=H("dev-cos")).status_code == 403

def test_gate_needs_evidence_two_different_people_and_legal_hold():
    r = c.post("/internal/approvals", json={"text": "Our office is now open in Kumasi."}, headers=H("dev-cos")).json()
    assert r["status"] == "pending"
    assert c.post(f"/internal/approvals/{r['id']}/approve", headers=H("dev-lead")).status_code == 423
    G = "/internal/compliance/C14"
    assert c.post(G, json={"done": True, "evidence": EVID}, headers=H("dev-cos")).status_code == 403
    assert c.post(G, json={"done": True}, headers=H("dev-lead", **{"X-Second-Approver": "dev-cfo"})).status_code == 422     # no evidence
    assert c.post(G, json={"done": True, "evidence": EVID}, headers=H("dev-lead")).status_code == 403                    # no second approver
    assert c.post(G, json={"done": True, "evidence": EVID}, headers=H("dev-lead", **{"X-Second-Approver": "dev-lead"})).status_code == 403   # same person
    assert c.post(G, json={"done": True, "evidence": EVID}, headers=H("dev-lead", **{"X-Second-Approver": "dev-cos"})).status_code == 403    # not privileged
    assert clear_c14().status_code == 200
    t = [x for x in c.get("/internal/compliance", headers=H("dev-lead")).json()["tasks"] if x["id"] == "C14"][0]
    assert t["evidence"]["by"] == "md" and "LW/2026/041" in t["evidence"]["text"]
    assert c.post(f"/internal/approvals/{r['id']}/approve", headers=H("dev-lead")).status_code == 200
    assert any("Kumasi" in p["text"] for p in c.get("/public/profile", headers={"X-Forwarded-For": "10.1.0.2"}).json()["projects"])

def test_same_person_with_two_tokens_is_refused(monkeypatch):
    monkeypatch.setenv("BUILDMARK_TOKENS", "lead_founder:tokA:alice,director:tokB:alice,finance_director:tokC:bob")
    G = "/internal/compliance/C14"
    assert c.post(G, json={"done": True, "evidence": EVID}, headers=H("tokA", **{"X-Second-Approver": "tokB"})).status_code == 403   # alice twice
    assert c.post(G, json={"done": True, "evidence": EVID}, headers=H("tokA", **{"X-Second-Approver": "tokC"})).status_code == 200   # alice + bob

def test_policy_blocks_offers_and_evasions():
    for text in ["Invest GHS 10,000 and earn a 14% return.", "Earn fourteen per cent a year", "Pay two thousand cedis today"]:
        bad = c.post("/internal/approvals", json={"text": text}, headers=H("dev-cos")).json()
        assert bad["status"] == "blocked" and bad["policy_hits"], text
        assert c.post(f"/internal/approvals/{bad['id']}/approve", headers=H("dev-lead")).status_code == 409

def test_input_limits():
    assert c.post("/internal/approvals", json={"text": "x" * 2500}, headers=H("dev-cos")).status_code == 422
    assert c.post("/internal/agents/cfo_desk/ask", json={"question": "x" * 1500}, headers=H("dev-cfo")).status_code == 422

def test_agents_offline_scoped_and_limited(monkeypatch):
    r = c.post("/internal/agents/cfo_desk/ask", json={"question": "Who owes levies?"}, headers=H("dev-cfo")).json()
    assert r["mode"] == "offline" and r["requires"]
    assert c.post("/internal/agents/cfo_desk/ask", json={"question": "x"}, headers=H("dev-dir")).status_code == 404
    monkeypatch.setattr(main, "AGENT_DAILY", 2)
    codes = [c.post("/internal/agents/cfo_desk/ask", json={"question": "x"}, headers=H("dev-cfo", "10.4.4.4")).status_code for _ in range(3)]
    assert codes[-1] == 429

def test_failed_logins_block_ip_and_alert():
    ip = "10.9.9.9"
    for _ in range(5): assert c.get("/internal/summary", headers=H("wrong", ip)).status_code == 401
    assert c.get("/internal/summary", headers=H("dev-lead", ip)).status_code == 429
    assert c.get("/internal/summary", headers=H("dev-lead", "10.9.9.10")).status_code == 200
    log = c.get("/internal/audit", headers=H("dev-lead", "10.9.9.10")).json()
    assert any(e["action"] == "ALERT" and ip in e["detail"] for e in log["entries"])

def test_spoofed_forwarded_for_cannot_evade_block():
    # attacker rotates the LEFT-most value; the proxy-appended RIGHT-most value is what counts
    for i in range(5): c.get("/internal/summary", headers={"Authorization": "Bearer wrong", "X-Forwarded-For": f"1.1.1.{i}, 6.6.6.6"})
    r = c.get("/internal/summary", headers={"Authorization": "Bearer dev-lead", "X-Forwarded-For": "9.9.9.9, 6.6.6.6"})
    assert r.status_code == 429

def test_enquiry_rate_limit_and_size():
    body = {"name": "A", "contact": "a@x.com", "message": "Hello"}
    codes = [c.post("/public/enquiry", json=body, headers={"X-Forwarded-For": "10.7.7.7"}).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert c.post("/public/enquiry", json={**body, "message": "x" * 2500}, headers={"X-Forwarded-For": "10.7.7.8"}).status_code == 422

def test_kill_switch_two_person_unlock():
    assert c.post("/internal/lock", headers=H("dev-cos", "10.5.5.1")).status_code == 403
    assert c.post("/internal/lock", headers=H("dev-lead", "10.5.5.1")).status_code == 200
    assert c.get("/internal/summary", headers=H("dev-lead", "10.5.5.1")).status_code == 503
    assert c.get("/public/profile", headers={"X-Forwarded-For": "10.5.5.2"}).status_code == 200
    assert c.post("/internal/unlock", headers=H("dev-lead", "10.5.5.1")).status_code == 403
    assert c.post("/internal/unlock", headers=H("dev-lead", "10.5.5.1", **{"X-Second-Approver": "dev-cfo"})).status_code == 200
    assert c.get("/internal/summary", headers=H("dev-lead", "10.5.5.1")).status_code == 200

def test_kill_switch_fails_closed_on_unreadable_state():
    c.get("/internal/summary", headers=H("dev-lead"))          # create state
    main.STATE_FILE.write_bytes(b"{ this is corrupt")
    assert c.get("/internal/summary", headers=H("dev-lead")).status_code == 503
    assert c.get("/public/profile", headers={"X-Forwarded-For": "10.8.8.8"}).status_code == 503        # nothing leaks from a corrupt store

def test_audit_chain_detects_tampering_and_sink(tmp_path, monkeypatch):
    sink = tmp_path / "audit.log"; monkeypatch.setenv("BUILDMARK_AUDIT_SINK", str(sink))
    c.post("/internal/attendance", json={"founder_id": "F09", "kind": "late"}, headers=H("dev-lead", "10.6.6.1"))
    log = c.get("/internal/audit", headers=H("dev-lead", "10.6.6.1")).json()
    assert log["intact"] is True and log["sink_matches"] is True
    s = main.load(); s["audit"][0]["detail"] = "edited"
    assert not main.verify_chain(s["audit"])
    s2 = main.load(); s2["audit"][-1]["hash"] = "0" * 64; main.save(s2)
    assert c.get("/internal/audit", headers=H("dev-lead", "10.6.6.1")).json()["intact"] is False

def test_encryption_at_rest(monkeypatch):
    monkeypatch.setenv("BUILDMARK_ENC_KEY", Fernet.generate_key().decode())
    s = main.load(); s["company"]["rc_number"] = "RC-TEST-123"; main.save(s)
    raw = main.STATE_FILE.read_bytes()
    assert b"RC-TEST-123" not in raw and b"Buildmark" not in raw
    assert main.load()["company"]["rc_number"] == "RC-TEST-123"
    monkeypatch.setenv("BUILDMARK_ENC_KEY", Fernet.generate_key().decode())
    with pytest.raises(Exception): main.load()

def test_no_wildcard_cors_and_prod_requirements():
    assert "*" not in main._origins
    code = "import os;os.environ.update(BUILDMARK_ENV='prod',BUILDMARK_DEV='1');import sys;sys.path.insert(0,r'%s');import main" % (ROOT / "api")
    import subprocess
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode != 0 and "production" in r.stderr

def test_command_centre_patterns_match_policy():
    html = (ROOT / "command-center" / "index.html").read_text(encoding="utf8")
    m = re.search(r"const FORBIDDEN=(\[.*?\]);\nconst hits", html, flags=re.S)
    assert m and m.group(1) == policy.js_array(), "run scripts/sync_policy.py"

def test_command_centre_export_strips_secrets():
    html = (ROOT / "command-center" / "index.html").read_text(encoding="utf8")
    assert "delete copy.api" in html and "sessionStorage" in html

def test_office_name_published_only_with_consent_flag():
    assert c.post("/internal/offices/0", json={"holder": "A. Person", "public_name": False}, headers=H("dev-lead")).status_code == 200
    pub = c.get("/public/profile", headers={"X-Forwarded-For": "10.3.3.3"}).json()["offices"][0]
    assert "holder" not in pub
    assert c.post("/internal/offices/0", json={"holder": "A. Person", "public_name": True}, headers=H("dev-lead")).status_code == 200
    assert c.get("/public/profile", headers={"X-Forwarded-For": "10.3.3.3"}).json()["offices"][0]["holder"] == "A. Person"
    assert c.post("/internal/offices/0", json={"holder": "x", "public_name": True}, headers=H("dev-cos")).status_code == 403
    assert c.post("/internal/offices/0", json={"holder": "", "public_name": True}, headers=H("dev-lead")).status_code == 422
