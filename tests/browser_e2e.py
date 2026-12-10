"""End-to-end: live API + Command Centre in real browsers. Run: python tests/browser_e2e.py"""
import asyncio, json, os, pathlib, subprocess, sys, tempfile, time, urllib.request
ROOT = pathlib.Path(__file__).resolve().parent.parent
from playwright.async_api import async_playwright

def wait(url, n=40):
    for _ in range(n):
        try: urllib.request.urlopen(url, timeout=1); return True
        except Exception: time.sleep(.25)
    return False

async def main():
    tmp = tempfile.mkdtemp()
    env = {**os.environ, "BUILDMARK_DEV": "1", "BUILDMARK_STATE": f"{tmp}/state.json", "BUILDMARK_CORS": "http://127.0.0.1:8001", "BUILDMARK_ENV": "dev"}
    api = subprocess.Popen([sys.executable, "-m", "uvicorn", "main:app", "--port", "8000", "--workers", "1"], cwd=ROOT / "api", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    web = subprocess.Popen([sys.executable, "-m", "http.server", "8001", "--bind", "127.0.0.1"], cwd=ROOT / "command-center", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out, errs = {}, []
    try:
        assert wait("http://127.0.0.1:8000/health") and wait("http://127.0.0.1:8001/index.html"), "servers did not start"
        async with async_playwright() as p:
            b = await p.chromium.launch()
            async def session(token):
                ctx = await b.new_context(viewport={"width": 1400, "height": 900}); pg = await ctx.new_page()
                pg.on("pageerror", lambda e: errs.append(str(e)))
                pg.on("console", lambda m: errs.append(m.text) if m.type == "error" and "fonts" not in m.text and "ERR_NAME_NOT_RESOLVED" not in m.text else None)
                await pg.goto("http://127.0.0.1:8001/index.html"); await pg.click("button[data-tab=desks]")
                await pg.fill("#apibase", "http://127.0.0.1:8000"); await pg.fill("#apitoken", token); await pg.click("#saveApi"); await pg.wait_for_timeout(700)
                return ctx, pg
            # --- the Lead Founder connects, logs lateness
            ctxA, A = await session("dev-lead")
            out["live_banner"] = "Connected as lead_founder" in await A.inner_text("#main")
            out["role_locked"] = await A.is_disabled("#role")
            await A.click("button[data-tab=founders]")
            for _ in range(3): await A.click('button[data-inc="8|late"]'); await A.wait_for_timeout(250)
            out["A_F09"] = (await A.inner_text('tr:has-text("F09")')).replace("\n", " ").replace("\t", " | ")
            # --- the Chief of Staff, on another browser, sees the SAME data
            ctxB, B = await session("dev-cos")
            await B.click("button[data-tab=founders_att]"); await B.wait_for_timeout(400)
            out["B_sees_late"] = (await B.inner_text('tr:has-text("F09")')).replace("\n", " ").replace("\t", " | ")
            out["B_nav"] = await B.eval_on_selector_all("#nav button", "e=>e.map(x=>x.textContent)")
            # --- a Founder sees only overview + documents
            ctxC, C = await session("dev-founder")
            out["C_nav"] = await C.eval_on_selector_all("#nav button", "e=>e.map(x=>x.textContent)")
            await C.click("button[data-tab=documents]"); out["C_docs_pack1_only"] = "Pack 2" not in await C.inner_text("#main") and "Pack 1" in await C.inner_text("#main")
            # --- gate clearing needs evidence + a second, different person
            answers = ["Signed advice letter ref LW/2026/041", "dev-cfo"]
            A.on("dialog", lambda d: asyncio.ensure_future(d.accept(answers.pop(0) if d.type == "prompt" and answers else None)))
            await A.click("button[data-tab=compliance]"); await A.click("input[data-c=C14]"); await A.wait_for_timeout(900)
            out["C14_done_server"] = json.loads(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8000/internal/compliance", headers={"Authorization": "Bearer dev-lead"})).read())["legal_cleared"]
            # --- secrets: not in localStorage, not in the export
            ls = await A.evaluate("JSON.stringify(localStorage)"); out["token_in_localstorage"] = "dev-lead" in ls
            await A.click("button[data-tab=audit]")
            async with A.expect_download() as dl:
                await A.click("#exp")
            path = await (await dl.value).path(); exported = open(path, encoding="utf8").read()
            out["token_in_export"] = "dev-lead" in exported or '"api"' in exported
            out["audit_chain_banner"] = "Chain intact" in await A.inner_text("#main")
            await A.screenshot(path=str(ROOT / "shot_cc_live.png"))
            await b.close()
    finally:
        api.terminate(); web.terminate()
    print(json.dumps(out, indent=1)); print("ERRORS:", errs)

asyncio.run(main())
