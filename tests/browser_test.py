import asyncio, json, sys
from playwright.async_api import async_playwright
async def main():
    errs=[]; out={}
    async with async_playwright() as p:
        b=await p.chromium.launch()
        # ---- public site
        pg=await b.new_page(viewport={'width':1280,'height':900}); pg.on('console',lambda m: errs.append(('pub',m.text)) if m.type=='error' else None); pg.on('pageerror',lambda e: errs.append(('pub-js',str(e))))
        await pg.goto('file:///tmp/platform/public-site/index.html'); await pg.wait_for_timeout(3500)
        await pg.screenshot(path='/tmp/platform/shot_public_top.png')
        await pg.screenshot(path='/tmp/platform/shot_public_full.png',full_page=True)
        txt=await pg.inner_text('body')
        import re
        out['public_forbidden']=[w for w in ['GHS','%','return','invest ','PSN','BSIN','price'] if re.search(re.escape(w),txt) and w not in ('return',)]
        out['public_has_notice']='not an offer' in txt.lower()
        mob=await b.new_page(viewport={'width':390,'height':800}); await mob.goto('file:///tmp/platform/public-site/index.html'); await mob.wait_for_timeout(3000)
        out['mobile_overflow']=await mob.evaluate('document.documentElement.scrollWidth>document.documentElement.clientWidth')
        await mob.screenshot(path='/tmp/platform/shot_public_mobile.png')
        # ---- command centre
        cc=await b.new_page(viewport={'width':1400,'height':900}); cc.on('console',lambda m: errs.append(('cc',m.text)) if m.type=='error' else None); cc.on('pageerror',lambda e: errs.append(('cc-js',str(e))))
        await cc.goto('file:///tmp/platform/command-center/index.html'); await cc.wait_for_timeout(500)
        await cc.screenshot(path='/tmp/platform/shot_cc_overview.png')
        await cc.click('button[data-tab=founders]')
        for _ in range(4): await cc.click('button[data-inc="8|late"]')
        for _ in range(4): await cc.click('button[data-inc="8|absent"]')
        row=await cc.inner_text('tr:has-text("F09")')
        out['F09_row']=row.replace('\n',' | ')
        await cc.screenshot(path='/tmp/platform/shot_cc_founders.png')
        # role: founder
        await cc.select_option('#role','founder'); await cc.wait_for_timeout(200)
        out['founder_nav']=await cc.eval_on_selector_all('#nav button','e=>e.map(x=>x.textContent)')
        await cc.select_option('#role','lead_founder')
        # public tab: screening
        await cc.click('button[data-tab=public]')
        await cc.fill('#draft','Guaranteed 14% return! Invest GHS 10,000 today.'); await cc.wait_for_timeout(200)
        out['screen_bad']=(await cc.inner_text('#check'))[:70]
        await cc.fill('#draft','Our Kumasi office is now open for visitors.'); await cc.wait_for_timeout(200)
        out['screen_good']=(await cc.inner_text('#check'))[:60]
        await cc.click('#submitDraft'); await cc.wait_for_timeout(200)
        dialogs=[]
        cc.on('dialog',lambda d: (dialogs.append(d.message), asyncio.ensure_future(d.accept())))
        await cc.click('button[data-appr="0"]'); await cc.wait_for_timeout(300)
        out['approve_before_C14']=dialogs[:1]
        # clear C14 then approve
        await cc.click('button[data-tab=compliance]'); await cc.click('input[data-c=C14]'); await cc.click('button[data-tab=public]'); await cc.click('button[data-appr="0"]'); await cc.wait_for_timeout(200)
        out['approved']=await cc.inner_text('.chip.green')
        await cc.screenshot(path='/tmp/platform/shot_cc_public.png')
        await cc.click('button[data-tab=desks]'); await cc.fill('#q-cfo_desk','who owes levies'); await cc.click('button[data-ask=cfo_desk]'); await cc.wait_for_timeout(300)
        out['desk_answer']=(await cc.inner_text('#o-cfo_desk'))[:160].replace('\n',' | ')
        await b.close()
    print(json.dumps(out,indent=1)); print('ERRORS:',errs)
asyncio.run(main())
