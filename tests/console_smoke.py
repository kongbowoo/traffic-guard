"""Test the console in Chrome with an isolated SQLite database and loopback HTTP."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "web"))
if os.getenv("TG_DATABASE_URL"):
    sys.exit("Unset TG_DATABASE_URL for the isolated browser test")
import server as app


def go(p,name):
    button=p.locator("nav").get_by_role("button",name=name,exact=True)
    if not button.is_visible():
        p.click("#nav-toggle")
    button.click()


def exercise(p, root):
    errors = []
    requests = []
    p.on("request", lambda r: requests.append(r.url))
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("dialog", lambda dialog: dialog.accept())
    p.set_viewport_size({"width":1280,"height":900})
    response=p.goto(f"http://127.0.0.1:{app.PORT}/")
    assert response.headers['content-security-policy']=="default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    assert p.locator('#login button svg.tg-icon[aria-hidden="true"] path').count()==1
    assert p.locator('#login button').inner_text().strip()=="登录"
    p.fill("#login [name=name]", "admin")
    p.fill("#login [name=password]", "test-only-secret")
    p.click("#login button")
    # Assert the workbench uses genuine empty states and real protocol counts.
    p.wait_for_selector("#console")
    assert p.locator("nav button[aria-current=page]").inner_text() == "安全态势总览"
    assert p.locator("nav button").count()==16
    assert p.locator('nav button > svg.tg-icon[aria-hidden="true"][focusable="false"] path').count()==16
    assert p.evaluate("Array.from(document.querySelectorAll('nav svg')).every(el=>el.getBoundingClientRect().width>0)")
    p.set_viewport_size({"width":390,"height":900})
    p.click("#nav-toggle")
    assert p.locator("nav").is_visible() and p.evaluate("document.documentElement.scrollWidth <= innerWidth")
    p.screenshot(path="console-icons-mobile-nav-390.png",full_page=True)
    p.click("#nav-toggle")
    p.set_viewport_size({"width":1280,"height":900})
    p.wait_for_selector("#o-cards b")
    assert p.locator("#o-cards .tg-icon").count()==8
    assert "暂无对象采样" in p.locator("#o-status").inner_text()
    p.screenshot(path="console-overview-empty-1280.png", full_page=True)
    go(p,"流量报表")
    p.wait_for_selector("#cards b")
    assert p.locator("#protocol").inner_text() == "暂无采样"
    assert p.locator("#cards b").all_inner_texts() == ["—"]*4
    p.screenshot(path="console-dashboard-empty-1280.png", full_page=True)
    with app.db() as conn:
        now = int(time.time())
        conn.executemany("INSERT INTO samples VALUES(?,?,?,?,?,?)",
                         [(now-i*6, 1, 100, 100000, 60, 30) for i in range(20)])
    p.select_option("#span", "3600")
    p.wait_for_selector("#protocol progress")
    assert p.locator("#protocol progress").count() == 3
    assert p.locator("#protocol progress").first.evaluate("(el) => el.value / el.max") == .6
    assert p.locator("#cards").inner_text().find("2,000") >= 0
    for width in (1280, 390):
        p.set_viewport_size({"width":width,"height":900})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        p.screenshot(path=f"console-dashboard-{width}.png", full_page=True)
    p.set_viewport_size({"width":1280,"height":900})
    go(p,"防护对象")
    assert p.locator("#d-protocol-tabs button").count()==10
    assert p.locator("#d-protocol-tabs button svg.tg-icon path").count()==10
    p.fill("#d-name", "电商 Web 集群")
    p.fill("#d-cidr", "192.0.2.0/24")
    for action, cidr in [("deny", "203.0.113.0/24"), ("allow", "203.0.113.10")]:
        p.click("#d-acl-add")
        row = p.locator(".d-acl-row").last
        assert row.locator("button svg.tg-icon").count()==1
        row.locator("select").select_option(action)
        row.locator("input").fill(cidr)
    assert p.locator("#d-acl-count").inner_text() == "1 黑 / 1 白"
    for selector, rate in [("syn", "2000"), ("tcp_malformed", "100")]:
        p.click("#d-limit")
        row = p.locator(".d-limit-row").last
        row.locator("select").first.select_option(selector)
        row.locator("input").fill(rate)
    p.check('#d-discards input[value="tcp_malformed"]')
    p.select_option("#d-sp-attack","http2.rapid_reset")
    assert p.locator("#d-sp-add").is_disabled()
    p.select_option("#d-sp-attack","udp.flood")
    p.select_option("#d-sp-method","pps")
    p.fill("#d-sp-rate","1000")
    p.click("#d-sp-add")
    assert "udp.flood" in p.locator("#d-sp-rules").inner_text()
    p.check("#d-tcp")
    p.fill("#d-new-src", "30")
    p.fill("#d-concurrent-object", "1024")
    p.fill("#d-half_open-dst", "100")
    p.select_option("#d-sp-attack","tcp.syn_flood")
    p.select_option("#d-sp-method","tcp_half_open")
    p.select_option("#d-sp-scope","src")
    p.fill("#d-sp-rate","40")
    p.click("#d-sp-add")
    assert "tcp.syn_flood" in p.locator("#d-sp-rules").inner_text()
    p.click("#d-save")
    p.wait_for_selector("#d-list button")
    p.click("#d-copy")
    p.fill("#d-template-name", "Web 基础防护")
    p.click("#d-confirm")
    p.wait_for_selector("#d-dialog", state="hidden")
    p.click("#d-add")
    assert p.locator("#d-add svg.tg-icon").count()==1
    assert p.locator("#d-save svg.tg-icon").count()==1
    p.fill("#d-name", "API 网关")
    p.fill("#d-cidr", "198.51.100.10")
    # The object-specific entry wins when the template uses a canonical /32.
    p.click("#d-acl-add")
    p.locator(".d-acl-row input").fill("203.0.113.10")
    p.select_option("#d-source", label="Web 基础防护")
    p.click("#d-apply-btn")
    p.wait_for_selector("#d-apply-dialog[open]")
    assert p.locator("#d-apply-diff tbody tr").count()>1
    p.click("#d-apply-cancel")
    assert p.locator(".d-acl-row").count()==1
    p.click("#d-apply-btn")
    p.click("#d-apply-confirm")
    assert p.input_value("#d-new-src") == "30"
    assert p.input_value("#d-half_open-dst") == "100"
    assert "tcp.syn_flood" in p.locator("#d-sp-rules").inner_text()
    assert "udp.flood" in p.locator("#d-sp-rules").inner_text()
    assert p.is_checked('#d-discards input[value="tcp_malformed"]')
    assert p.locator(".d-acl-row").count() == 2
    assert p.locator(".d-acl-row select").first.input_value() == "deny"
    p.fill("#d-new-src", "20")
    p.click("#d-apply-btn")
    p.wait_for_selector("#d-apply-dialog[open]")
    p.click("#d-apply-confirm")
    assert p.input_value("#d-new-src") == "20"
    assert p.locator(".d-limit-row").count() == 2
    assert p.locator(".d-acl-row").count() == 2
    p.select_option("#d-method", "replace")
    p.click("#d-apply-btn")
    p.wait_for_selector("#d-apply-dialog[open]")
    p.click("#d-apply-confirm")
    assert p.locator(".d-acl-row select").last.input_value() == "allow"
    assert p.input_value("#d-new-src") == "30"
    p.fill("#d-new-src", "20")
    p.click("#d-save")
    p.wait_for_selector("#d-list button:nth-child(2)")
    with app.db() as c:
        cat=app.defense.read(c)
        saved=next(x for x in cat["objects"] if x["name"]=="API 网关")
        assert cat["template_sources"][saved["id"]]["name"]=="Web 基础防护"
        assert cat["template_sources"][saved["id"]]["mode"]=="replace"
    p.locator("#notice").wait_for(state="hidden")
    for width in (1280, 390):
        p.set_viewport_size({"width": width, "height": 900})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert p.evaluate("document.querySelector('#d-editor').scrollWidth <= document.querySelector('#d-editor').clientWidth")
        p.evaluate("window.scrollTo(0,0)")
        p.evaluate("document.fonts.ready")
        p.screenshot(path=f"console-{width}.png", full_page=True)
    p.click("#d-export")
    p.fill("#d-lanes", "4")
    with p.expect_download() as download:
        p.click("#d-confirm")
    download.value.save_as(root / "export.conf")
    text = (root / "export.conf").read_text()
    assert "RX workers 4" in text and text.count("\nobject ") == 2
    assert " src 20\n" in text and " src 30\n" in text
    assert text.count(" deny 203.0.113.0/24\n") == 2
    assert text.count(" tcp_malformed\n")==2
    assert text.count("#@specialty udp.flood pps fixed_threshold")==2
    assert text.count("#@specialty tcp.syn_flood tcp_half_open session_state")==2
    assert text.count(" dst 100\n")==2
    assert text.count(" src 40\n")==2
    assert text.count(" allow 203.0.113.10/32\n") == 2
    p.click("#d-templates")
    p.set_viewport_size({"width":1280,"height":900})
    p.evaluate("window.scrollTo(0,0)")
    assert p.locator(".d-acl-row").count() == 2
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
    p.screenshot(path="console-template-1280.png",full_page=True)
    p.click("#d-delete")
    p.wait_for_selector("#d-list button", state="detached")
    p.click("#d-objects")
    assert p.input_value("#d-new-src") == "20"
    p.reload()
    go(p,"防护对象")
    p.get_by_role("button", name="电商 Web 集群").click()
    assert p.input_value("#d-new-src") == "30"
    p.click("#d-copy")
    p.fill("#d-template-name", "仅限速")
    p.uncheck('#d-choices input[value="tcp"]')
    assert p.locator('#d-choices input[value="specialty-1"]').is_disabled()
    assert not p.locator('#d-choices input[value="specialty-1"]').is_checked()
    p.uncheck('#d-choices input[value="discard-tcp_malformed"]')
    for checkbox in p.locator('#d-choices input[value^="acl-"]').all():
        checkbox.uncheck()
    p.click("#d-confirm")
    p.wait_for_selector("#d-dialog", state="hidden")
    p.click("#d-templates")
    p.click("#d-create-from")
    assert not p.is_checked("#d-tcp") and not p.input_value("#d-cidr")
    assert not p.is_checked('#d-discards input[value="tcp_malformed"]')
    assert p.locator(".d-acl-row").count() == 0
    assert p.locator(".d-limit-row").count() == 2
    # Actual object telemetry and manual timed blacklist, independent of the
    # in-progress configuration draft.
    with app.db() as conn:
        obj=app.monitor.catalog(conn)[0]
        now=int(time.time())
        rows=[]
        for i in range(12):
            t=now-i
            features=[16]+[0]*10+[4,0,0]
            signals=[12]+[0]*13
            evidence=dict(hit_bytes=1200,features=features,signals=signals,
                          sources=[["203.0.113.17",14,840,0],["198.51.100.22",4,240,0]])
            rows.append([[t,obj["id"],obj["cidr"],"monitor",1,100+i*10,80000+i*10000,20,0,12,3,5,4,0,evidence]])
        app.monitor.append(conn,rows)
    go(p,"防护对象")
    p.click("#d-inventory-toggle")
    p.locator("#d-inventory-table tr",has_text=obj["name"]).get_by_text("1",exact=True).first.wait_for()
    p.select_option("#d-inventory-filter","event")
    assert p.locator("#d-inventory-table tbody tr").count()==2
    p.select_option("#d-inventory-filter","all")
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        p.screenshot(path=f"console-object-inventory-{width}.png",full_page=True)
    p.set_viewport_size({"width":1280,"height":900})
    p.locator("#d-inventory-table tr",has_text=obj["name"]).get_by_role("button",name="配置",exact=True).click()
    p.click("#d-overview-link")
    assert p.locator("#d-overview-cards b").count()==5
    p.click('[data-context="hits"]')
    p.wait_for_selector("#h-ranking table")
    assert obj["id"] in p.input_value("#h-object")
    assert "240 包" in p.locator("#h-cards").inner_text()
    p.select_option("#h-object","")
    go(p,"防护对象")
    p.locator("#d-list button",has_text=obj["name"]).click()
    p.click('[data-context="incidents"]')
    p.wait_for_selector("#i-list table")
    assert p.input_value("#i-object")==obj["id"]
    p.select_option("#i-object","")
    go(p,"防护对象")
    p.locator("#d-list button",has_text=obj["name"]).click()
    p.click('[data-context="monitor"]')
    p.wait_for_selector("#m-events table")
    assert obj["id"] in p.input_value("#m-object")
    assert "限速" in p.locator("#m-events").inner_text()
    go(p,"临时黑名单")
    assert not p.locator("#m-traffic").is_visible()
    p.fill("#m-block [name=src]","203.0.113.99")
    p.fill("#m-block [name=reason]","人工研判")
    p.click("#m-block button")
    p.get_by_text("203.0.113.99",exact=True).wait_for()
    go(p,"防护监控")
    p.locator("#notice").wait_for(state="hidden")
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        p.evaluate("window.scrollTo(0,0)")
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        if width==390:
            left=p.locator("#m-object").bounding_box();right=p.locator("#m-span").bounding_box()
            assert left["y"]+left["height"]<=right["y"],(left,right)
        p.screenshot(path=f"console-monitor-{width}.png",full_page=True)
    with p.expect_download() as download:
        p.click("#m-export")
    download.value.save_as(root/"object.csv")
    assert "block_hits" in (root/"object.csv").read_text()
    p.get_by_role("button",name="解除",exact=True).click()
    p.get_by_text("203.0.113.99",exact=True).wait_for(state="detached")
    import hoststats
    with app.db() as conn:
        hoststats.append(conn,(now-15,None,2,1717986918,600000000,40000000000,23000000000,0.4,120))
        hoststats.append(conn,(now,32.5,2,1717986918,700000000,40000000000,23000000000,0.6,135))
    for page,prefix,selector in (("安全态势总览","overview","#o-cards b"),
                                  ("策略命中统计","hits","#h-ranking table"),
                                  ("系统资源监控","resources","#s-cards progress")):
        go(p,page)
        p.wait_for_selector(selector)
        if prefix=="overview":
            p.locator("#o-cards b",has_text="240 包").wait_for()
        elif prefix=="hits":
            p.locator("#h-cards b",has_text="240 包").wait_for()
            p.select_option("#h-mode","enforce")
            p.locator("#h-status",has_text="暂无所选范围").wait_for()
            assert p.locator("#h-cards b").all_inner_texts()==["—"]*4
            p.select_option("#h-mode","all")
            p.locator("#h-status",has_text="数据粒度").wait_for()
        else:
            assert "32.5%" in p.locator("#s-cards").inner_text()
        for width in (1280,390):
            p.set_viewport_size({"width":width,"height":900})
            p.evaluate("window.scrollTo(0,0)")
            assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
            p.screenshot(path=f"console-{prefix}-{width}.png",full_page=True)
    go(p,"攻击事件中心")
    p.wait_for_selector("#i-list table")
    p.wait_for_selector("#i-types progress")
    assert p.locator("#i-overview b").first.inner_text()=="1"
    p.get_by_role("button",name="查看",exact=True).first.click()
    assert "疑似 SYN Flood" in p.locator("#i-analysis-summary").inner_text()
    assert "90.0%" in p.locator("#i-coverage").inner_text()
    assert "203.0.113.17" in p.locator("#i-sources").inner_text()
    assert p.locator("#i-source-bars progress").count()==2
    # Keep the synthetic incident fresh at the moment of the operator action.
    with app.db() as conn:
        t=int(time.time())
        app.monitor.append(conn,[[[t,obj["id"],obj["cidr"],"monitor",1,100,80000,20,0,12,3,5,4,0,
            dict(hit_bytes=1200,features=[16]+[0]*10+[4,0,0],signals=[12]+[0]*13,
                 sources=[["203.0.113.17",14,840,0],["198.51.100.22",4,240,0]])]]])
    with p.expect_response(lambda response: response.url.endswith("/incidents") and response.request.method=="POST"):
        p.click("#i-refresh")
    p.locator("#i-list").get_by_role("button",name="查看",exact=True).first.click()
    p.locator("#i-sources tr",has_text="203.0.113.17").get_by_role("button",name="临时封禁").click()
    p.wait_for_selector("#i-block-dialog[open]")
    p.fill("#i-block-form [name=minutes]","5")
    p.fill("#i-block-form [name=reason]","浏览器联动验收")
    p.click("#i-block-confirm")
    p.wait_for_selector("#i-block-dialog",state="hidden")
    p.click("#i-action-history")
    p.wait_for_selector("#au-list table")
    assert "添加临时封禁" in p.locator("#au-list").inner_text()
    p.get_by_role("button",name="查看详情",exact=True).first.click()
    assert "浏览器联动验收" in p.locator("#au-json").inner_text()
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        p.screenshot(path=f"console-audit-{width}.png",full_page=True)
    p.set_viewport_size({"width":1280,"height":900})
    go(p,"攻击事件中心")
    p.wait_for_selector("#i-list table")
    p.get_by_role("button",name="查看",exact=True).first.click()
    p.click("#i-adjust")
    p.wait_for_selector("#d-event-context",state="visible")
    assert p.input_value("#d-cidr")==obj["cidr"]
    p.fill("#d-name",obj["name"])
    p.click("#d-save")
    p.wait_for_selector("#d-event-context",state="hidden")
    go(p,"攻击事件中心")
    p.wait_for_selector("#i-list table")
    p.get_by_role("button",name="查看",exact=True).first.click()
    p.fill("#i-ack [name=note]","测试研判")
    p.click("#i-ack button")
    p.get_by_text("已研判 · admin",exact=False).wait_for()
    p.locator("#notice").wait_for(state="hidden")
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        p.evaluate("window.scrollTo(0,0)")
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        p.locator("#i-list").evaluate("(el) => el.scrollLeft=0")
        p.screenshot(path=f"console-incidents-{width}.png",full_page=True)
    go(p,"策略发布")
    p.fill("#r-form [name=lanes]","4")
    p.fill("#r-form [name=reason]","初始发布")
    p.click("#r-form button")
    p.wait_for_selector("#r-preview-dialog[open]")
    assert "无历史版本" in p.locator("#r-preview-baseline").inner_text()
    with app.db() as c:
        assert app.releases.report(c,app.DATA)["revision"]==0
    p.click("#r-preview-cancel")
    p.click("#r-form button")
    p.click("#r-preview-confirm")
    p.get_by_text("初始发布",exact=True).wait_for()
    p.get_by_role("button",name="回滚至此版本",exact=True).click()
    p.fill("#r-rollback [name=reason]","验证回滚")
    p.click("#r-rollback button[type=submit], #r-rollback button:not([type])")
    p.click("#r-preview-confirm")
    p.get_by_text("验证回滚",exact=True).wait_for()
    p.locator("#notice").wait_for(state="hidden")
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        p.evaluate("window.scrollTo(0,0)")
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        p.screenshot(path=f"console-releases-{width}.png",full_page=True)
    p.get_by_role("button",name="效果分析",exact=True).first.click()
    p.wait_for_selector("#v-comparison table")
    assert "未记录数据面确认" in p.locator("#v-status").inner_text()
    assert "实际策略丢包" in p.locator("#v-comparison").inner_text()
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        p.screenshot(path=f"console-effectiveness-{width}.png",full_page=True)
    p.set_viewport_size({"width":1280,"height":900})
    go(p,"自适应检测")
    p.wait_for_selector("#a-object option:nth-child(2)",state="attached")
    with app.db() as c:
        target=app.monitor.catalog(c)[1]
    p.select_option("#a-object",label=target["name"]+" · "+target["cidr"])
    p.locator(f'#a-form[data-object="{target["id"]}"]').wait_for()
    p.select_option("#a-form [name=mode]","learn")
    p.fill("#a-form [name=warmup]","30")
    p.get_by_role("button",name="保存检测配置",exact=True).click()
    p.get_by_text("检测配置已保存",exact=True).wait_for()
    with app.db() as c:
        now=int(time.time())
        # Synthetic historical windows only in this isolated test database.
        c.execute("UPDATE adaptive_profiles SET updated=? WHERE object_id=?",(now-35,target["id"]))
        rows=[]
        for i in range(33):
            packets,syn=(200,20) if i<30 else (1000,900)
            evidence=dict(hit_bytes=0,features=[0]*14,signals=[0]*14,sources=[],
                          traffic=[syn]+[0]*10+[packets-syn,0,0])
            rows.append([[now-32+i,target["id"],target["cidr"],"monitor",1,packets,packets*100,0,0,0,0,0,0,0,evidence]])
        app.monitor.append(c,rows)
    p.click("#a-refresh")
    p.locator("#a-metrics td",has_text="异常已确认").first.wait_for()
    p.select_option("#a-metric","pps")
    p.locator("#notice").wait_for(state="hidden")
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        p.evaluate("window.scrollTo(0,0)")
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        if width==390:
            left=p.locator("#a-object").bounding_box();right=p.locator("#a-mode").bounding_box()
            assert left["y"]+left["height"]<=right["y"],(left,right)
        p.screenshot(path=f"console-adaptive-{width}.png",full_page=True)
    go(p,"攻击事件中心")
    p.locator("#i-list").get_by_text("自适应流量异常（疑似）",exact=True).wait_for()
    p.locator("#i-list tr",has_text="自适应流量异常（疑似）").get_by_role("button",name="查看").click()
    assert "总包速率" in p.locator("#i-adaptive-table").inner_text()
    # Protocol tabs are independent display slices of one saved draft.
    p.set_viewport_size({"width":1280,"height":900})
    go(p,"防护对象")
    p.click("#d-add")
    p.fill("#d-name","协议防护验证")
    p.fill("#d-cidr","203.0.113.8")
    for group,selector in (("http","http_post"),("https","tls_client_hello"),
                           ("dns","dns_tcp_reply"),("udp","udp"),("tcp","syn")):
        p.click(f'#d-protocol-tabs [data-group="{group}"]')
        assert "防护策略" in p.locator("#d-group-title").inner_text()
        p.click(f'#d-module-capabilities [data-selector="{selector}"]')
        row=p.locator(".d-limit-row:visible").last
        assert row.locator("select").first.input_value()==selector
        assert row.locator("select").first.locator('option[value="ip"]').count()==0
        row.locator("input").fill("4000")
        assert p.locator(".d-limit-row:visible").count()==1
    p.check('#d-discards input[value="tcp_syn_payload"]')
    p.check('#d-discards input[value="tcp_urgent_pointer"]')
    p.click("#d-save")
    p.get_by_role("button",name="协议防护验证").wait_for()
    p.locator("#notice").wait_for(state="hidden")
    p.click('#d-protocol-tabs [data-group="http"]')
    assert p.locator(".d-limit-row:visible").count()==1
    assert p.locator(".d-limit-row:visible select").first.input_value()=="http_post"
    p.click("#d-module-copy")
    assert p.locator("#d-choices input:checked").count()==1
    p.fill("#d-template-name","HTTP单协议模板")
    p.click("#d-confirm")
    p.wait_for_selector("#d-dialog",state="hidden")
    for group in ("tcp","http","https","dns"):
        p.click(f'#d-protocol-tabs [data-group="{group}"]')
        for width in (1280,390):
            p.set_viewport_size({"width":width,"height":900})
            p.evaluate("window.scrollTo(0,0)")
            assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert p.locator("#d-protocol-tabs").evaluate("el => el.scrollWidth <= el.clientWidth")
            p.screenshot(path=f"console-policy-{group}-{width}.png",full_page=True)
    p.click('#d-protocol-tabs [data-group="all"]')
    assert p.locator(".d-limit-row:visible").count()==5
    p.click("#d-copy")
    p.fill("#d-template-name","协议组合模板")
    assert p.locator("#d-choices input:checked").count()==7
    p.click("#d-confirm")
    p.wait_for_selector("#d-dialog",state="hidden")
    with app.db() as c:
        catalog=app.defense.read(c)
        conf=app.defense.export(c,dict(revision=catalog["revision"],lanes=2))["config"]
    for sel in ("http_post","tls_client_hello","dns_tcp_reply","udp","syn","tcp_syn_payload","tcp_urgent_pointer"):
        assert sel in conf
    p.set_viewport_size({"width":1280,"height":900})
    go(p,"防护对象")
    p.click("#d-add")
    p.fill("#d-name","端口专项验证")
    p.fill("#d-cidr","203.0.113.8")
    p.select_option("#d-transport","tcp")
    p.fill("#d-port-first","443")
    p.fill("#d-port-last","443")
    p.fill("#d-priority","200")
    p.click("#d-limit")
    p.locator("#d-limits input[type=number]").last.fill("100")
    p.click("#d-save")
    p.locator("#d-title",has_text="端口专项验证").wait_for()
    assert p.input_value("#d-priority")=="200"
    assert p.input_value("#d-port-first")=="443"
    assert p.is_disabled("#d-transport")
    for width in (1280,390):
        p.set_viewport_size({"width":width,"height":900})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
        p.screenshot(path=f"console-service-scope-{width}.png",full_page=True)
    assert not errors, errors
    assert all(url.startswith(f"http://127.0.0.1:{app.PORT}/") for url in requests), requests
    assert p.locator('svg.tg-icon:not([aria-hidden="true"])').count()==0
    assert p.locator('button:has(>svg.tg-icon):has(>svg.tg-icon:nth-of-type(2))').count()==0
    print("Object editor, ACL, template merge/replace/subset, responsive layout and export passed")


with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
    app.DATA = Path(tmp)
    app.setup()
    with app.db() as conn:
        conn.execute("INSERT INTO users VALUES('admin',?,'admin',1)", (app.password("test-only-secret"),))
    with app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler) as http:
        app.PORT = http.server_port
        app.ALLOWED_HOSTS = frozenset(f"{host}:{app.PORT}" for host in ("127.0.0.1","localhost"))
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            with pw.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium")) as browser:
                page = browser.new_page()
                page.set_default_timeout(8000)
                exercise(page, app.DATA)
        finally:
            http.shutdown()
