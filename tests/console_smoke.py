"""Test the console in Chrome with an isolated SQLite database and loopback HTTP."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "web"))
if os.getenv("TG_DATABASE_URL"):
    sys.exit("Unset TG_DATABASE_URL for the isolated browser test")
import server as app


def exercise(p, root):
    errors = []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("dialog", lambda dialog: dialog.accept())
    p.goto(f"http://127.0.0.1:{app.PORT}/")
    p.fill("#login [name=name]", "admin")
    p.fill("#login [name=password]", "test-only-secret")
    p.click("#login button")
    p.get_by_role("button", name="防护对象", exact=True).click()
    p.fill("#d-name", "电商 Web 集群")
    p.fill("#d-cidr", "192.0.2.0/24")
    for action, cidr in [("deny", "203.0.113.0/24"), ("allow", "203.0.113.10")]:
        p.click("#d-acl-add")
        row = p.locator(".d-acl-row").last
        row.locator("select").select_option(action)
        row.locator("input").fill(cidr)
    assert p.locator("#d-acl-count").inner_text() == "1 黑 / 1 白"
    for selector, rate in [("syn", "2000"), ("tcp_malformed", "100")]:
        p.click("#d-limit")
        row = p.locator(".d-limit-row").last
        row.locator("select").first.select_option(selector)
        row.locator("input").fill(rate)
    p.check("#d-tcp")
    p.fill("#d-new-src", "30")
    p.fill("#d-concurrent-object", "1024")
    p.click("#d-save")
    p.wait_for_selector("#d-list button")
    p.click("#d-copy")
    p.fill("#d-template-name", "Web 基础防护")
    p.click("#d-confirm")
    p.wait_for_selector("#d-dialog", state="hidden")
    p.click("#d-add")
    p.fill("#d-name", "API 网关")
    p.fill("#d-cidr", "198.51.100.10")
    # The object-specific entry wins when the template uses a canonical /32.
    p.click("#d-acl-add")
    p.locator(".d-acl-row input").fill("203.0.113.10")
    p.select_option("#d-source", label="Web 基础防护")
    p.click("#d-apply-btn")
    assert p.input_value("#d-new-src") == "30"
    assert p.locator(".d-acl-row").count() == 2
    assert p.locator(".d-acl-row select").first.input_value() == "deny"
    p.fill("#d-new-src", "20")
    p.click("#d-apply-btn")
    assert p.input_value("#d-new-src") == "20"
    assert p.locator(".d-limit-row").count() == 2
    assert p.locator(".d-acl-row").count() == 2
    p.select_option("#d-method", "replace")
    p.click("#d-apply-btn")
    assert p.locator(".d-acl-row select").last.input_value() == "allow"
    assert p.input_value("#d-new-src") == "30"
    p.fill("#d-new-src", "20")
    p.click("#d-save")
    p.wait_for_selector("#d-list button:nth-child(2)")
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
    p.get_by_role("button", name="防护对象", exact=True).click()
    p.get_by_role("button", name="电商 Web 集群").click()
    assert p.input_value("#d-new-src") == "30"
    p.click("#d-copy")
    p.fill("#d-template-name", "仅限速")
    p.uncheck('#d-choices input[value="tcp"]')
    for checkbox in p.locator('#d-choices input[value^="acl-"]').all():
        checkbox.uncheck()
    p.click("#d-confirm")
    p.wait_for_selector("#d-dialog", state="hidden")
    p.click("#d-templates")
    p.click("#d-create-from")
    assert not p.is_checked("#d-tcp") and not p.input_value("#d-cidr")
    assert p.locator(".d-acl-row").count() == 0
    assert p.locator(".d-limit-row").count() == 2
    assert not errors, errors
    print("Object editor, ACL, template merge/replace/subset, responsive layout and export passed")


with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
    app.DATA = Path(tmp)
    app.setup()
    with app.db() as conn:
        conn.execute("INSERT INTO users VALUES('admin',?,'admin',1)", (app.password("test-only-secret"),))
    with app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler) as http:
        app.PORT = http.server_port
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            with pw.chromium.launch(executable_path=shutil.which("google-chrome")) as browser:
                page = browser.new_page()
                page.set_default_timeout(8000)
                exercise(page, app.DATA)
        finally:
            http.shutdown()
