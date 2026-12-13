"""Real HTTP/TLS browser transfer smoke test. No physical iPhone/Windows implied."""
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test-output"
OUT.mkdir(exist_ok=True)
LOCAL_BROWSER_LIBS = ROOT / ".browser-deps/usr/lib/x86_64-linux-gnu"
if LOCAL_BROWSER_LIBS.is_dir():
    os.environ["LD_LIBRARY_PATH"] = str(LOCAL_BROWSER_LIBS) + os.pathsep + os.environ.get("LD_LIBRARY_PATH", "")

def run_browser(browser_name):
    with tempfile.TemporaryDirectory(prefix="fastikdrop-browser-") as temp:
        work = Path(temp)
        process = subprocess.Popen([
            str(ROOT / "build/fastikdrop"), "--no-browser", "--bind", "127.0.0.1",
            "--dir", str(work / "received"), "--data-dir", str(work / "settings"),
            "--port", "0", "--help-port", "0", "--admin-port", "0"
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            admin_url = None
            for _ in range(15):
                line = process.stdout.readline()
                if line.startswith("Dashboard: "):
                    admin_url = line.strip().split("Dashboard: ", 1)[1]
                    break
            assert admin_url, "receiver did not start"
            with sync_playwright() as p:
                bt = getattr(p, browser_name)
                opts = {"headless": True}
                if browser_name == "chromium":
                    if os.environ.get("FASTIKDROP_CHROMIUM"):
                        opts["executable_path"] = os.environ["FASTIKDROP_CHROMIUM"]
                    opts["args"] = ["--no-sandbox"]
                browser = bt.launch(**opts)
                desktop = browser.new_context(ignore_https_errors=True, viewport={"width":1366,"height":900})
                admin = desktop.new_page()
                errors = []
                admin.on("pageerror", lambda e: errors.append(str(e)))
                admin.goto(admin_url)
                admin.locator("#pair-qr").wait_for(state="visible")
                expect(admin.locator("#pair-qr")).to_have_js_property("complete", True)
                phone_url = admin.locator("#network-select").input_value()
                assert phone_url.startswith("https://")
                mobile = browser.new_context(ignore_https_errors=True, viewport={"width":390,"height":844}, is_mobile=True, device_scale_factor=2, has_touch=True)
                phone = mobile.new_page()
                phone.on("pageerror", lambda e: errors.append(str(e)))
                phone.goto(phone_url)
                expect(phone.locator("#pick-files")).to_be_enabled()
                def expect_completed(count):
                    try:
                        expect(phone.locator("#file-list [data-state=complete]")).to_have_count(count,timeout=30000)
                    except Exception:
                        # Keep failure evidence beside the existing screenshots,
                        # without logging pairing URLs or authorization headers.
                        rows = [{"state": row.get_attribute("data-state"),
                                 "status": row.locator(".file-status").inner_text(),
                                 "progress": row.locator(".file-size").inner_text()}
                                for row in phone.locator("#file-list .file-row").all()]
                        print(json.dumps({"browser":browser_name,"expected_complete":count,
                                          "queue":rows,"page_errors":errors}),flush=True)
                        phone.screenshot(path=str(OUT/f"phone-failed-{browser_name}.png"),full_page=True)
                        raise
                assert "code=" not in phone.url, "pair capability left in URL"
                assert "admin=" not in admin.url, "admin capability left in URL"
                admin.screenshot(path=str(OUT/f"desktop-{browser_name}.png"),full_page=True)
                phone.screenshot(path=str(OUT/f"phone-{browser_name}.png"),full_page=True)
                payload = os.urandom(10*1024*1024+113)
                lost = {"count":0}
                def drop_one_chunk(route):
                    if lost["count"] == 0 and "offset=4194304" in route.request.url:
                        lost["count"] += 1
                        route.abort("failed")
                    else:
                        route.continue_()
                phone.route("**/chunk?offset=*",drop_one_chunk)
                filename = "Алиса-тест-"+browser_name+".mov"
                phone.locator("#files-input").set_input_files({"name":filename,"mimeType":"video/quicktime","buffer":payload})
                phone.locator("#file-list .file-row[data-state=complete]").first.wait_for(state="visible",timeout=90000)
                saved = (work/"received"/filename).read_bytes()
                assert hashlib.sha256(saved).digest() == hashlib.sha256(payload).digest()
                assert lost["count"] == 1, "network failure not injected"
                assert phone.locator("#file-list").inner_text().find("SHA-256 совпадает") >= 0
                admin.locator("#transfer-list [data-state=complete]").first.wait_for(state="visible")
                phone.locator("#files-input").set_input_files({"name":filename,"mimeType":"video/quicktime","buffer":b"second copy"})
                expect_completed(2)
                assert (work/"received"/(Path(filename).stem+" (1).mov")).read_bytes() == b"second copy"
                assert (work/"received"/filename).read_bytes() == payload
                pause = {"triggered":False}
                def pause_after_first_chunk(route):
                    if not pause["triggered"] and "offset=4194304" in route.request.url:
                        pause["triggered"] = True
                        route.abort("failed")
                        phone.locator("#file-list .file-row").last.locator(".file-action").click()
                    else:
                        route.continue_()
                phone.unroute("**/chunk?offset=*",drop_one_chunk)
                phone.route("**/chunk?offset=*",pause_after_first_chunk)
                resume_name = "Продолжение-"+browser_name+".mov"
                phone.locator("#files-input").set_input_files({"name":resume_name,"mimeType":"video/quicktime","buffer":payload})
                expect(phone.locator("#file-list .file-row").last).to_have_attribute("data-state","paused",timeout=30000)
                assert not (work/"received"/resume_name).exists(), "partial file published before completion"
                phone.locator("#file-list .file-row").last.locator(".file-action").click()
                expect_completed(3)
                assert (work/"received"/resume_name).read_bytes() == payload
                pause["triggered"] = False
                partial_name = "Удалить-частичный-"+browser_name+".mov"
                phone.locator("#files-input").set_input_files({"name":partial_name,"mimeType":"video/quicktime","buffer":payload})
                expect(phone.locator("#file-list .file-row").last).to_have_attribute("data-state","paused",timeout=30000)
                expect(admin.locator("#clear-partials")).to_be_enabled(timeout=10000)
                admin.locator("#clear-partials").click()
                admin.locator("#cancel-clear-partials").click()
                expect(admin.locator("#clear-partials")).to_be_enabled()
                admin.locator("#clear-partials").click()
                admin.locator("#confirm-clear-partials").click()
                expect(admin.locator("#clear-partials")).to_be_disabled(timeout=10000)
                expect(admin.locator("#choose-folder")).to_be_enabled()
                expect(admin.locator("#transfer-list [data-state=complete]")).to_have_count(3)
                assert not (work/"received"/partial_name).exists()
                assert (work/"received"/filename).read_bytes() == payload
                assert (work/"received"/(Path(filename).stem+" (1).mov")).read_bytes() == b"second copy"
                assert (work/"received"/resume_name).read_bytes() == payload
                admin.screenshot(path=str(OUT/f"desktop-completed-{browser_name}.png"),full_page=True)
                phone.screenshot(path=str(OUT/f"phone-completed-{browser_name}.png"),full_page=True)
                assert not errors, errors
                print(json.dumps({"browser":browser_name,"bytes":len(payload),"network_failure_recovered":True,"checksums_match":True,"unicode_filename":True,"no_overwrite":True,"pause_resume":True,"admin_cleanup_preserves_saved":True,"page_errors":errors}),flush=True)
                browser.close()
        finally:
            process.terminate()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill();process.wait()

if __name__ == "__main__":
    import sys
    for name in sys.argv[1:] or ["chromium"]:
        run_browser(name)
