"""Browser checks of the actual loopback backend, not static fixture results."""
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

url = os.getenv("DASHBOARD_URL", "http://127.0.0.1:4173").rstrip("/")
token = os.getenv("DEMO_ACCESS_TOKEN", "")
android_workspace = os.getenv("ANDROID_WORKSPACE_ID", "")
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, executable_path=os.getenv("CHROMIUM_EXECUTABLE"))
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, outside = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda msg: errors.append("Duplicate component key") if "same key" in msg.text else None)
    page.on("request", lambda req: outside.append(req.url) if not req.url.startswith((url + "/", "blob:" + url + "/")) else None)
    page.goto(url+"/", wait_until="networkidle")
    panel = page.get_by_role("region", name="Local integration controls")
    if token:
        expect(panel.get_by_role("button",name="New workspace")).to_be_disabled()
        panel.get_by_label("Demo access token").fill(token)
    if android_workspace:
        # No browser fixture submissions: the connected workspace was populated by Android.
        panel.get_by_role("textbox",name="Workspace ID").fill(android_workspace)
        panel.get_by_role("button",name="Connect",exact=True).click()
    else:
        panel.get_by_role("button", name="New workspace").click()
        expect(page.locator(".event-row")).to_have_count(0)
        panel.get_by_role("button", name="Replay six synthetic reports").click()
    expect(panel.get_by_text("Local backend", exact=True)).to_be_visible()
    expect(page.locator(".event-row")).to_have_count(6, timeout=15000)
    expect(panel.get_by_role("heading", name="Candidate incidents (1)")).to_be_visible()
    investigation = page.get_by_role("region", name="Fraud investigation demo")
    expect(investigation.get_by_text("Protect the affected account now", exact=True)).to_be_visible()
    expect(investigation.locator(".link-list > li")).to_have_count(7)
    expect(investigation.get_by_text("Separate observations", exact=True)).to_be_visible()
    alerts=page.get_by_role("region",name="ThreatGuard alerts")
    urgent_ack=alerts.get_by_role("button",name="Acknowledge Protect the affected account now")
    if android_workspace:
        # Acknowledgement made on the installed app must persist in the browser.
        history=alerts.get_by_text("Alert history",exact=False)
        expect(history).to_be_visible()
        history.click()
        expect(alerts.get_by_text("Protect the affected account now",exact=True)).to_be_visible()
        history.click()
    else:
        expect(alerts.get_by_text("Protect the affected account now",exact=True)).to_be_visible()
        urgent_ack.click()
    expect(alerts.get_by_text("Alert history",exact=False)).to_be_visible()
    expect(urgent_ack).to_have_count(0)
    page.get_by_role("button",name="Call 1 event").click()
    assistance = page.get_by_role("region",name="Interactive fraud assistance")
    expect(assistance).to_have_count(1)
    question = assistance.get_by_role("region", name="Current assistance question")
    expect(question.get_by_text("For this reported interaction",exact=False)).to_be_visible()
    question.get_by_role("button",name="Yes",exact=True).click()
    expect(assistance.get_by_text("Protect the affected account now",exact=True)).to_be_visible()
    expect(question.get_by_text("Do you see a payment",exact=False)).to_be_visible()
    question.get_by_role("button",name="Yes",exact=True).click()
    expect(assistance.get_by_text("Recovery review recommended",exact=False)).to_be_visible()
    expect(alerts.get_by_text("You reported an unfamiliar payment",exact=True)).to_be_visible()
    expect(question.get_by_text("Are you still interacting",exact=False)).to_be_visible()
    question.get_by_role("button",name="No",exact=True).click()
    expect(question.get_by_text("Have you contacted",exact=False)).to_be_visible()
    question.get_by_role("button",name="No",exact=True).click()
    expect(question.get_by_text("Questions completed",exact=True)).to_be_visible()
    recovery = page.get_by_role("region",name="RecoveryBridge")
    expect(recovery).to_have_count(1)
    register = recovery.get_by_role("region",name="Evidence register")
    checklist = recovery.get_by_role("region",name="Recovery checklist")
    expect(register.locator(".recovery-list > li")).to_have_count(5)
    expect(checklist.get_by_text("Report suspected financial cyber fraud",exact=True)).to_be_visible()
    material=register.get_by_role("combobox",name="Material status for Call report",exact=False)
    material.select_option("retained_privately")
    expect(recovery.get_by_text("1 / 5",exact=True)).to_be_visible()
    provider=checklist.get_by_role("combobox",name="Progress for Secure the affected account")
    provider.select_option("reported_done")
    expect(provider).to_have_value("reported_done")
    export=recovery.get_by_role("button",name="Export synthetic recovery packet")
    expect(export).to_be_enabled()
    with page.expect_download() as downloaded:
        export.click()
    packet=json.loads(Path(downloaded.value.path()).read_text())
    assert packet["mode"]=="synthetic_demo" and len(packet["evidence"])==5
    assert packet["verdict"]=="unverified"
    if token:
        assert token not in json.dumps(packet)
        assert token not in page.evaluate("JSON.stringify({...localStorage,...sessionStorage})")
    assert all(e["channel"]!="transaction" for e in packet["evidence"])
    assert any(e["status"]=="retained_privately" for e in packet["evidence"])
    page.get_by_role("button",name="Reset",exact=True).click()
    panel.get_by_role("button",name="Close candidate").click()
    expect(panel.get_by_text("closed",exact=True)).to_be_visible()
    # Reconnect to persisted workspace, then retry the same synthetic reports.
    workspace_id = panel.get_by_role("textbox",name="Workspace ID").input_value()
    panel.get_by_role("button",name="Return to offline replay").click()
    if token:
        expect(panel.get_by_label("Demo access token")).to_have_value("")
        panel.get_by_label("Demo access token").fill(token)
    panel.get_by_role("textbox",name="Workspace ID").fill(workspace_id)
    panel.get_by_role("button",name="Connect",exact=True).click()
    expect(panel.get_by_text("closed",exact=True)).to_be_visible()
    if not android_workspace:
        panel.get_by_role("button",name="Replay six synthetic reports").click()
        expect(panel.get_by_role("button",name="Replay six synthetic reports")).to_be_enabled(timeout=15000)
    expect(page.locator(".event-row")).to_have_count(6)
    expect(panel.get_by_text("closed",exact=True)).to_be_visible()
    page.get_by_role("button",name="Call 1 event").click()
    expect(recovery.get_by_text("1 / 5",exact=True)).to_be_visible()
    expect(recovery.get_by_role("combobox",name="Progress for Secure the affected account")).to_have_value("reported_done")
    expect(alerts.get_by_text("Alert history",exact=False)).to_be_visible()
    expect(urgent_ack).to_have_count(0)
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "connected mobile overflow"
    assert not errors, errors
    assert not outside, outside
    browser.close()
    print("Shared Android workspace browser acceptance passed." if android_workspace else "Connected dashboard smoke passed: local API, empty workspace, six reports, graph, protective decision, recovery register, local export, progress persistence, lifecycle, reconnect and retry.")
