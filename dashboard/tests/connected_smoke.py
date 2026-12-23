"""Browser checks of the actual loopback backend, not static fixture results."""
import os
from playwright.sync_api import sync_playwright, expect

url = os.getenv("DASHBOARD_URL", "http://127.0.0.1:4173").rstrip("/")
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, executable_path=os.getenv("CHROMIUM_EXECUTABLE"))
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, outside = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda req: outside.append(req.url) if not req.url.startswith(url + "/") else None)
    page.goto(url+"/", wait_until="networkidle")
    panel = page.get_by_role("region", name="Local integration controls")
    panel.get_by_role("button", name="New workspace").click()
    expect(panel.get_by_text("Local backend", exact=True)).to_be_visible()
    expect(page.locator(".event-row")).to_have_count(0)
    panel.get_by_role("button", name="Replay six synthetic reports").click()
    expect(page.locator(".event-row")).to_have_count(6, timeout=15000)
    expect(panel.get_by_role("heading", name="Candidate incidents (1)")).to_be_visible()
    investigation = page.get_by_role("region", name="Fraud investigation demo")
    expect(investigation.get_by_text("Protect the affected account now", exact=True)).to_be_visible()
    expect(investigation.locator(".link-list > li")).to_have_count(7)
    expect(investigation.get_by_text("Separate observations", exact=True)).to_be_visible()
    panel.get_by_role("button",name="Close candidate").click()
    expect(panel.get_by_text("closed",exact=True)).to_be_visible()
    # Reconnect to persisted workspace, then retry the same synthetic reports.
    workspace_id = panel.get_by_role("textbox",name="Workspace ID").input_value()
    panel.get_by_role("button",name="Return to offline replay").click()
    panel.get_by_role("textbox",name="Workspace ID").fill(workspace_id)
    panel.get_by_role("button",name="Connect",exact=True).click()
    expect(panel.get_by_text("closed",exact=True)).to_be_visible()
    panel.get_by_role("button",name="Replay six synthetic reports").click()
    expect(panel.get_by_role("button",name="Replay six synthetic reports")).to_be_enabled(timeout=15000)
    expect(page.locator(".event-row")).to_have_count(6)
    expect(panel.get_by_text("closed",exact=True)).to_be_visible()
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "connected mobile overflow"
    assert not errors, errors
    assert not outside, outside
    browser.close()
    print("Connected dashboard smoke passed: local API, empty workspace, six reports, graph, protective decision, lifecycle, reconnect and retry.")
