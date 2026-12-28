"""Connected UI acceptance using operator-seeded local reference catalog (no external calls)."""
import os
from playwright.sync_api import sync_playwright, expect

url = os.getenv("DASHBOARD_URL", "http://127.0.0.1:4173").rstrip("/")
token = os.getenv("DEMO_ACCESS_TOKEN", "")
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, executable_path=os.getenv("CHROMIUM_EXECUTABLE"))
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, outside = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda msg: errors.append("Duplicate component key") if "same key" in msg.text else None)
    page.on("request", lambda req: outside.append(req.url) if not req.url.startswith(url + "/") else None)
    page.goto(url+"/", wait_until="networkidle")
    controls = page.get_by_role("region", name="Local integration controls")
    if token:
        controls.get_by_label("Demo access token").fill(token)
    controls.get_by_role("button", name="New workspace").click()
    controls.get_by_role("button", name="Replay six synthetic reports").click()
    expect(page.locator(".event-row")).to_have_count(6, timeout=15000)
    intelligence = page.get_by_role("region", name="Event intelligence enrichment")
    expect(intelligence.get_by_text("Partial catalog coverage", exact=True)).to_be_visible()
    expect(intelligence.locator(".intelligence-list > li")).to_have_count(6)
    call = intelligence.locator(".intelligence-list > li").filter(has_text="Call ·")
    call.locator("summary").first.click()
    expect(call.get_by_text("SE-03 — Reported sensitive information request", exact=True)).to_be_visible()
    expect(call.get_by_text("T1566", exact=True)).to_be_visible()
    expect(call.get_by_text("ATT&CK Enterprise · Source unavailable", exact=True)).to_be_visible()
    expect(call.get_by_text("CVE applicability: not assessed", exact=False)).to_be_visible()
    expect(call.get_by_text("Evidence: context.requested_action", exact=True)).to_have_count(3)
    sources = intelligence.locator(".intelligence-sources")
    sources.locator("summary").first.click()
    social = sources.locator(".signal-list > li").filter(has_text="Social engineering cues")
    expect(social.get_by_text("curated reference · reviewed local at assessment",exact=True)).to_be_visible()
    expect(social.get_by_text("Version 1.0 · 8 records",exact=True)).to_be_visible()
    social.locator("summary").click()
    expect(social.get_by_text("Payload SHA-256:",exact=False)).to_be_visible()
    expect(page.get_by_role("region", name="Fraud investigation demo").locator(".link-list > li")).to_have_count(7)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "intelligence mobile overflow"
    assert not outside, outside
    assert not errors, errors
    browser.close()
    print("Connected intelligence smoke passed: source freshness, evidence references, unavailable sources, mobile layout and unchanged graph.")
