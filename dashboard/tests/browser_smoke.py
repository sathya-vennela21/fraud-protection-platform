"""Optional local browser acceptance check. Run against the Vite dev server."""
import os
from playwright.sync_api import sync_playwright

url = os.getenv("DASHBOARD_URL", "http://127.0.0.1:4173").rstrip("/")
executable = os.getenv("CHROMIUM_EXECUTABLE")
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, executable_path=executable)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors, outside = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda req: outside.append(req.url) if not req.url.startswith(url + "/") else None)
    page.goto(url + "/", wait_until="networkidle")
    page.get_by_role("heading", name="Event overview", exact=True).wait_for()
    assert page.locator(".event-row").count() == 6
    assert page.locator(".detail-panel").get_by_text("192.0.2.12", exact=True).count() >= 1
    assert page.locator(".detail-panel").get_by_text("Not assessed", exact=True).count() == 1

    investigation = page.get_by_role("region", name="Fraud investigation demo")
    assert investigation.get_by_text("Verify before sharing", exact=True).is_visible()
    assert investigation.locator(".link-list > li").count() == 7
    intelligence = investigation.get_by_role("region", name="Event intelligence enrichment")
    assert intelligence.get_by_text("No intelligence catalog was used in this saved assessment or offline replay.", exact=True).is_visible()
    detection = investigation.get_by_role("region", name="Event detection findings")
    assert detection.locator(".detection-list > li").count() == 5
    call = detection.locator(".detection-list > li").filter(has_text="Call ·")
    call.locator("summary").first.click()
    assert call.get_by_text("Reported request to share otp; legitimacy not verified.", exact=True).is_visible()
    assert call.get_by_text("Evidence: context.requested_action", exact=True).is_visible()

    attacks = investigation.get_by_role("region", name="AttackSense hypotheses")
    assert attacks.locator(".attack-sense-list > li").count() == 2
    hypothesis = attacks.locator(".attack-sense-list > li").filter(has=page.locator("summary").filter(has_text="Call ·"))
    hypothesis.locator("summary").first.click()
    assert hypothesis.get_by_text("Suspected · unverified", exact=True).is_visible()
    assert hypothesis.get_by_text("Directly linked report: SMS", exact=False).is_visible()
    assert attacks.get_by_text("CVE applicability: not assessable", exact=True).is_visible()
    graph = investigation.get_by_role("region", name="FraudGraph correlation")
    assert graph.locator(".fraudgraph-component").count() == 1
    assert graph.locator(".graph-path-list > li").count() == 2
    assert graph.get_by_text("Bridge report · review",exact=True).is_visible()
    path = graph.locator(".graph-path-list > li").first
    assert path.get_by_text("Path 1 · 4 reports",exact=True).is_visible()
    path.get_by_text("Evidence for each hop",exact=True).click()
    assert path.locator(".graph-hop-list > li").count() == 3
    assert graph.get_by_role("region",name="Outside candidate groups").count() == 0
    investigation.get_by_role("button", name="After reported disclosure").click()
    assert investigation.get_by_text("Protect the affected account now", exact=True).is_visible()
    assert investigation.get_by_text("Separate observations", exact=True).is_visible()
    assert detection.locator(".detection-list > li").count() == 6
    assert attacks.locator(".attack-sense-list > li").count() == 3
    assert graph.locator(".graph-path-list > li").count() == 2
    separate = graph.get_by_role("region",name="Outside candidate groups")
    assert separate.get_by_text("Transaction · 10:12 IST",exact=True).is_visible()
    separate.get_by_text("Nearby preceding reports — time context only",exact=True).click()
    assert separate.get_by_text("No link, authorization or loss is inferred.",exact=True).is_visible()
    assert investigation.locator(".unlinked-notice").get_by_text("Transaction · 10:12 IST — no direct matching evidence.", exact=True).count() == 1
    investigation.get_by_role("button", name="Before disclosure").click()
    assert investigation.get_by_text("Verify before sharing", exact=True).is_visible()
    assert investigation.get_by_text("Separate observations", exact=True).count() == 0

    page.get_by_role("button", name="SMS 1 event").click()
    assert page.locator(".event-row").count() == 1
    assert page.locator(".detail-panel").get_by_role("heading", name="SMS report").count() == 1
    page.get_by_role("button", name="Reset", exact=True).click()
    page.get_by_role("searchbox").fill("rental.example")
    assert page.locator(".event-row").count() == 4
    page.get_by_label("Sort by occurrence time").select_option("newest")
    assert "Notification report" in page.locator(".event-row").first.inner_text()
    page.get_by_role("searchbox").fill("no-match-123")
    assert page.get_by_text("No matching events").count() == 1
    page.get_by_role("button", name="Reset filters").click()
    page.get_by_role("button", name="Demo data only").click()
    assert page.get_by_role("dialog").is_visible()
    page.get_by_role("button", name="Got it").click()
    assert not page.get_by_role("dialog").is_visible()
    assert page.locator("a:not([href^='#'])").count() == 0

    page.set_viewport_size({"width": 390, "height": 844})
    page.reload(wait_until="networkidle")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "horizontal overflow"
    page.get_by_role("button", name="Call 1 event").click()
    assert page.locator(".detail-panel").get_by_role("heading", name="Call report").count() == 1
    assert not outside, outside
    assert not errors, errors
    print("Browser smoke passed: event data, filters, search/sort, selection, empty/reset, privacy dialog, no external URLs or page errors, mobile layout.")
    browser.close()
