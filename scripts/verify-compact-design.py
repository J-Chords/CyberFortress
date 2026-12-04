"""Capture and verify the local UI without starting security assessments."""

import json
import os
import sys
from pathlib import Path
from threading import Thread

from flask import Flask, redirect, render_template, url_for
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "Competition_Evidence" / "Compact_Design"
APP = "http://127.0.0.1:5000"
LAB = "http://127.0.0.1:5001"
SIZES = [(1366, 768), (1920, 1080), (2560, 1440), (768, 1024), (390, 844)]
PAGES = (
    ("dashboard", "/dashboard"), ("new-scan", "/new-scan"), ("progress", "/scan-progress"),
    ("findings", "/vulnerabilities"), ("risk", "/risk-assessment"),
    ("remediation", "/remediation"), ("comparison", "/compare"), ("history", "/scan-history"),
    ("reports", "/reports"), ("settings", "/settings"), ("guided-demo", "/guided-demo"),
    ("about", "/about"),
)


def viewport(driver, width, height):
    driver.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
        "width": width, "height": height, "deviceScaleFactor": 1, "mobile": False,
    })


def screenshot(driver, name, folder=None):
    driver.execute_script("""
        document.querySelectorAll('.user-chip').forEach(chip => { chip.textContent = 'Signed in'; });
    """)
    dest = OUTPUT / folder if folder else OUTPUT
    dest.mkdir(parents=True, exist_ok=True)
    if not driver.save_screenshot(str(dest / (name + ".png"))):
        raise RuntimeError(f"Screenshot failed: {name}")


def overflow(driver):
    return driver.execute_script("return document.documentElement.scrollWidth > innerWidth + 2")


def legacy_reference(driver):
    # Render the preserved templates with an empty fixture. No legacy backend is imported.
    legacy = Flask("legacy_visual_reference", template_folder=str(ROOT / "templates"),
                   static_folder=str(ROOT / "static"), static_url_path="/static")
    state = {"app_name": "Local Security Lab", "target_url": LAB, "scan_mode": "standard"}

    def visual_route(endpoint, **options):
        return url_for(endpoint, **options) if endpoint == "static" else "#"

    @legacy.get("/", endpoint="home")
    def dashboard():
        return render_template("dashboard.html", url_for=visual_route, app_state=state,
                               has_live_data=False, has_history_only=False, latest_status="No saved scans")

    @legacy.get("/new-scan")
    def new_scan():
        return render_template("new_scan.html", url_for=visual_route, app_state=state, defaults=state)

    @legacy.get("/favicon.ico")
    def favicon():
        return redirect(url_for("static", filename="img/favicon.svg"))

    server = make_server("127.0.0.1", 0, legacy)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        viewport(driver, 1366, 768)
        for name, path in (("dashboard", "/"), ("new-scan", "/new-scan")):
            driver.get(f"http://127.0.0.1:{server.server_port}" + path)
            screenshot(driver, name + "-1366x768", "Legacy_reference")
        return driver.execute_script("return getComputedStyle(document.body).fontSize")
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def main():
    sys.path.insert(0, str(ROOT))
    from config import Config

    os.environ.setdefault("SE_AVOID_STATS", "true")
    options = webdriver.ChromeOptions()
    options.add_argument("--headless=new")
    options.set_capability("goog:loggingPrefs", {"browser": "ALL"})
    checks = []
    with webdriver.Chrome(options=options) as driver:
        reference_font = legacy_reference(driver)
        for theme in ("light", "dark"):
            driver.get(APP)
            driver.execute_script("localStorage.setItem('cyberfortress-theme', arguments[0])", theme)
            for width, height in SIZES:
                viewport(driver, width, height)
                for name, path in (("landing", "/"), ("login", "/login")):
                    driver.get(APP + path)
                    checks.append({"theme": theme, "size": [width, height], "page": name, "overflow": overflow(driver)})
                    if (width, height) in SIZES[:2]:
                        screenshot(driver, name, f"{theme.title()}_{width}x{height}")
        driver.find_element(By.NAME, "username").send_keys(Config.APP_USERNAME)
        driver.find_element(By.NAME, "password").send_keys(Config.APP_PASSWORD)
        driver.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
        WebDriverWait(driver, 10).until(lambda browser: browser.current_url.endswith("/dashboard"))

        for theme in ("light", "dark"):
            for width, height in SIZES:
                viewport(driver, width, height)
                driver.get(APP + "/dashboard")
                driver.execute_script("localStorage.setItem('cyberfortress-theme', arguments[0]);", theme)
                for name, path in (*PAGES, ("lab", LAB), ("lab-login", LAB + "/login"),
                                   ("lab-search", LAB + "/search"), ("lab-comment", LAB + "/comment")):
                    is_lab = name.startswith("lab")
                    driver.get(path if is_lab else APP + path)
                    if is_lab:
                        driver.execute_script("localStorage.setItem('cyberfortress-lab-theme', arguments[0]);", theme)
                        driver.refresh()
                    if driver.execute_script("return document.documentElement.dataset.theme") != theme:
                        raise AssertionError(f"Incorrect theme on {name}")
                    checks.append({"theme": theme, "size": [width, height], "page": name, "overflow": overflow(driver)})
                    if (width, height) in SIZES[:2] and (theme == "light" or name in {"dashboard", "settings", "lab"}):
                        screenshot(driver, name, f"{theme.title()}_{width}x{height}")

        driver.get(APP + "/new-scan")
        assert driver.find_element(By.NAME, "target_url").get_attribute("type") == "url"
        quick = driver.find_element(By.CSS_SELECTOR, '[name="scan_mode"][value="quick"]')
        quick.click()
        assert driver.find_element(By.CSS_SELECTOR, '[data-profile-stage="active"]').text.endswith("Skipped")
        driver.find_element(By.CSS_SELECTOR, '[name="scan_mode"][value="standard"]').click()
        assert driver.find_element(By.CSS_SELECTOR, '[data-profile-stage="active"]').text.endswith("Included")

        driver.get(APP + "/settings")
        driver.execute_cdp_cmd("Emulation.setEmulatedMedia", {
            "features": [{"name": "prefers-color-scheme", "value": "dark"}],
        })
        system_theme = driver.find_element(By.CSS_SELECTOR, '[data-theme-radio][value="system"]')
        driver.execute_script("arguments[0].scrollIntoView({behavior: 'instant', block: 'center'})", system_theme)
        system_theme.click()
        driver.refresh()
        assert driver.execute_script("return document.documentElement.dataset.theme") == "dark"

        driver.execute_script("localStorage.setItem('cyberfortress-theme', 'light')")
        for width, height in SIZES[:2]:
            viewport(driver, width, height)
            driver.get(APP + "/dashboard")
            normal = driver.execute_script("return getComputedStyle(document.body).fontSize")
            toggle = driver.find_element(By.CSS_SELECTOR, "[data-presentation-toggle]")
            toggle.click()
            presentation = driver.execute_script("return getComputedStyle(document.body).fontSize")
            assert float(presentation.removesuffix("px")) > float(normal.removesuffix("px"))
            assert not overflow(driver)
            screenshot(driver, f"presentation-{width}x{height}")
            toggle.click()
            assert driver.execute_script("return getComputedStyle(document.body).fontSize") == normal
        messages = [item["message"] for item in driver.get_log("browser") if item["level"] == "SEVERE"]
    findings = {
        "legacy_body_size": reference_font, "normal_body_size": normal, "presentation_body_size": presentation,
        "viewport_checks": checks, "severe_console_messages": messages,
    }
    (OUTPUT / "verification.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
    failures = sum(check["overflow"] for check in checks)
    print(f"{len(checks)} viewport checks, {failures} overflow failures, {len(messages)} severe console messages.")
    return int(bool(failures or messages))


if __name__ == "__main__":
    sys.exit(main())
