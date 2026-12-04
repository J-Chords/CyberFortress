"""Capture required browser screenshots and check responsive overflow/console errors."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as ec

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config import Config

OUTPUT = ROOT / "docs" / "screenshots"
OUTPUT.mkdir(parents=True, exist_ok=True)
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def shot(driver, filename: str, width=1920, height=1080):
    driver.set_window_size(width, height)
    time.sleep(0.4)
    driver.save_screenshot(str(OUTPUT / filename))


options = webdriver.ChromeOptions()
options.binary_location = str(CHROME)
options.add_argument("--headless=new")
options.add_argument("--disable-gpu")
options.add_argument("--hide-scrollbars")
options.add_argument("--force-device-scale-factor=1")
options.set_capability("goog:loggingPrefs", {"browser": "ALL"})
driver = webdriver.Chrome(options=options)
wait = WebDriverWait(driver, 10)
results = {"screenshots": [], "responsive_checks": [], "console_errors": []}

try:
    driver.get("http://127.0.0.1:5000/")
    driver.execute_script("localStorage.setItem('cyberfortress-theme','light'); localStorage.removeItem('cyberfortress-presentation');")
    driver.refresh()
    shot(driver, "01-landing-light-1920x1080.png")
    results["screenshots"].append("01-landing-light-1920x1080.png")

    driver.get("http://127.0.0.1:5000/login")
    wait.until(ec.presence_of_element_located((By.NAME, "username"))).send_keys(Config.APP_USERNAME)
    driver.find_element(By.NAME, "password").send_keys(Config.APP_PASSWORD)
    driver.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
    wait.until(ec.url_contains("/dashboard"))
    shot(driver, "02-dashboard-light-1920x1080.png")
    results["screenshots"].append("02-dashboard-light-1920x1080.png")

    driver.execute_script("localStorage.setItem('cyberfortress-theme','dark')")
    driver.refresh()
    shot(driver, "03-dashboard-dark-1920x1080.png")
    results["screenshots"].append("03-dashboard-dark-1920x1080.png")

    driver.get("http://127.0.0.1:5000/vulnerabilities")
    shot(driver, "04-vulnerabilities-1920x1080.png")
    results["screenshots"].append("04-vulnerabilities-1920x1080.png")

    driver.get("http://127.0.0.1:5000/compare")
    shot(driver, "05-before-after-1920x1080.png")
    results["screenshots"].append("05-before-after-1920x1080.png")

    driver.execute_script("localStorage.setItem('cyberfortress-theme','light'); localStorage.setItem('cyberfortress-presentation','true')")
    driver.get("http://127.0.0.1:5000/dashboard")
    shot(driver, "06-presentation-mode-1920x1080.png")
    results["screenshots"].append("06-presentation-mode-1920x1080.png")

    driver.get("http://127.0.0.1:5001/")
    driver.execute_script("localStorage.setItem('cyberfortress-lab-theme','light')")
    driver.refresh()
    shot(driver, "07-security-lab-1920x1080.png")
    results["screenshots"].append("07-security-lab-1920x1080.png")

    sizes = [(1366, 768), (1920, 1080), (2560, 1440), (768, 1024), (390, 844)]
    pages = ["/", "/dashboard", "/new-scan", "/vulnerabilities", "/compare", "/settings"]
    for theme in ("light", "dark"):
        driver.get("http://127.0.0.1:5000/dashboard")
        driver.execute_script("localStorage.setItem('cyberfortress-theme', arguments[0]); localStorage.removeItem('cyberfortress-presentation')", theme)
        for width, height in sizes:
            driver.set_window_size(width, height)
            for page in pages:
                driver.get("http://127.0.0.1:5000" + page)
                overflow = driver.execute_script("return document.documentElement.scrollWidth > document.documentElement.clientWidth + 2")
                visible_buttons = driver.execute_script("return Array.from(document.querySelectorAll('button,a.button')).filter(e => {const r=e.getBoundingClientRect(); const s=getComputedStyle(e); return r.width>0 && r.height>0 && s.visibility!=='hidden'}).length")
                results["responsive_checks"].append({"theme": theme, "size": f"{width}x{height}", "page": page,
                                                      "horizontal_overflow": bool(overflow), "visible_actions": visible_buttons})
    for entry in driver.get_log("browser"):
        if entry.get("level") == "SEVERE":
            results["console_errors"].append(entry.get("message"))
finally:
    driver.quit()
    (OUTPUT / "visual-verification.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

failed = [item for item in results["responsive_checks"] if item["horizontal_overflow"]]
print(f"Captured {len(results['screenshots'])} screenshots; {len(results['responsive_checks'])} responsive checks; {len(failed)} overflow failures; {len(results['console_errors'])} severe console errors.")
if failed or results["console_errors"]:
    raise SystemExit(1)
