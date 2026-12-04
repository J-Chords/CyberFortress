"""Save private UI screenshots without starting assessments or seeding findings."""

import argparse
import os
import sys
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as conditions
from selenium.webdriver.support.ui import WebDriverWait

ROOT = Path(__file__).resolve().parents[1]
APP = "http://127.0.0.1:5000"
LAB = "http://127.0.0.1:5001"
OUTPUT = ROOT / "Competition_Evidence" / "Screenshots"


def save(driver, name):
    driver.execute_script("""
        document.querySelectorAll('.user-chip').forEach(
            chip => { chip.textContent = 'Signed in'; }
        );
    """)
    if not driver.save_screenshot(str(OUTPUT / name)):
        raise RuntimeError(f"Screenshot failed: {name}")
    print(name)


def capture_app(driver):
    sys.path.insert(0, str(ROOT))
    from config import Config

    driver.get(APP)
    save(driver, "01-public-landing.png")
    driver.get(f"{APP}/login")
    save(driver, "02-login-empty-form.png")
    driver.find_element(By.NAME, "username").send_keys(Config.APP_USERNAME)
    driver.find_element(By.NAME, "password").send_keys(Config.APP_PASSWORD)
    driver.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
    WebDriverWait(driver, 10).until(conditions.url_contains("/dashboard"))
    for route, name in (
        ("/dashboard", "03-dashboard-current.png"),
        ("/new-scan", "05-new-scan.png"),
        ("/vulnerabilities", "08-findings-current.png"),
        ("/risk-assessment", "10-risk-assessment.png"),
        ("/remediation", "11-remediation.png"),
        ("/compare", "13-comparison-selection.png"),
        ("/scan-history", "14-scan-history.png"),
        ("/reports", "15-reports.png"),
        ("/guided-demo", "17-guided-demonstration.png"),
    ):
        driver.get(APP + route)
        save(driver, name)
    driver.get(f"{APP}/dashboard")
    driver.execute_script("localStorage.setItem('cyberfortress-presentation', 'true')")
    driver.refresh()
    save(driver, "18-presentation-mode.png")
    driver.execute_script("""
        localStorage.removeItem('cyberfortress-presentation');
        localStorage.setItem('cyberfortress-theme', 'dark');
    """)
    driver.refresh()
    save(driver, "19-dashboard-dark.png")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab-mode", choices=("vulnerable", "corrected"))
    parser.add_argument("--lab-only", action="store_true")
    args = parser.parse_args()
    if args.lab_only and not args.lab_mode:
        parser.error("--lab-only requires --lab-mode")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("SE_AVOID_STATS", "true")
    options = webdriver.ChromeOptions()
    for option in ("--headless=new", "--window-size=1920,1080", "--force-device-scale-factor=1"):
        options.add_argument(option)
    with webdriver.Chrome(options=options) as driver:
        driver.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
            "width": 1920, "height": 1080, "deviceScaleFactor": 1, "mobile": False,
        })
        if not args.lab_only:
            capture_app(driver)
        if args.lab_mode:
            driver.get(LAB)
            banner = driver.find_element(By.CSS_SELECTOR, ".lab-state")
            if args.lab_mode not in banner.get_attribute("class").split():
                raise RuntimeError("The running lab does not match the requested screenshot mode.")
            number = "04" if args.lab_mode == "vulnerable" else "12"
            save(driver, f"{number}-security-lab-{args.lab_mode}.png")


if __name__ == "__main__":
    main()
