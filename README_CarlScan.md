# CarlScan

**Cloud-Based Web Vulnerability Assessment Platform**

CarlScan is a Flask-based web application for authorised web-application vulnerability assessment and reporting. It uses **OWASP ZAP** as the underlying scanning engine and includes a local **CarlScan Security Lab** that is intentionally vulnerable for safe demonstration and testing.

> **Important:** Use CarlScan only against applications you own or have explicit permission to assess. The included Security Lab is intended for local, authorised testing.

---

## 1. What CarlScan Includes

CarlScan provides:

- User login and session-based access
- Security dashboard
- New scan configuration
- Spider/discovery scan
- Passive analysis
- Active vulnerability scanning
- Vulnerability listing and detail views
- Risk assessment
- Remediation guidance
- Scan history
- Before/after comparison support
- HTML and JSON report export
- OWASP ZAP connection status
- A deliberately vulnerable local Flask application for testing

The normal local setup uses three running components:

```text
OWASP ZAP
127.0.0.1:8080
      |
      | API
      v
CarlScan
127.0.0.1:5000
      |
      | scans
      v
CarlScan Security Lab
127.0.0.1:5001
```

---

# 2. Requirements

The instructions below are written primarily for **Windows 10/11**.

## Required software

Install the following before starting:

1. **Python 3**
2. **pip**
3. **Git** (recommended)
4. **Java 17 or later**
5. **OWASP ZAP 2.17.0 or compatible release**
6. A modern browser such as Chrome, Edge, Firefox or Brave

Optional but recommended:

- Visual Studio Code
- PowerShell or Windows Terminal

---

# 3. Check Python

Open PowerShell and run:

```powershell
python --version
```

If that does not work, try:

```powershell
py --version
```

You should see a Python 3.x version.

Check pip:

```powershell
pip --version
```

---

# 4. Obtain the CarlScan Project

If the project folder has already been provided to you, simply place it somewhere convenient, for example:

```text
D:\CarlScan
```

If cloning from a Git repository instead, use:

```powershell
git clone <REPOSITORY-URL> CarlScan
cd CarlScan
```

Do not run CarlScan from inside the OWASP ZAP installation folder. CarlScan and ZAP are separate applications and may be stored on different drives.

---

# 5. Create the Python Virtual Environment

Open PowerShell in the CarlScan folder:

```powershell
cd D:\CarlScan
```

Create the virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell prevents activation, you may use Command Prompt instead:

```cmd
.venv\Scripts\activate
```

After activation, the terminal should begin with something similar to:

```text
(.venv) PS D:\CarlScan>
```

---

# 6. Install Python Dependencies

With the virtual environment active, run:

```powershell
pip install -r requirements.txt
```

If installation completes without errors, the Python application dependencies are ready.

You can confirm installed packages with:

```powershell
pip list
```

---

# 7. Install Java 17+

OWASP ZAP requires Java.

On Windows, Java 17 can be installed using:

```powershell
winget install EclipseAdoptium.Temurin.17.JRE
```

After installation, close and reopen PowerShell, then verify:

```powershell
java -version
```

You should see Java 17 or later.

If Java is installed but the command is not recognised, add the Java `bin` directory to your Windows `PATH` and reopen PowerShell.

---

# 8. Install OWASP ZAP

CarlScan does **not** include the full OWASP ZAP desktop application. The Python project only communicates with ZAP through its API.

Install/download OWASP ZAP separately.

Recommended version used during CarlScan testing:

```text
OWASP ZAP 2.17.0
```

If the Windows installer is blocked by antivirus software, use the official **Cross Platform Package**, extract it to a location such as:

```text
C:\ZAP
```

or:

```text
D:\ZAP
```

Then start ZAP with:

```powershell
cd C:\ZAP
.\zap.bat
```

ZAP may ask whether to persist the current session. For a local demonstration, choosing:

```text
No, I do not want to persist this session at this moment in time
```

is sufficient.

---

# 9. Configure the ZAP API

CarlScan expects ZAP to be available at:

```text
Host: 127.0.0.1
Port: 8080
```

In the ZAP window, confirm the bottom status bar shows something similar to:

```text
Main Proxy: localhost:8080
```

## Local demonstration API configuration

For the isolated local lab used by this project, CarlScan may be configured to communicate with ZAP without an API key.

In ZAP go to:

```text
Tools -> Options -> API
```

Ensure the API is enabled.

For the local-only demonstration environment, enable:

```text
Disable the API Key
```

Keep ZAP bound to localhost. Do not expose the ZAP API publicly.

Test the API from PowerShell:

```powershell
Invoke-RestMethod http://127.0.0.1:8080/JSON/core/view/version/
```

A successful response should show the installed ZAP version, for example:

```text
2.17.0
```

If the ZAP console repeatedly displays:

```text
API key incorrect or not supplied
```

then either disable the key for the local lab or configure CarlScan to supply the correct key.

---

# 10. Start the CarlScan Security Lab

The Security Lab is an intentionally vulnerable Flask application used as the authorised scan target.

Open **Terminal 1**:

```powershell
cd D:\CarlScan
.\.venv\Scripts\Activate.ps1
python target_app.py
```

Expected address:

```text
http://127.0.0.1:5001
```

Open it in a browser to confirm that the **CarlScan Security Lab** loads.

The Security Lab contains deliberate weaknesses for testing, including reflected XSS, weak/default authentication credentials, missing security headers and other deliberately weak behaviour.

> Do not expose the Security Lab to the public Internet.

---

# 11. Start CarlScan

Leave Terminal 1 running.

Open **Terminal 2**:

```powershell
cd D:\CarlScan
.\.venv\Scripts\Activate.ps1
python app.py
```

Expected address:

```text
http://127.0.0.1:5000
```

Open that address in your browser.

---

# 12. CarlScan Demo Login

The current local demonstration account is:

```text
Username: demo
Password: CarlScan#2026
```

After login, the top-right ZAP indicator should display:

```text
ZAP Connected
```

If it displays `ZAP Offline`, see the troubleshooting section below.

---

# 13. CarlScan Security Lab Demo Credentials

The deliberately vulnerable lab includes weak demonstration accounts for controlled authentication testing:

```text
admin / admin123
user  / password123
test  / test123
```

These accounts are intentionally weak and belong only to the local Security Lab on port `5001`.

Do not reuse these credentials anywhere else.

---

# 14. Recommended Startup Order

For the smoothest demonstration, start the components in this order:

### Step 1 - Start OWASP ZAP

```powershell
cd C:\ZAP
.\zap.bat
```

Leave ZAP open.

### Step 2 - Start the Security Lab

```powershell
cd D:\CarlScan
.\.venv\Scripts\Activate.ps1
python target_app.py
```

### Step 3 - Start CarlScan

```powershell
cd D:\CarlScan
.\.venv\Scripts\Activate.ps1
python app.py
```

### Step 4 - Open the browser

CarlScan:

```text
http://127.0.0.1:5000
```

Security Lab:

```text
http://127.0.0.1:5001
```

ZAP API:

```text
http://127.0.0.1:8080
```

---

# 15. Run a Demonstration Vulnerability Scan

Login to CarlScan and select:

```text
New Scan
```

Use:

```text
Application Name:
CarlScan Security Lab (local test target)

Target URL:
http://127.0.0.1:5001
```

Select:

```text
Standard Scan
```

Enable:

```text
Spider
Passive Analysis
Active Vulnerability Scan
```

Check the authorisation confirmation:

```text
I confirm that I am authorized to assess this application.
```

Click:

```text
Start Scan
```

---

# 16. Recommended Scan Workflow

From the **Scan Progress** page run the assessment in this order:

```text
1. Spider Scan
2. Passive Scan
3. Active Scan
4. Risk Analysis
5. Review Vulnerabilities
6. Review Remediation Guidance
7. Generate/Download Report
```

During the tested CarlScan demonstration, ZAP discovered multiple routes in the Security Lab and produced passive and active vulnerability findings including reflected cross-site scripting and security-header-related alerts.

Results may differ slightly depending on the installed ZAP version, add-ons, enabled rules and application state.

---

# 17. Main CarlScan Pages

After login, the application provides the following areas:

```text
Dashboard

SCANNING
- New Scan
- Scan Progress

ANALYSIS
- Vulnerabilities
- Risk Assessment
- Remediation

REPORTING
- Before vs After
- Scan History
- Reports

OTHER
- Settings
- About CarlScan
```

---

# 18. Reports

CarlScan currently supports report/export options including:

```text
HTML
JSON
```

The Reports page uses findings from the current scan data.

For demonstration purposes, save the initial report before making remediation changes if you intend to perform a before-and-after comparison.

---

# 19. Before-and-After Demonstration

A recommended final-year demonstration is:

```text
1. Scan the vulnerable Security Lab
2. Save the initial findings/report
3. Correct one or more known lab weaknesses
4. Restart the Security Lab
5. Re-run the same assessment
6. Compare the two scan results
7. Present the Before vs After page
```

Use comparable scan settings when interpreting changes.

A lower alert count alone should not be treated as proof that the entire application is secure.

---

# 20. Troubleshooting

## A. CarlScan shows "ZAP Offline"

Confirm ZAP is open and check:

```powershell
Test-NetConnection 127.0.0.1 -Port 8080
```

You want:

```text
TcpTestSucceeded : True
```

Then test:

```powershell
Invoke-RestMethod http://127.0.0.1:8080/JSON/core/view/version/
```

If ZAP reports an API-key error, review:

```text
Tools -> Options -> API
```

For the isolated local demonstration, ensure the API key setting matches the CarlScan configuration.

---

## B. `java` is not recognised

Test:

```powershell
java -version
```

If it fails, locate Java:

```powershell
Get-ChildItem "C:\Program Files\Eclipse Adoptium" -Recurse -Filter java.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
```

Add the returned Java `bin` directory to your Windows `PATH`, reopen PowerShell and retry.

---

## C. PowerShell will not activate `.venv`

Use Command Prompt:

```cmd
cd /d D:\CarlScan
.venv\Scripts\activate
python app.py
```

or adjust the PowerShell execution policy only if permitted by your system administrator.

---

## D. Port 5000 is already in use

Check which process is using it:

```powershell
netstat -ano | findstr :5000
```

Terminate only the process you recognise, or stop the previously running Flask instance with `Ctrl+C`.

The same method can be used for ports `5001` and `8080`.

---

## E. The Security Lab does not open

Confirm Terminal 1 is still running:

```powershell
python target_app.py
```

Then browse to:

```text
http://127.0.0.1:5001
```

---

## F. The active scan finds no expected issues

Confirm:

- The target URL is exactly `http://127.0.0.1:5001`
- The Security Lab is running
- Spider completed first
- Passive analysis has run
- ZAP shows connected
- Active scanning is enabled
- ZAP add-ons/rules are installed and enabled

Scanner results can vary by ZAP configuration and version.

---

# 21. Stopping CarlScan

To stop either Flask application, return to its terminal and press:

```text
Ctrl + C
```

Close ZAP normally from its application window when finished.

---

# 22. Development Notes

Typical project files include:

```text
CarlScan/
|-- app.py
|-- target_app.py
|-- zap_helper.py
|-- risk_assessment.py
|-- remediation_db.py
|-- requirements.txt
|-- scan_history.db
|-- templates/
|-- static/
|-- lab_templates/
|-- lab_static/
|-- README.md
`-- .venv/                 # local environment; normally not committed
```

Your exact project structure may contain additional files.

---

# 23. Security Notes

- Scan only systems you own or are authorised to test.
- Keep the intentionally vulnerable Security Lab local and isolated.
- Do not expose the ZAP API directly to the Internet.
- The `demo` account is intended only for the demonstration environment.
- Change/remove demonstration passwords before any real deployment.
- Do not use development Flask servers as production Internet-facing servers.
- Do not interpret a successful automated scan as complete proof of application security.
- Preserve third-party licence notices and acknowledgements when redistributing the project.

---

# 24. Quick Start Summary

Assuming everything has already been installed:

### Window 1 - ZAP

```powershell
cd C:\ZAP
.\zap.bat
```

### Window 2 - Security Lab

```powershell
cd D:\CarlScan
.\.venv\Scripts\Activate.ps1
python target_app.py
```

### Window 3 - CarlScan

```powershell
cd D:\CarlScan
.\.venv\Scripts\Activate.ps1
python app.py
```

Then browse to:

```text
http://127.0.0.1:5000
```

Login:

```text
Username: demo
Password: CarlScan#2026
```

Test target:

```text
http://127.0.0.1:5001
```

ZAP endpoint:

```text
127.0.0.1:8080
```

---

# 25. Project Information

**Project:** CarlScan  
**Topic:** Design and Implementation of a Cloud-Based Automated Vulnerability Detection and Reporting System for Web Applications  
**Student:** GWEI CARLSON DINYUY  
**Registration Number:** ICTU20223241  
**Department:** Information and Communication Technology  
**Major:** Cybersecurity  
**Supervisor:** Eng NEBASI Brayan  
**Academic Year:** 2025-2026

---

## Disclaimer

CarlScan is an academic cybersecurity project intended for authorised defensive testing and educational demonstration. The authors and institution are not responsible for unauthorised or unlawful use of the software.
