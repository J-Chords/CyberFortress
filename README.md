# CyberFortress

**Securing the Digital Future**

CyberFortress is a local web application security assessment, risk analysis, remediation guidance and reporting platform, adapted from the CarlScan project for a cybersecurity graduation competition. It uses Python, Flask, Jinja, SQLite and the ZAP scanning engine.

This guide takes a Windows user from a clean installation to a running application. You do not need to install a database server, a JavaScript build tool or a cloud service.

> **Responsible use:** This competition edition is intentionally restricted to its own isolated Security Lab on loopback. Use only the approved lab addresses. Do not expose the lab, Flask development server or ZAP API to the network, and do not test other websites. Keep API authentication enabled.

## Contents

1. [What you need](#1-what-you-need)
2. [Install Python](#2-install-python)
3. [Install Java](#3-install-java)
4. [Download and configure ZAP](#4-download-and-configure-zap)
5. [Obtain CyberFortress](#5-obtain-cyberfortress)
6. [First-time setup](#6-first-time-setup)
7. [Start the application](#7-start-the-application)
8. [Use the platform](#8-use-the-platform)
9. [Switch lab modes and shut down](#9-switch-lab-modes-and-shut-down)
10. [Troubleshooting](#10-troubleshooting)
11. [Quick start for returning users](#11-quick-start-for-returning-users)
12. [Privacy, limitations and acknowledgements](#12-privacy-limitations-and-acknowledgements)

## 1. What you need

| Component | Recommendation | Purpose |
| --- | --- | --- |
| Windows | A supported, updated Windows 11 computer (64-bit recommended) | PowerShell and local hosting |
| Python | Python 3.15, with a current maintenance patch; development environment reported 3.15.1 | Flask, dependencies and virtual environment |
| Java | Eclipse Temurin Java 17, current security patch, matching your computer architecture | Runs ZAP |
| ZAP | 2.17.1 full Cross Platform Package (ZIP), as used for the competition | Assessment engine |
| Browser | Current Edge, Chrome or Firefox | Access the web application |
| Git | Optional; needed only for cloning | Source code download |
| VS Code | Optional | Inspect configuration or code |

Allow several GB of free storage for ZAP, Python, the project and generated reports. Internet access is needed for the software and dependency downloads. The local application is designed to run without Internet access once prerequisites and necessary add-ons are installed.

### Local architecture

| Service | Local address | Purpose |
| --- | --- | --- |
| CyberFortress | `http://127.0.0.1:5000` | Main application, login and reporting |
| Security Lab | `http://127.0.0.1:5001` | Controlled demonstration website |
| ZAP | `http://127.0.0.1:8080` | Authenticated local assessment API/proxy |

`127.0.0.1` means your own computer. The lab and platform are separate applications, not two pages of the same server.

## 2. Install Python

1. Visit the official [Python Windows downloads](https://www.python.org/downloads/windows/).
2. Choose the maintained Python 3.15 series for your computer. Use the standard Windows installer or the official Python install manager, not the embeddable ZIP. If the install manager is used, follow its installation instructions and select Python 3.15 (for example, `py install 3.15`).
3. If the installer offers an option to add Python to PATH, enable it. Ensure pip is available.
4. Close and reopen PowerShell. Run:

```powershell
python --version
python -m pip --version
```

The first command should show Python 3.x (the tested development series was 3.15). The second should show a pip version. If `python` is not recognized, check `py --version` and fix the Python installation/PATH before proceeding. Avoid accidentally selecting a Windows Store alias instead of the installed interpreter.

## 3. Install Java

1. Visit [Eclipse Temurin downloads](https://adoptium.net/temurin/releases/?version=17).
2. Select Windows, the appropriate architecture (usually x64), Java 17 and the JDK MSI installer. A suitable Java 17 JRE also works for ZAP.
3. Run the installer and enable the PATH feature if offered. Use a current security-patched release.
4. Open a new PowerShell and verify:

```powershell
java -version
```

Expect Java 17 (or a supported newer version). If Java is already installed and the command succeeds, do not reinstall it unnecessarily. If it is missing from PATH, use the installer to repair the PATH configuration and reopen PowerShell.

## 4. Download and configure ZAP

### 4.1 Download the full ZIP package

1. Visit the [official ZAP download page](https://www.zaproxy.org/download/) or the [ZAP 2.17.1 release on GitHub](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1).
2. In the release assets, select the **full Cross Platform Package** (`.zip`), not the Core package, source-code archive or weekly build. ZAP 2.17.1 is the competition version.
3. Verify the published SHA-256 checksum against the downloaded file if available. In PowerShell, use `Get-FileHash` with the actual downloaded file path and compare it to the official release checksum. If a security warning appears, investigate it and verify the download; never disable Windows Defender or bypass an unresolved detection.
4. Extract the entire ZIP to a folder such as `C:\ZAP`. If you cannot write to C:\, choose a folder under your user profile. Do not run ZAP from inside the compressed ZIP.
5. In File Explorer, find the folder that directly contains `zap.bat`. If extraction created an extra subfolder, use that actual folder in the commands and configuration below.

Example expected layout:

```text
C:\ZAP\
    zap.bat
    zap.sh
    ... other ZAP files and folders ...
```

The separate user-profile ZAP home folder (often `%USERPROFILE%\ZAP`) contains runtime configuration, sessions and add-ons. It is not necessarily the installation folder. Do not delete it.

### 4.2 Launch ZAP and verify its listener

In PowerShell, assuming `C:\ZAP` directly contains the startup script:

```powershell
Set-Location "C:\ZAP"
Test-Path .\zap.bat
.\zap.bat
```

`Test-Path` must return `True`. Keep the window open while ZAP runs. If ZAP asks whether to persist the initial session, choose the option appropriate for your local training session; do not load an unrelated assessment session.

In ZAP, open **Tools > Options > Network > Local Servers/Proxies**. Verify the main listener is bound to `127.0.0.1`, port `8080`, with the API enabled (and proxying available for the local integration). Do not bind it to all interfaces or expose the API to other computers. In a separate terminal:

```powershell
Test-NetConnection 127.0.0.1 -Port 8080
```

`TcpTestSucceeded : True` means the port accepts connections, not yet that authentication is verified.

### 4.3 Configure the API securely

Open **Tools > Options > API**. Set or generate a strong, unique local API key using the ZAP interface and keep it private.

| API option | Setting for the isolated competition lab |
| --- | --- |
| Enabled | Checked |
| Disable the API Key | Unchecked |
| Do not require an API key for safe operations | Unchecked |
| Report permission errors via API | Checked for this isolated local setup |
| Report error details via API | Unchecked |
| Autofill API key in the API UI | Unchecked |
| Permitted addresses | Loopback only; no wildcard or remote addresses |
| File transfer / JSONP | Disabled unless separately required and authorized |

Save with **OK**. The permission-error option permits the readiness checker to distinguish an explicit authentication rejection from a connection failure. Use it only in the controlled local environment; ZAP warns against exposing such diagnostics to untrusted sites. Never turn off API authentication to solve a connection problem.

Keep the API key available privately for step 6. No student should reuse another student's key.

Official help: [API options](https://www.zaproxy.org/docs/desktop/ui/dialogs/options/api/) and [local listeners](https://www.zaproxy.org/docs/desktop/addons/network/options/localservers/).

## 5. Obtain CyberFortress

Use the **CyberFortress repository link provided by the project owner** (not the original CarlScan repository). If the repository is private, accept the owner's GitHub invitation first.

### Option A: Download ZIP (no Git needed)

1. Open the approved CyberFortress GitHub repository.
2. Click **Code > Download ZIP**.
3. Extract all files. Optionally rename the extracted folder to `CyberFortress`.
4. Open the folder containing `app.py`, `requirements.txt` and `scripts` in File Explorer. Click the address bar, type `powershell`, and press Enter.

### Option B: Clone (optional)

Install Git from [git-scm.com/downloads/win](https://git-scm.com/downloads/win), then use the HTTPS clone URL copied from the repository's **Code** menu. Example (replace `REPOSITORY_URL` with the real URL):

```powershell
git clone REPOSITORY_URL CyberFortress
Set-Location CyberFortress
```

### Verify your project folder

```powershell
Get-Location
Test-Path .\app.py
Test-Path .\requirements.txt
Test-Path .\scripts\setup.ps1
```

All three `Test-Path` commands should return `True`. If not, move into the actual extracted project folder. You may use any drive or directory; `D:\CyberFortress` is only an example. All remaining project commands assume PowerShell is open at this project root unless stated otherwise.

## 6. First-time setup

### 6.1 Create the virtual environment and install dependencies

```powershell
.\scripts\setup.ps1 -Dev
```

This documented setup command prepares `.venv` and installs application and development dependencies. Internet access is needed. Wait for the setup success message. You do not need to install Flask or ZAP's Python client individually. If PowerShell blocks a trusted script, inspect it first and follow the process-only execution policy guidance in Troubleshooting.

### 6.2 Configure your private `.env` file

The setup normally prepares a local configuration. Check for it; if absent and the template exists, copy the template without overwriting any existing configuration:

```powershell
if (-not (Test-Path .env)) {
    Copy-Item .env.example .env
}
notepad .env
```

Keep other existing settings. Edit these entries to match your machine. The values in capitals below are placeholders, not working credentials.

```dotenv
CYBERFORTRESS_USERNAME=demo
CYBERFORTRESS_PASSWORD=YOUR_STRONG_LOCAL_PASSWORD
CYBERFORTRESS_SECRET_KEY=YOUR_RANDOM_SESSION_SECRET
CYBERFORTRESS_DEMO_MODE=true
ZAP_HOST=127.0.0.1
ZAP_PORT=8080
ZAP_API_KEY=YOUR_PRIVATE_ZAP_KEY
ZAP_INSTALL_DIR=C:\ZAP
LAB_MODE=corrected
```

- Choose your own strong password and remember it. This is the platform login, not the ZAP API key or the lab login. Do not use a password from another account. If a password hash is already configured, follow the project's existing hash configuration; otherwise leave that optional field empty when using a plaintext local setup password.
- Paste the exact API key from ZAP in `ZAP_API_KEY`. No surrounding placeholder brackets or accidental spaces. Keep it private.
- Set `ZAP_INSTALL_DIR` to the directory that directly contains `zap.bat`, not to the script itself. Preserve the formatting convention in your `.env.example`.
- Preserve a valid existing session secret; otherwise generate a fresh one locally:

```powershell
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
```

Paste the generated secret into `.env` privately. Save as exactly `.env`, not `.env.txt`. Do not share the file, its key, password or secret. Restart the main application after configuration changes so it reloads the values.

### 6.3 Verify the configuration and ZAP authentication

With ZAP running:

```powershell
.\scripts\check-health.ps1
```

For a first installation, the lab and platform may be reported offline because they have not been started yet. ZAP should be reachable with a verified API connection. To check authentication independently without exposing the API key or initiating an assessment:

```powershell
.\.venv\Scripts\python.exe -c "import config; from zap_readiness import ReadinessSettings, check_zap; s=ReadinessSettings.from_environment(); print(check_zap(s.host,s.port,s.key))"
```

The meaningful fields in the result are `authenticated: True`, `reachable: True`, and `status: ready`; the scanner-view capabilities should list Discovery, Passive Analysis and Active Assessment. This is a read-only check of API availability, not a completed assessment. If the check fails, stop here and use the troubleshooting section.

## 7. Start the application

Choose **one** startup method. Do not start duplicate servers or mix manual and automatic startup for the same processes.

### Method A: Automated startup (recommended)

Keep the configured ZAP instance open. From the project root:

```powershell
.\scripts\start-demo.ps1 -LabMode corrected
.\scripts\check-health.ps1
```

The corrected lab is the safe default for initial setup. The script should reuse a healthy ZAP instance, start or reuse the lab and platform, and verify readiness. The included `CyberFortress.cmd` launcher is another interface to the PowerShell scripts if present in your release. Use the menu shown by the launcher.

### Method B: Three separate terminals (manual)

If using the manual approach, stop any tracked Flask services first with `stop-demo.ps1`. Do not run a second ZAP instance if one is already running.

**Terminal 1 — ZAP** (open in the actual ZAP installation folder):

```powershell
Set-Location "C:\ZAP"
.\zap.bat
```

**Terminal 2 — Security Lab** (open in the CyberFortress project root):

```powershell
.\.venv\Scripts\Activate.ps1
python target_app.py --lab-mode corrected
```

**Terminal 3 — CyberFortress** (open in the project root):

```powershell
.\.venv\Scripts\Activate.ps1
python app.py
```

If virtual-environment activation is blocked, use `.\.venv\Scripts\python.exe` instead of `python` in the two Python commands, after reviewing the relevant configuration instructions. Keep the three terminal windows open. If a service exits, read its error output before restarting it.

### Open the applications

| Open in your browser | Expected result |
| --- | --- |
| [CyberFortress](http://127.0.0.1:5000) | Public landing page; use Sign In |
| [Security Lab](http://127.0.0.1:5001) | Local lab website with a mode badge |

Sign in with the username and password you chose in `.env`. Open **Settings** and test the ZAP connection. Look for readiness checks passed. Run `check-health.ps1` again when all three services are up. Do not proceed with an assessment while the application reports not ready.

## 8. Use the platform

The dashboard, New Scan, Scan Progress, Vulnerabilities, Risk Assessment, Remediation, Before vs After, Scan History, Reports, Guided Demonstration and Settings pages organize the local demonstration. The light theme is the default; dark/system modes and Presentation Mode are available.

The competition build permits only its built-in lab origin (`http://127.0.0.1:5001` or `http://localhost:5001`), subject to the configured approved inventory. The editable URL field is not permission to assess arbitrary sites. Use the same approved address consistently.

- **Quick**: discovery and passive analysis.
- **Standard**: discovery, passive analysis and active assessment, within the approved local lab only.

Follow the instructor's approved local demonstration workflow and use the Guided Demonstration page. Do not attempt to expand the scope, disable the readiness safeguards or test external systems. Do not switch lab mode while an assessment is running. Compare only completed assessments of the same application, target, profile and enabled stages. Preserve original findings and use actual recorded results; automated alerts require human validation.

In **Reports**, select the relevant completed assessment and export HTML or JSON. For PDF, open the HTML report in your browser and choose Print > Save as PDF. Native PDF export is not part of this release. A lower alert count does not prove that an application is fully secure.

## 9. Switch lab modes and shut down

The Security Lab has a corrected state and an intentionally vulnerable training state. Both are strictly local. Use the vulnerable mode only as part of the instructor's approved isolated demonstration. Verify the badge after each switch.

If using automated startup, use the documented mode-switch command in the project root when no assessment is running:

```powershell
.\scripts\switch-lab.ps1 -LabMode corrected
```

For the instructor-led training baseline, the same command accepts `-LabMode vulnerable`. The switch should restart only the tracked lab process. Preserve the assessment database. If starting the automated stack in the requested training mode, `start-demo.ps1` accepts the same `-LabMode` values.

If using manual startup, stop only the lab terminal with Ctrl+C and restart `target_app.py` with the desired supported `--lab-mode` value. Leave the other two services running. Confirm the selected lab state in the browser and on the health check.

### Stop the system

For automated startup:

```powershell
.\scripts\stop-demo.ps1
```

This is intended to stop only tracked project-owned processes. A manually launched ZAP instance is intentionally left running; close ZAP through its desktop interface when you are finished. For manual startup, press Ctrl+C in the Flask terminals and close ZAP normally. Never kill all Python or Java processes, delete runtime data or remove the database merely to stop the project.

## 10. Troubleshooting

| Symptom | What to check |
| --- | --- |
| Python or Java not recognized | Reopen PowerShell after installation. Verify `python --version` and `java -version`. Repair PATH using the official installer. |
| PowerShell script blocked | Inspect the scripts and confirm they are trusted. Follow your organization's policy. If permitted, set execution policy for the current process only; see below. |
| Dependencies missing | Run setup again in the actual project root with Internet access. Do not copy a virtual environment from another machine. |
| `zap.bat` not found | Use `Test-Path` on the actual extracted script. Set `ZAP_INSTALL_DIR` to its parent directory. Do not confuse ZAP home with installation. |
| ZAP offline | Start ZAP manually. Check loopback listener 8080 and `Test-NetConnection`. |
| ZAP reachable, authentication unverified | Require the key for safe operations and enable permission-error reporting only for the isolated local environment. Save the settings and rerun the independent diagnostic. |
| Authentication rejected / key missing | Ensure the key in `.env` matches the current ZAP API key. Do not disable authentication; restart the app after configuration changes. |
| Independent diagnostic ready, app not ready | Confirm the distributed release includes the corrected configuration initialization and readiness parser. Restart CyberFortress and test connection. Contact the project owner if the mismatch remains. Do not bypass the readiness gate. |
| Port 5000/5001/8080 occupied | Check whether the expected service is already running. Inspect listening processes; never terminate unrelated processes. |
| Site or lab not responding | Check the relevant terminal or launcher output, verify health checks and ensure the selected mode is actually running. |
| Cannot sign in | Check the configured username/password or password hash. Restart after editing `.env`. Do not use the API key as a password. |
| Assessment failed | Review its saved error and local logs; confirm readiness, actual lab mode and approved target. Keep the failed record and consult the project owner before retrying. |
| Report or comparison unavailable | Select completed assessments; confirm that the chosen records have comparable settings and actual data. |

### Safe process-only PowerShell policy adjustment

If a trusted downloaded script is blocked and your organization's policy permits it, inspect the scripts first. For the current PowerShell window only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

If a trusted file still carries an Internet-origin mark, review that file and unblock only the specific verified file if allowed by your organization's policy. Do not change machine-wide policy or disable antivirus. Alternatively, the manual Python commands above can be run without activating the virtual environment by using its Python executable directly.

### Useful read-only checks

```powershell
Test-NetConnection 127.0.0.1 -Port 8080
Test-NetConnection 127.0.0.1 -Port 5001
Test-NetConnection 127.0.0.1 -Port 5000
.\scripts\check-health.ps1
```

When asking for help, include the failing command and sanitized error output, never `.env` or secret values.

## 11. Quick start for returning users

After installation and configuration, open PowerShell in the project root. Launch ZAP manually if needed, then:

```powershell
.\scripts\start-demo.ps1 -LabMode corrected
.\scripts\check-health.ps1
```

Open <http://127.0.0.1:5000> and sign in. Check the lab at <http://127.0.0.1:5001>. When finished, use `stop-demo.ps1` for the tracked services or stop the manually launched terminals individually.

## 12. Privacy, limitations and acknowledgements

- Never commit `.env`, API keys, passwords, private logs, backups containing secrets, `.venv`, local databases, process tracking records, private assessment evidence or generated private reports. Use `.env.example` with placeholders for distribution.
- The competition edition is a local single-user educational prototype, not a production cloud service or a security certification. The development server and intentionally vulnerable lab are not meant for public hosting.
- Automated findings are observations that need review. Do not fabricate results or treat a completed scan as proof of security.
- CyberFortress builds on CarlScan and uses ZAP, Flask and their associated open-source components. Preserve original contribution acknowledgements and all applicable upstream license notices when distributing the repository. This README does not establish or change licensing terms.
- Additional project documentation, where supplied: `docs/DEMO_GUIDE.md`, `docs/TEAM_GUIDE.md`, `docs/LAB_MODES.md`, `docs/TROUBLESHOOTING.md`.

**CyberFortress | Securing the Digital Future**
