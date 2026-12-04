# CyberFortress Troubleshooting

Start with `.\scripts\check-health.ps1`. This command checks local services without initiating an assessment.

## Python, pip or dependencies are unavailable

Open a new PowerShell window and check `py --version` or `python --version`. Run `.\scripts\setup.ps1` from the project directory. If pip fails, resolve its reported setup or network error and rerun setup. Create a new environment on each computer.

## Java is unavailable

Install a supported Java 17+ runtime and reopen PowerShell. Check `java -version` and `Get-Command java.exe`. Check your user PATH if the executable remains unavailable.

## PowerShell blocks a script

For a trusted downloaded ZIP, review the source and use the archive’s **Properties → Unblock** option before extracting. If the machine allows it, run `Set-ExecutionPolicy -Scope Process RemoteSigned` in the current PowerShell window. Organisational policy may require approval from your administrator.

## ZAP installation or API check fails

- **The Windows installer fails or zap.bat is missing.** Use the official full Cross Platform ZIP. Set `ZAP_INSTALL_DIR` to the folder containing `zap.bat`. Relative paths start at the project root. If more than one ZAP is extracted beneath that path, specify the exact folder.
- **ZAP already running.** The scripts reuse an existing verified loopback listener before looking for the launcher. If you started ZAP manually, close it from its own window when needed.
- **Key rejected or anonymous version access.** Open **Tools → Options → API**. Check the localhost permissions, compare the local API key privately and clear **Do not require an API key for safe operations**. Keep the API key enabled. Update `.env` and restart CyberFortress if its config changed.
- **Port 8080, 5000 or 5001 is occupied.** Run `Get-NetTCPConnection -LocalPort 5000,5001,8080 -State Listen`. Confirm the owner using the process ID shown. Close only the known service in its own terminal. An older app without the current health endpoint may be reported as unverified.

## The app or lab does not start

Check `runtime\app.stderr.log` or `runtime\lab.stderr.log` and verify dependencies and ports. Keep these logs private. If the lab mode differs, run `.\scripts\switch-lab.ps1 -LabMode corrected` or use `vulnerable` as appropriate. The mode shown at `http://127.0.0.1:5001/api/status` is authoritative. The switch waits for an idle application and accepts only a lab launched by the project scripts. If an interrupted switch left `runtime\lab-switch.lock`, confirm that no lifecycle command is running before removing the file.

## Assessment, comparison or report output is unavailable

1. Check the assessment ID and error in **Scan Progress** or **Scan History**. Look up the ID in the application terminal or `runtime\app.stderr.log`. Check the lab mode badge and use **Settings → Check ZAP readiness** before preparing a retry.
2. Compare two distinct completed assessments of the same application, target and profile using the same stage settings. Select the baseline and retest explicitly and check their mode labels.
3. Open **Reports**, select the intended assessment and download the desired format again. Stored report files are under `runtime\reports`. Open the HTML export and use the browser print dialog for PDF.
