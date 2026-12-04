@echo off
setlocal
cd /d "%~dp0"
echo 1. First-time setup
echo 2. Start demo in vulnerable mode
echo 3. Start demo in corrected mode
echo 4. Switch lab to corrected mode
echo 5. Switch lab to vulnerable mode
echo 6. Check health
echo 7. Stop tracked services
echo 8. Exit
choice /c 12345678 /m "Select an action"
if errorlevel 8 exit /b 0
if errorlevel 7 goto stop
if errorlevel 6 goto health
if errorlevel 5 goto switch_vulnerable
if errorlevel 4 goto switch_corrected
if errorlevel 3 goto corrected
if errorlevel 2 goto vulnerable
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\setup.ps1"
goto done
:vulnerable
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\start-demo.ps1" -LabMode vulnerable
goto done
:corrected
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\start-demo.ps1" -LabMode corrected
goto done
:switch_corrected
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\switch-lab.ps1" -LabMode corrected
goto done
:switch_vulnerable
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\switch-lab.ps1" -LabMode vulnerable
goto done
:health
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\check-health.ps1"
goto done
:stop
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\stop-demo.ps1"
:done
set "CF_RESULT=%ERRORLEVEL%"
pause
exit /b %CF_RESULT%
