[CmdletBinding()]
param([switch]$Dev)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
if (-not (Test-Path -LiteralPath $CfPython -PathType Leaf)) {
    $python = Get-CfSystemPython
    if (-not $python) { throw 'Python unavailable. Install Python 3 and reopen PowerShell.' }
    & $python -m venv (Join-Path $CfRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed. Check your Python installation.' }
}
$requirements = if ($Dev) { 'requirements-dev.txt' } else { 'requirements.txt' }
& $CfPython -m pip install -r (Join-Path $CfRoot $requirements)
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed. Review the pip error and rerun setup.' }
$envPath = Join-Path $CfRoot '.env'
if (-not (Test-Path -LiteralPath $envPath)) {
    Copy-Item -LiteralPath (Join-Path $CfRoot '.env.example') -Destination $envPath
    Write-Host 'Created .env. Configure a demonstration password and the ZAP API key before startup.'
}
New-Item -ItemType Directory -Force -Path $CfRuntime | Out-Null
Write-Host 'Setup complete. Run scripts\check-health.ps1 next.' -ForegroundColor Green
