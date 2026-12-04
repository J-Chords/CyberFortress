[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Write-Host 'CyberFortress local health check (no assessment will run)'
$python = Get-CfSystemPython
if ($python) {
    & $python --version 2>$null
    if ($LASTEXITCODE -ne 0) { $python = $null }
}
if (-not $python) { Write-Warning '[MISSING] Python is unavailable on PATH.' }
$dependencies = Test-CfDependencies
if (-not (Test-Path -LiteralPath $CfPython -PathType Leaf)) { Write-Warning '[MISSING] Virtual environment. Run scripts\setup.ps1.' }
elseif (-not $dependencies) { Write-Warning '[MISSING] Python dependencies. Rerun scripts\setup.ps1.' }
else { Write-Host '[OK] Python virtual environment and dependencies.' }
$account = Test-CfAccount
if (-not $account) { Write-Warning '[MISSING] Demonstration account configuration in .env.' }
$java = Get-Command java.exe -ErrorAction SilentlyContinue
if ($java) { & $java.Source --version 2>$null | Select-Object -First 1 }
else { Write-Warning '[MISSING] Java 17 or a supported later version.' }
try {
    $zap = Get-CfZapHealth
    if ($zap.State -eq 'ready') { Write-Host "[OK] $(Get-CfZapMessage $zap)" }
    else {
        Write-Warning (Get-CfZapMessage $zap)
        if ($zap.State -ne 'auth-not-verified' -and -not (Find-CfZapScript)) {
            Write-Warning '[MISSING] ZAP installation path or zap.bat. Check ZAP_INSTALL_DIR.'
        }
    }
} catch {
    $zap = @{ State = 'configuration-error' }
    Write-Warning 'Check ZAP_HOST and ZAP_PORT in .env.'
}
$lab = Get-CfHealth lab
$app = Get-CfHealth app
foreach ($service in 'app', 'lab') {
    $health = if ($service -eq 'app') { $app } else { $lab }
    $name = if ($service -eq 'app') { 'CyberFortress' } else { 'Security Lab' }
    switch ($health.State) {
        'ready' {
            if ($service -eq 'lab') { Write-Host "[OK] Security Lab is running in $($health.Mode) mode." }
            else { Write-Host '[OK] CyberFortress is running.' }
        }
        'conflict' { Write-Warning "[CONFLICT] Port $($CfPorts[$service]) is occupied by a service this workspace cannot verify." }
        'offline' { Write-Warning "[OFFLINE] $name is not running." }
    }
}
if ($dependencies -and $account -and $zap.State -eq 'ready' -and $lab.State -eq 'ready' -and $app.State -eq 'ready') {
    Write-Host '[READY] Complete demonstration environment.' -ForegroundColor Green
} else { Write-Warning '[NOT READY] Resolve the messages above.' }
