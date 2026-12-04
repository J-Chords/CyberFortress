[CmdletBinding()]
param(
    [Alias('Mode')][ValidateSet('vulnerable','corrected')][string]$LabMode = 'vulnerable',
    [switch]$SkipZap
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Invoke-CfLifecycle {
    Assert-CfPython
    if (-not (Test-CfAccount)) { throw 'Configure the demonstration username and password or password hash in .env.' }
    $lab = Get-CfHealth lab
    $app = Get-CfHealth app
    if ($app.State -eq 'conflict') { throw 'Port 5000 is occupied by an unverified app. Close an older CyberFortress instance in its own terminal.' }
    if ($lab.State -eq 'conflict') { throw 'Port 5001 is occupied by an unverified service.' }
    if ($lab.State -eq 'ready' -and $lab.Mode -ne $LabMode) {
        throw "The lab is running in $($lab.Mode) mode. Run scripts\switch-lab.ps1 -LabMode $LabMode."
    }
    if ($SkipZap) {
        $zap = Get-CfZapHealth
        Write-Host (Get-CfZapMessage $zap)
    } else {
        Start-CfZap
        $zap = Get-CfZapHealth
    }
    Start-CfFlask lab ($LabMode.ToLowerInvariant())
    Start-CfFlask app
    Write-Host 'CyberFortress: http://127.0.0.1:5000'
    Write-Host "Security Lab ($LabMode): http://127.0.0.1:5001"
    Write-Host "ZAP: http://127.0.0.1:$(Get-CfZapPort)"
    if ($zap.State -eq 'ready') { Write-Host 'Complete demonstration environment is ready.' -ForegroundColor Green }
    else { Write-Warning 'App and lab are ready. Complete demo readiness requires authenticated ZAP.' }
}
