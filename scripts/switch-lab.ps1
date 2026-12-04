[CmdletBinding()]
param([Parameter(Mandatory)][Alias('Mode')][ValidateSet('vulnerable','corrected')][string]$LabMode)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Invoke-CfLifecycle {
    Assert-CfPython
    $lab = Get-CfHealth lab
    if ($lab.State -eq 'ready' -and $lab.Mode -eq $LabMode) {
        Write-Host "Security Lab is already running in $LabMode mode."
        return
    }
    if ($lab.State -eq 'conflict') { throw 'Port 5001 is occupied by an unverified service.' }
    New-Item -ItemType Directory -Path $CfRuntime -Force | Out-Null
    $switchPath = Join-Path $CfRuntime 'lab-switch.lock'
    $switchLock = [IO.File]::Open($switchPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $app = Get-CfHealth app
        if ($app.State -eq 'conflict') { throw 'Cannot confirm that the running app is idle. Start the current CyberFortress version first.' }
        if ($app.Busy) { throw 'An assessment is running. Wait for it to finish before switching modes.' }
        if ($lab.State -eq 'ready' -and -not (Stop-CfTrackedService lab)) {
            throw 'The lab was started outside these scripts. Close it in its own terminal before switching.'
        }
        Start-CfFlask lab ($LabMode.ToLowerInvariant())
        Write-Host "Security Lab is running in $LabMode mode. http://127.0.0.1:5001"
    } finally {
        $switchLock.Dispose()
        Remove-Item -LiteralPath $switchPath
    }
}
