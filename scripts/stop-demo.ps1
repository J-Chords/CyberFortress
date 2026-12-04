[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Invoke-CfLifecycle {
    $failures = @()
    foreach ($service in 'app', 'lab', 'zap') {
        try {
            if (Stop-CfTrackedService $service) { continue }
            Write-Host "No verified $service process to stop."
        } catch {
            $failures += $service
            Write-Warning "Could not stop the tracked $service process."
        }
        $oldRecord = Join-Path $CfRuntime "$service.pid"
        if (Test-Path -LiteralPath $oldRecord -PathType Leaf) {
            $oldValue = 0
            if ([int]::TryParse((Get-Content -LiteralPath $oldRecord -Raw).Trim(), [ref]$oldValue) -and
                -not (Get-Process -Id $oldValue -ErrorAction SilentlyContinue)) {
                Remove-Item -LiteralPath $oldRecord
                Write-Host "Removed obsolete $service PID record."
            } else { Write-Warning "Legacy $service PID file has no process identity. Close that service in its own window." }
        }
    }
    if ($failures.Count) { throw "Shutdown could not verify or stop: $($failures -join ', ')." }
}
