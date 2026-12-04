[CmdletBinding()]
param([Alias('Mode')][ValidateSet('vulnerable','corrected')][string]$LabMode = 'vulnerable')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Invoke-CfLifecycle {
    Assert-CfPython
    Start-CfFlask lab ($LabMode.ToLowerInvariant())
}
