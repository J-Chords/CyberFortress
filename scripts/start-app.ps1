[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Invoke-CfLifecycle {
    Assert-CfPython
    if (-not (Test-CfAccount)) { throw 'Configure the demonstration username and password or password hash in .env.' }
    Start-CfFlask app
}
