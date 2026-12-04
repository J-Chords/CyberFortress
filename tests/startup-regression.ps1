[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'scripts\common.ps1')

function Assert-Equal($Actual, $Expected) {
    if ($Actual -ne $Expected) { throw "Expected '$Expected', got '$Actual'." }
}

function Assert-Throws([scriptblock]$Action, [string]$Message) {
    try { & $Action }
    catch {
        if ($_.Exception.Message -like $Message) { return }
        throw
    }
    throw "Expected an error matching '$Message'."
}

foreach ($name in 'start-lab', 'start-demo', 'switch-lab') {
    $parameters = (Get-Command (Join-Path $repo "scripts\$name.ps1")).Parameters
    Assert-Equal ($parameters['LabMode'].Aliases -contains 'Mode') $true
    $modeValidation = $parameters['LabMode'].Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] }
    Assert-Equal ($modeValidation.ValidValues -join ',') 'vulnerable,corrected'
}

& {
    function Get-CfSetting($Name, $Default) {
        switch ($Name) {
            ZAP_HOST { '127.0.0.1' }
            ZAP_PORT { '8080' }
            ZAP_API_KEY { 'test-secret-do-not-use' }
            default { $Default }
        }
    }
    function Get-CfListeners($Port) { @{ LocalAddress = '127.0.0.1' } }
    function Get-CfLoopbackJson($Uri, $Key) {
        if ($Key) { @{ version = '2.17.1' } }
        else { @{ code = 'bad_api_key' } }
    }
    function Find-CfZapScript { throw 'Startup must probe and reuse the existing listener before looking for the executable.' }
    Assert-Equal ((Get-CfZapHealth).State) 'ready'
    Start-CfZap

    function Get-CfLoopbackJson($Uri, $Key) { @{ version = '2.17.1' } }
    Assert-Equal ((Get-CfZapHealth).State) 'auth-not-verified'
    Start-CfZap

    function Get-CfLoopbackJson($Uri, $Key) {
        if ($Key) { @{ version = '2.17.1' } }
        else { throw 'An unclassified connection failure' }
    }
    Assert-Equal ((Get-CfZapHealth).State) 'auth-not-verified'

    function Get-CfLoopbackJson($Uri, $Key) { @{ code = 'bad_api_key' } }
    Assert-Equal ((Get-CfZapHealth).State) 'authentication'
    Assert-Throws { Start-CfZap } 'ZAP API authentication*'

    function Get-CfListeners($Port) { }
    function Find-CfZapScript { }
    Assert-Equal ((Get-CfZapHealth).State) 'offline'
    Assert-Throws { Start-CfZap } 'ZAP startup script not found*'
}
Write-Host 'Startup regressions passed: parameters, reuse, anonymous probe, authentication rejection, and missing installation.'
