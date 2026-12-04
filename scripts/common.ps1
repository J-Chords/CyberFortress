$CfRoot = Split-Path -Parent $PSScriptRoot
$CfRuntime = Join-Path $CfRoot 'runtime'
$CfPython = Join-Path $CfRoot '.venv\Scripts\python.exe'
$CfPorts = @{ app = 5000; lab = 5001 }

function Read-CfEnv([string]$Path) {
    $values = @{}
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
            if ($line -cnotmatch '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$') { continue }
            $key = $Matches[1]
            $value = $Matches[2].Trim()
            if ($value.Length -ge 2 -and $value[0] -eq $value[$value.Length - 1] -and $value[0] -in "'", '"') {
                $value = $value.Substring(1, $value.Length - 2)
            }
            if (-not $values.ContainsKey($key)) { $values[$key] = $value }
        }
    }
    return $values
}

$CfEnv = Read-CfEnv (Join-Path $CfRoot '.env')

function Get-CfSetting([string]$Name, [string]$Default = '') {
    $value = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if ($null -ne $value) { return $value }
    if ($CfEnv.ContainsKey($Name)) { return $CfEnv[$Name] }
    return $Default
}

function Test-CfConfigured([string]$Value) {
    return -not [string]::IsNullOrWhiteSpace($Value) -and $Value -notlike 'replace-with-*'
}

function Get-CfWorkspaceId {
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($CfRoot.ToLowerInvariant())
        return [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $hash.Dispose() }
}

function Get-CfSystemPython {
    foreach ($name in 'py.exe', 'python.exe') {
        $command = Get-Command $name -ErrorAction SilentlyContinue
        if ($command) { return $command.Source }
    }
}

function Test-CfDependencies {
    if (-not (Test-Path -LiteralPath $CfPython -PathType Leaf)) { return $false }
    & $CfPython -c 'import flask, requests, zapv2' *> $null
    return $LASTEXITCODE -eq 0
}

function Assert-CfPython {
    if (-not (Test-Path -LiteralPath $CfPython -PathType Leaf)) {
        throw 'Project virtual environment unavailable. Install Python and run scripts\setup.ps1.'
    }
    if (-not (Test-CfDependencies)) { throw 'Python dependencies unavailable. Run scripts\setup.ps1 again.' }
}

function Test-CfAccount {
    $username = Get-CfSetting CYBERFORTRESS_USERNAME (Get-CfSetting CARLSCAN_USERNAME 'demo')
    $password = Get-CfSetting CYBERFORTRESS_PASSWORD (Get-CfSetting CARLSCAN_PASSWORD)
    $passwordHash = Get-CfSetting CYBERFORTRESS_PASSWORD_HASH
    return (Test-CfConfigured $username) -and ((Test-CfConfigured $password) -or (Test-CfConfigured $passwordHash))
}

function Get-CfListeners([int]$Port) {
    Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
}

function Get-CfLoopbackJson([string]$Uri, [string]$Key = '') {
    $request = [Net.HttpWebRequest]::Create($Uri)
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 1800
    $request.ReadWriteTimeout = 1800
    if ($Key) { $request.Headers['X-ZAP-API-Key'] = $Key }
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { return }
        $reader = New-Object IO.StreamReader($response.GetResponseStream())
        try { $reader.ReadToEnd() | ConvertFrom-Json -ErrorAction Stop }
        finally { $reader.Dispose() }
    } finally { $response.Dispose() }
}

function Get-CfHealth([string]$Service) {
    $port = $CfPorts[$Service]
    $listeners = @(Get-CfListeners $port)
    if (-not $listeners.Count) { return @{ State = 'offline' } }
    if (@($listeners | Where-Object { $_.LocalAddress -ne '127.0.0.1' }).Count) {
        return @{ State = 'conflict' }
    }
    try {
        $reply = Get-CfLoopbackJson "http://127.0.0.1:$port/healthz"
        if ($reply.service -eq $Service -and $reply.workspace -eq (Get-CfWorkspaceId)) {
            return @{ State = 'ready'; Mode = $reply.mode; Busy = $reply.assessment_running }
        }
    } catch { }
    return @{ State = 'conflict' }
}

function Get-CfZapPort {
    $port = 0
    $hostName = Get-CfSetting ZAP_HOST '127.0.0.1'
    if ($hostName -notin '127.0.0.1', 'localhost') { throw 'ZAP_HOST must be 127.0.0.1 or localhost.' }
    if (-not [int]::TryParse((Get-CfSetting ZAP_PORT '8080'), [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
        throw 'ZAP_PORT must be a port number from 1 to 65535.'
    }
    return $port
}

function Get-CfZapHealth {
    $port = Get-CfZapPort
    $key = [string](Get-CfSetting ZAP_API_KEY)
    if (-not (Test-CfConfigured $key.Trim())) { return @{ State = 'missing-key' } }
    if ($key -cne $key.Trim() -or $key -match '[^\x20-\x7e]') {
        return @{ State = 'invalid-key-format' }
    }
    $listeners = @(Get-CfListeners $port)
    if (-not $listeners.Count) { return @{ State = 'offline' } }
    if (@($listeners | Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' }).Count) {
        return @{ State = 'non-loopback' }
    }
    $uri = "http://127.0.0.1:$port/JSON/core/view/version/"
    try {
        $reply = Get-CfLoopbackJson $uri $key
        if ($reply.version -match '^\d+\.\d+([.\w-]*)$') {
            $denied = $false
            try {
                $anonymous = Get-CfLoopbackJson $uri
                $denied = $anonymous.code -in 'bad_api_key', 'missing_api_key'
            } catch [Net.WebException] {
                $response = $_.Exception.Response
                if ($response) {
                    $denied = [int]$response.StatusCode -in 401, 403
                    $response.Dispose()
                }
            } catch { }
            if (-not $denied) { return @{ State = 'auth-not-verified'; Version = $reply.version } }
            return @{ State = 'ready'; Version = $reply.version }
        }
        if ($reply.code -eq 'bad_api_key' -or $reply.code -eq 'missing_api_key') {
            return @{ State = 'authentication' }
        }
    } catch [Net.WebException] {
        $response = $_.Exception.Response
        $status = if ($response) { [int]$response.StatusCode } else { 0 }
        if ($response) { $response.Dispose() }
        if ($status -in 401, 403) { return @{ State = 'authentication' } }
        if ($_.Exception.Status -eq 'Timeout') { return @{ State = 'timeout' } }
        if ($_.Exception.Status -in 'ReceiveFailure', 'ConnectionClosed', 'KeepAliveFailure') {
            return @{ State = 'connection-closed' }
        }
    } catch { }
    return @{ State = 'conflict' }
}

function Get-CfZapMessage($Health) {
    switch ($Health.State) {
        'ready' { "Authenticated ZAP API $($Health.Version) is reachable." }
        'missing-key' { 'Set ZAP_API_KEY in .env to the key configured in ZAP.' }
        'invalid-key-format' { 'Check the API key for leading or trailing whitespace or unsupported characters.' }
        'offline' { 'ZAP is offline. Its configured port is not listening.' }
        'authentication' { 'ZAP API authentication or address access failed. Check the key and localhost permissions.' }
        'auth-not-verified' { "ZAP $($Health.Version) is reachable. The anonymous version request did not return a verifiable authentication rejection." }
        'connection-closed' { 'The listener closed the API connection. Check the ZAP API key and allowed addresses, or verify the port owner.' }
        'non-loopback' { 'The configured port has a non-loopback listener. Restrict the ZAP listener to localhost.' }
        'timeout' { 'The configured port is occupied and the ZAP API probe timed out.' }
        default { 'The configured port is occupied by an unrecognized or unavailable ZAP API.' }
    }
}

function Find-CfZapScript {
    $configured = Get-CfSetting ZAP_INSTALL_DIR
    if ($configured) {
        if (-not [IO.Path]::IsPathRooted($configured)) { $configured = Join-Path $CfRoot $configured }
        if (-not (Test-Path -LiteralPath $configured -PathType Container)) { return }
        $direct = Join-Path $configured 'zap.bat'
        if (Test-Path -LiteralPath $direct -PathType Leaf) { return (Get-Item -LiteralPath $direct).FullName }
        $scripts = @(Get-ChildItem -LiteralPath $configured -Recurse -File -Filter 'zap.bat' -ErrorAction SilentlyContinue)
        if ($scripts.Count -eq 1) { return $scripts[0].FullName }
        return
    }
    $paths = @('C:\ZAP\zap.bat')
    foreach ($base in $env:ProgramFiles, ${env:ProgramFiles(x86)}) {
        if ($base) {
            $paths += Join-Path $base 'ZAP\Zed Attack Proxy\zap.bat'
            $paths += Join-Path $base 'OWASP\Zed Attack Proxy\zap.bat'
        }
    }
    $paths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}

function Invoke-CfLifecycle([scriptblock]$Action) {
    $mutex = [Threading.Mutex]::new($false, ('Local\CyberFortress-' + (Get-CfWorkspaceId)))
    $acquired = $false
    try {
        try { $acquired = $mutex.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (-not $acquired) { throw 'Another CyberFortress startup or shutdown command is running.' }
        & $Action
    } finally {
        if ($acquired) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Get-CfProcessIdentity([int]$ProcessId) {
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($process -and $process.Path) {
        return @{ Id = $process.Id; Started = $process.StartTime.ToUniversalTime().Ticks.ToString(); Path = $process.Path }
    }
}

function Test-CfDescendant([int]$ProcessId, [int]$LauncherId) {
    while ($ProcessId -gt 0) {
        if ($ProcessId -eq $LauncherId) { return $true }
        $processInfo = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
        if (-not $processInfo -or $processInfo.ParentProcessId -eq $ProcessId) { return $false }
        $ProcessId = [int]$processInfo.ParentProcessId
    }
    return $false
}

function Save-CfServiceOwner([string]$Service, [int]$Port, $Launcher) {
    $ownerIds = @(Get-CfListeners $Port | Select-Object -ExpandProperty OwningProcess -Unique)
    if ($ownerIds.Count -ne 1 -or -not (Test-CfDescendant $ownerIds[0] $Launcher.Id)) {
        throw "Port $Port is owned by a process outside this launch. It will not be tracked."
    }
    $identity = Get-CfProcessIdentity $ownerIds[0]
    if (-not $identity) { throw "Unable to verify the owner of port $Port." }
    $identity.Service = $Service
    $identity.Workspace = Get-CfWorkspaceId
    $identity | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $CfRuntime "$Service.process.json") -Encoding UTF8
}

function Get-CfTrackedProcess([string]$Service) {
    $path = Join-Path $CfRuntime "$Service.process.json"
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    $record = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $current = Get-CfProcessIdentity $record.Id
    if (-not $current -or $record.Service -ne $Service -or $record.Workspace -ne (Get-CfWorkspaceId) -or
        $current.Path -ne $record.Path -or $current.Started -ne $record.Started) {
        Remove-Item -LiteralPath $path
        Write-Warning "Discarded a stale $Service process record."
        return
    }
    $process = Get-Process -Id $record.Id
    if ($process.StartTime.ToUniversalTime().Ticks.ToString() -eq $record.Started) { return $process }
}

function Stop-CfTrackedService([string]$Service) {
    $process = Get-CfTrackedProcess $Service
    if (-not $process) { return $false }
    $process.Kill()
    if (-not $process.WaitForExit(5000)) { throw "The tracked $Service process did not stop within five seconds." }
    Remove-Item -LiteralPath (Join-Path $CfRuntime "$Service.process.json")
    Write-Host "Stopped tracked $Service process."
    return $true
}

function Start-CfFlask([string]$Service, [string]$LabMode = '') {
    $health = Get-CfHealth $Service
    $port = $CfPorts[$Service]
    if ($health.State -eq 'ready') {
        if ($Service -eq 'lab' -and $health.Mode -ne $LabMode) {
            throw "The Security Lab is already running in $($health.Mode) mode. Use scripts\switch-lab.ps1."
        }
        Write-Host "Reusing $Service at http://127.0.0.1:$port"
        return
    }
    if ($health.State -ne 'offline') { throw "Port $port is occupied. Verify its owner before starting $Service." }
    $arguments = if ($Service -eq 'lab') { @('target_app.py', '--lab-mode', $LabMode) } else { @('app.py') }
    New-Item -ItemType Directory -Path $CfRuntime -Force | Out-Null
    $launcher = Start-Process -FilePath $CfPython -ArgumentList $arguments -WorkingDirectory $CfRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $CfRuntime "$Service.stdout.log") -RedirectStandardError (Join-Path $CfRuntime "$Service.stderr.log")
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.Elapsed.TotalSeconds -lt 20) {
        $health = Get-CfHealth $Service
        if ($health.State -eq 'ready') {
            Save-CfServiceOwner $Service $port $launcher
            if ($Service -eq 'lab' -and $health.Mode -ne $LabMode) { throw 'The lab reported an unexpected mode.' }
            Write-Host "Ready: $Service at http://127.0.0.1:$port"
            return
        }
        if ($launcher.HasExited) { break }
        Start-Sleep -Milliseconds 350
    }
    if (-not $launcher.HasExited -and @(Get-CfListeners $port).Count) {
        Save-CfServiceOwner $Service $port $launcher
        Stop-CfTrackedService $Service | Out-Null
    }
    throw "$Service did not become ready. Check runtime\$Service.stderr.log and the owner of port $port."
}

function Start-CfZap {
    $health = Get-CfZapHealth
    if ($health.State -eq 'ready') {
        Write-Host "Reusing ZAP. $(Get-CfZapMessage $health)"
        return
    }
    if ($health.State -eq 'auth-not-verified') {
        Write-Warning "Reusing the existing ZAP listener. $(Get-CfZapMessage $health)"
        return
    }
    if ($health.State -ne 'offline') { throw (Get-CfZapMessage $health) }
    $script = Find-CfZapScript
    if (-not $script) {
        throw 'ZAP startup script not found. Set ZAP_INSTALL_DIR to the extracted folder containing zap.bat.'
    }
    if (-not (Get-Command java.exe -ErrorAction SilentlyContinue)) { throw 'Java is unavailable. Install Java 17 or later.' }
    $port = Get-CfZapPort
    New-Item -ItemType Directory -Path $CfRuntime -Force | Out-Null
    $launcher = Start-Process -FilePath $env:ComSpec -WorkingDirectory (Split-Path -Parent $script) -WindowStyle Hidden -PassThru `
        -ArgumentList "/d /c zap.bat -daemon -host 127.0.0.1 -port $port" `
        -RedirectStandardOutput (Join-Path $CfRuntime 'zap.stdout.log') -RedirectStandardError (Join-Path $CfRuntime 'zap.stderr.log')
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    $tracked = $false
    while ($deadline.Elapsed.TotalSeconds -lt 35) {
        if (-not $tracked -and @(Get-CfListeners $port).Count) {
            Save-CfServiceOwner 'zap' $port $launcher
            $tracked = $true
        }
        $health = Get-CfZapHealth
        if ($health.State -eq 'ready') {
            Write-Host (Get-CfZapMessage $health)
            return
        }
        if ($health.State -in 'authentication', 'auth-not-verified', 'non-loopback' -or $launcher.HasExited) { break }
        Start-Sleep -Milliseconds 500
    }
    if ($tracked) { Stop-CfTrackedService 'zap' | Out-Null }
    throw "ZAP did not become ready. $(Get-CfZapMessage $health) See runtime\zap.stderr.log."
}
