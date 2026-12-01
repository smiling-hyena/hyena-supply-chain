[CmdletBinding()]
param(
    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'paths.ps1')
$python = $ProjectPython
$client = Join-Path $PSScriptRoot "local_chat.py"
$serverScript = Join-Path $PSScriptRoot "start_llama.ps1"
$stopScript = Join-Path $PSScriptRoot "stop_llama.ps1"
$apiKeyFile = $ApiKeyPath
$logDirectory = Join-Path $DataRoot "logs\chat-server"

foreach ($required in @($python, $client, $serverScript, $stopScript, $apiKeyFile)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required file is missing: $required"
    }
}

$startedServer = $false
$existing = @(Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue)
if ($existing.Count -gt 0) {
    if ($existing.Count -ne 1 -or $existing[0].LocalAddress -ne "127.0.0.1") {
        throw "Port 8080 has an unexpected listener. Chat was not started."
    }
    $process = Get-Process -Id $existing[0].OwningProcess -ErrorAction Stop
    if ($process.Path -ne $LlamaServerPath) {
        throw "Port 8080 belongs to another program. Chat was not started."
    }
} else {
    New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $stdout = Join-Path $logDirectory "server-$timestamp.out.log"
    $stderr = Join-Path $logDirectory "server-$timestamp.err.log"
    Start-Process -FilePath "powershell.exe" `
        -ArgumentList @("-NoProfile", "-File", $serverScript) `
        -WindowStyle Hidden `
        -RedirectStandardOutput $stdout `
        -RedirectStandardError $stderr | Out-Null
    $startedServer = $true
    $deadline = (Get-Date).AddSeconds(120)
    do {
        Start-Sleep -Milliseconds 500
        $existing = @(Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue)
    } until ($existing.Count -eq 1 -or (Get-Date) -ge $deadline)
    if ($existing.Count -ne 1 -or $existing[0].LocalAddress -ne "127.0.0.1") {
        throw "The local model server did not become ready. Check $stderr"
    }
}

$apiKey = (Get-Content -LiteralPath $apiKeyFile -Raw).Trim()
$headers = @{ Authorization = "Bearer $apiKey" }
$healthReady = $false
$healthDeadline = (Get-Date).AddSeconds(120)
do {
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:8080/health" -Headers $headers -TimeoutSec 5
        $healthReady = ($health.status -eq "ok")
    } catch {
        $healthReady = $false
    }
    if (-not $healthReady) {
        Start-Sleep -Milliseconds 500
    }
} until ($healthReady -or (Get-Date) -ge $healthDeadline)
if (-not $healthReady) {
    if ($startedServer) {
        & $stopScript
        $startedServer = $false
    }
    throw "The local model server did not finish loading within 120 seconds."
}

try {
    if ($SelfTest) {
        & $python -B $client --self-test
    } else {
        & $python -B $client
    }
    if ($LASTEXITCODE -ne 0) {
        throw "The local chat client exited with code $LASTEXITCODE"
    }
} finally {
    if ($startedServer) {
        & $stopScript
    }
}
