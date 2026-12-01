[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'paths.ps1')
$expectedPath = $LlamaServerPath
$listeners = @(Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue)
if ($listeners.Count -eq 0) {
    Write-Host "No llama-server listener is running on port 8080."
    exit 0
}
if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne "127.0.0.1") {
    throw "Unexpected listener configuration. Nothing was stopped."
}
$process = Get-Process -Id $listeners[0].OwningProcess -ErrorAction Stop
if ($process.Path -ne $expectedPath) {
    throw "Port 8080 belongs to another program. Nothing was stopped."
}
Stop-Process -Id $process.Id
Write-Host "Stopped llama-server process $($process.Id)."
