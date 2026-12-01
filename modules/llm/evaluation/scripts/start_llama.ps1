[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'paths.ps1')
$server = $LlamaServerPath
$model = $ModelPath
$keyFile = $ApiKeyPath

foreach ($required in @($server, $model, $keyFile)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required file is missing: $required"
    }
}
if (Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue) {
    throw "Port 8080 is already in use. Refusing to start another server."
}

# Validate the trusted runtime at launch time. Do not silently pass a cache flag to
# an older llama.cpp build because unknown-option behavior differs by release.
$serverHelp = (& $server --help 2>&1 | Out-String)
if ($serverHelp -notmatch "(?m)(?:^|\s)-cram(?:\s|,|$)") {
    throw "This llama.cpp build does not advertise -cram; refusing an unbounded prompt cache."
}
if ($serverHelp -notmatch "(?m)--reasoning\s+\[on\|off\|auto\]") {
    throw "This llama.cpp build does not advertise --reasoning off."
}

Write-Host "Starting the static-analysis model on http://127.0.0.1:8080"
Write-Host "The Web UI is disabled. Press Ctrl+C to stop."
& $server `
    --model $model `
    --chat-template chatml `
    --host 127.0.0.1 `
    --port 8080 `
    --ctx-size 16384 `
    --temp 0 `
    --seed 42 `
    --parallel 1 `
    -cram 2048 `
    --reasoning off `
    --n-gpu-layers 99 `
    --api-key-file $keyFile `
    --cors-origins localhost `
    --no-webui
