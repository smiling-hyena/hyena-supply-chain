[CmdletBinding()]
param(
    [string]$OutputPath
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'paths.ps1')
if (-not $OutputPath) {
    $OutputPath = Join-Path $DataRoot 'logs\environment.json'
}

function Find-CommandPath {
    param([Parameter(Mandatory)][string]$Name)
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $command) { return $null }
    return $command.Source
}

$os = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$cpu = Get-ItemProperty -LiteralPath "HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0" -ErrorAction SilentlyContinue
$drive = Get-PSDrive -Name C
$commands = [ordered]@{}
foreach ($name in @("git", "python", "py", "uv", "llama-server", "llama-cli", "nvidia-smi")) {
    $commands[$name] = Find-CommandPath -Name $name
}
$projectPython = $ProjectPython
$projectLlamaServer = $LlamaServerPath

$gpu = $null
if ($commands["nvidia-smi"]) {
    $gpu = & $commands["nvidia-smi"] --query-gpu=name,memory.total,driver_version --format=csv,noheader 2>&1
}

$listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -eq 8080 } |
    Select-Object LocalAddress, LocalPort, OwningProcess

$report = [ordered]@{
    checked_at_utc = [DateTime]::UtcNow.ToString("o")
    read_only_check = $true
    os = [ordered]@{
        product_name = $os.ProductName
        display_version = $os.DisplayVersion
        build = $os.CurrentBuildNumber
        architecture = if ([Environment]::Is64BitOperatingSystem) { "64-bit" } else { "32-bit" }
    }
    powershell = $PSVersionTable.PSVersion.ToString()
    cpu = if ($cpu) { $cpu.ProcessorNameString.Trim() } else { $null }
    c_drive_free_gib = [Math]::Round($drive.Free / 1GB, 2)
    commands = $commands
    project_python = if (Test-Path -LiteralPath $projectPython) { $projectPython } else { $null }
    project_llama_server = if (Test-Path -LiteralPath $projectLlamaServer) { $projectLlamaServer } else { $null }
    gpu = $gpu
    port_8080_listeners = @($listeners)
    notes = @(
        "This script does not change Defender, firewall, SmartScreen, or system configuration.",
        "A null value means the item could not be detected without additional permissions."
    )
}

$parent = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent | Out-Null
}
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding utf8NoBOM
$report | ConvertTo-Json -Depth 6
