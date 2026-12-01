[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Create", "NewKey", "Provision", "Unlock", "Lock", "Attest")]
    [string]$Action,

    [ValidatePattern("^[a-zA-Z0-9][a-zA-Z0-9-]*$")]
    [string]$VmName = "hyena-analysis-external-key",

    [ValidatePattern("^[a-zA-Z0-9][a-zA-Z0-9.-]*$")]
    [string]$BaseSource = "24.04",
    [string]$KeyPath,
    [string]$ManagementCidr,
    [string]$ManagementHost,
    [string]$AttestationPath
)

$ErrorActionPreference = "Stop"
$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$RemoteKey = "/run/hyena-quarantine.key"
$RemoteUpload = "/run/user/1000"

function Invoke-CheckedCommand {
    param([string]$Command, [string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Command exited with code $LASTEXITCODE"
    }
}

function Assert-ExternalKeyPath {
    param([string]$Path, [bool]$MustExist)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "-KeyPath is required for action $Action"
    }
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $repositoryPrefix = $RepositoryRoot.TrimEnd('\') + '\'
    if ($fullPath.StartsWith($repositoryPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "The volume key must be stored outside the Git repository"
    }
    if ($MustExist -and -not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "The external volume key does not exist"
    }
    return $fullPath
}

function Send-EphemeralKey {
    param([string]$ExternalKeyPath)
    Invoke-CheckedCommand "multipass" @("exec", $VmName, "--", "mkdir", "-p", $RemoteUpload)
    Invoke-CheckedCommand "multipass" @("transfer", $ExternalKeyPath, "${VmName}:${RemoteUpload}/hyena-quarantine.key")
    Invoke-CheckedCommand "multipass" @(
        "exec", $VmName, "--", "sudo", "install", "-m", "0600", "-o", "root", "-g", "root",
        "${RemoteUpload}/hyena-quarantine.key", $RemoteKey
    )
    Invoke-CheckedCommand "multipass" @(
        "exec", $VmName, "--", "rm", "-f", "${RemoteUpload}/hyena-quarantine.key"
    )
}

function Send-ControlScript {
    param([string]$LocalName)
    $localPath = Join-Path $PSScriptRoot $LocalName
    Invoke-CheckedCommand "multipass" @("transfer", $localPath, "${VmName}:${RemoteUpload}/$LocalName")
    return "${RemoteUpload}/$LocalName"
}

if ($Action -eq "NewKey") {
    $resolvedKeyPath = Assert-ExternalKeyPath -Path $KeyPath -MustExist $false
    if (Test-Path -LiteralPath $resolvedKeyPath) {
        throw "Refusing to overwrite an existing key"
    }
    if ($PSCmdlet.ShouldProcess($resolvedKeyPath, "Create a 512-bit external LUKS key")) {
        $parent = Split-Path -Parent $resolvedKeyPath
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            throw "The external key directory must already exist"
        }
        $key = [byte[]]::new(64)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($key)
        try {
            [System.IO.File]::WriteAllBytes($resolvedKeyPath, $key)
        }
        finally {
            [Array]::Clear($key, 0, $key.Length)
        }
        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Invoke-CheckedCommand "icacls" @(
            $resolvedKeyPath, "/inheritance:r", "/grant:r", "*$currentSid`:R", "*S-1-5-18:R"
        )
        Write-Output "External key created. Its contents were not displayed."
    }
    exit 0
}

if ($Action -eq "Create") {
    if ($PSCmdlet.ShouldProcess($VmName, "Launch a fresh package-free Ubuntu analysis VM")) {
        Invoke-CheckedCommand "multipass" @("launch", $BaseSource, "--name", $VmName)
        Invoke-CheckedCommand "multipass" @("stop", $VmName)
        Write-Output "Fresh analysis VM created and stopped."
    }
    exit 0
}

Invoke-CheckedCommand "multipass" @("info", $VmName)
if ($Action -in @("Provision", "Unlock")) {
    $resolvedKeyPath = Assert-ExternalKeyPath -Path $KeyPath -MustExist $true
}

switch ($Action) {
    "Provision" {
        if ([string]::IsNullOrWhiteSpace($ManagementCidr)) {
            throw "-ManagementCidr is required for provisioning"
        }
        if ([string]::IsNullOrWhiteSpace($ManagementHost)) {
            throw "-ManagementHost is required for provisioning"
        }
        if ($PSCmdlet.ShouldProcess($VmName, "Provision a locked synthetic-only analysis volume")) {
            Invoke-CheckedCommand "multipass" @("start", $VmName)
            Send-EphemeralKey -ExternalKeyPath $resolvedKeyPath
            $remoteScript = Send-ControlScript -LocalName "provision_analysis_vm.sh"
            try {
                Invoke-CheckedCommand "multipass" @(
                    "exec", $VmName, "--", "sudo", "env",
                    "HYENA_PROVISION_CONFIRM=PROVISION_SYNTHETIC_ANALYSIS_VM",
                    "bash", $remoteScript, $RemoteKey, $ManagementCidr, $ManagementHost
                )
            }
            finally {
                & multipass exec $VmName -- sudo rm -f $RemoteKey $remoteScript
                & multipass stop $VmName
            }
        }
    }
    "Unlock" {
        if ($PSCmdlet.ShouldProcess($VmName, "Unlock the quarantine using an ephemeral key")) {
            Invoke-CheckedCommand "multipass" @("start", $VmName)
            Send-EphemeralKey -ExternalKeyPath $resolvedKeyPath
            $remoteScript = Send-ControlScript -LocalName "analysis_volume.sh"
            try {
                Invoke-CheckedCommand "multipass" @(
                    "exec", $VmName, "--", "sudo", "bash", $remoteScript, "unlock", $RemoteKey
                )
            }
            finally {
                & multipass exec $VmName -- sudo rm -f $RemoteKey $remoteScript
            }
        }
    }
    "Lock" {
        if ($PSCmdlet.ShouldProcess($VmName, "Unmount and lock the quarantine")) {
            $remoteScript = Send-ControlScript -LocalName "analysis_volume.sh"
            try {
                Invoke-CheckedCommand "multipass" @(
                    "exec", $VmName, "--", "sudo", "bash", $remoteScript, "lock", $RemoteKey
                )
            }
            finally {
                & multipass exec $VmName -- sudo rm -f $RemoteKey $remoteScript
                & multipass stop $VmName
            }
        }
    }
    "Attest" {
        $remoteScript = Send-ControlScript -LocalName "analysis_vm_readiness.sh"
        try {
            $attestation = & multipass exec $VmName -- sudo bash $remoteScript
            if ($LASTEXITCODE -ne 0) {
                throw "VM readiness checks failed closed"
            }
        }
        finally {
            & multipass exec $VmName -- rm -f $remoteScript
        }
        if ([string]::IsNullOrWhiteSpace($AttestationPath)) {
            $AttestationPath = Join-Path $RepositoryRoot "data\attestations\analysis-vm-current.json"
        }
        $attestationDirectory = Split-Path -Parent $AttestationPath
        New-Item -ItemType Directory -Force -Path $attestationDirectory | Out-Null
        $attestation | Set-Content -LiteralPath $AttestationPath -Encoding utf8NoBOM
        Invoke-CheckedCommand "uv" @(
            "run", "python", (Join-Path $RepositoryRoot "scripts\analysis_vm_readiness.py"),
            $AttestationPath
        )
    }
}
