[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Stage", "Cleanup")]
    [string]$Action,

    [ValidatePattern("^[a-zA-Z0-9][a-zA-Z0-9-]*$")]
    [string]$SourceVm = "hyena-analysis-external-key",

    [ValidatePattern("^[a-zA-Z0-9][a-zA-Z0-9-]*$")]
    [string]$DastVm = "hyena-dast-gvisor",

    [ValidatePattern("^/var/lib/hyena/quarantine/data/[a-z0-9][a-z0-9/_-]*$")]
    [string]$SourceStoreRoot = "/var/lib/hyena/quarantine/data/artifacts",

    [Parameter(Mandatory = $true)]
    [ValidatePattern("^[0-9a-f]{64}$")]
    [string]$Sha256,

    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 104857600)]
    [long]$SizeBytes,

    [Parameter(Mandatory = $true)]
    [Guid]$AnalysisId
)

$ErrorActionPreference = "Stop"
$sourcePath = "$($SourceStoreRoot.TrimEnd('/'))/quarantine/$Sha256"
$destinationRoot = "/opt/hyena-v3/data/transfer-inbox"
$destinationDirectory = "$destinationRoot/$AnalysisId"
$destinationPath = "$destinationDirectory/$Sha256.artifact"
$uploadPath = "/home/ubuntu/$AnalysisId-$Sha256.transfer"

function Invoke-CheckedCommand {
    param([string]$Command, [string[]]$Arguments)
    $output = & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Command exited with code $LASTEXITCODE"
    }
    return $output
}

function Assert-RemoteIdentity {
    param([string]$VmName, [string]$Path)
    $resolvedPath = Invoke-CheckedCommand "multipass" @("exec", $VmName, "--", "sudo", "realpath", "-e", $Path)
    if ([string]$resolvedPath -cne $Path) {
        throw "Artifact path contains a link or unexpected target"
    }
    $actualMode = Invoke-CheckedCommand "multipass" @("exec", $VmName, "--", "sudo", "stat", "-c", "%a", $Path)
    if ([string]$actualMode -cne "400") {
        throw "Artifact is not read-only"
    }
    $actualSize = Invoke-CheckedCommand "multipass" @("exec", $VmName, "--", "sudo", "stat", "-c", "%s", $Path)
    $actualHashLine = Invoke-CheckedCommand "multipass" @("exec", $VmName, "--", "sudo", "sha256sum", $Path)
    $actualHash = ([string]$actualHashLine).Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries)[0]
    if ([long]$actualSize -ne $SizeBytes -or $actualHash -cne $Sha256) {
        throw "Artifact identity verification failed; content was not exposed"
    }
}

function Get-DastPrivateAddress {
    $infoLines = Invoke-CheckedCommand "multipass" @("info", $DastVm, "--format", "json")
    $info = ($infoLines -join "`n") | ConvertFrom-Json
    $addresses = @($info.info.$DastVm.ipv4)
    foreach ($candidate in $addresses) {
        $parsed = [System.Net.IPAddress]::Parse([string]$candidate)
        $bytes = $parsed.GetAddressBytes()
        $isPrivate =
            $bytes[0] -eq 10 -or
            ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
            ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
        if ($isPrivate -and $candidate -notlike "172.17.*") {
            return [string]$candidate
        }
    }
    throw "No private DAST management address is available"
}

function Get-DastHostKey {
    $hostKey = Invoke-CheckedCommand "multipass" @(
        "exec", $DastVm, "--", "sudo", "cat", "/etc/ssh/ssh_host_ed25519_key.pub"
    )
    $value = ([string]$hostKey).Trim()
    if ($value -notmatch "^ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?$") {
        throw "DAST SSH host key is invalid"
    }
    return $value
}

function Remove-EphemeralTransferAccess {
    param(
        [string]$TransferDirectory,
        [string]$KnownHostsPath,
        [string]$PrivateKeyPath,
        [string]$PublicKeyTag,
        [string]$DastAddress,
        [bool]$RemoveDestinationDirectory
    )
    # All paths and the tag are derived from a validated UUID and SHA-256.
    # Cleanup never prints artifact content and removes only this run's access.
    & multipass exec $SourceVm -- sudo ufw delete allow out to $DastAddress port 22 proto tcp 2>$null
    & multipass exec $SourceVm -- sudo rm -rf -- $TransferDirectory 2>$null
    & multipass exec $DastVm -- sudo sed -i "\|$PublicKeyTag`$|d" /home/ubuntu/.ssh/authorized_keys 2>$null
    & multipass exec $DastVm -- rm -f $uploadPath 2>$null
    if ($RemoveDestinationDirectory) {
        & multipass exec $DastVm -- sudo rm -rf -- $destinationDirectory 2>$null
    }
}

Invoke-CheckedCommand "multipass" @("info", $SourceVm) | Out-Null
Invoke-CheckedCommand "multipass" @("info", $DastVm) | Out-Null

if ($Action -eq "Stage") {
    if ($PSCmdlet.ShouldProcess("$SourceVm -> $DastVm", "Transfer one verified opaque artifact")) {
        Assert-RemoteIdentity -VmName $SourceVm -Path $sourcePath
        & multipass exec $DastVm -- test ! -e $destinationDirectory
        if ($LASTEXITCODE -ne 0) {
            throw "Refusing to reuse an existing DAST transfer directory"
        }
        & multipass exec $DastVm -- test ! -e $uploadPath
        if ($LASTEXITCODE -ne 0) {
            throw "Refusing to overwrite an existing transfer upload"
        }
        Invoke-CheckedCommand "multipass" @("exec", $DastVm, "--", "sudo", "install", "-d", "-m", "0700", "-o", "root", "-g", "root", $destinationDirectory) | Out-Null
        $transferDirectory = "/run/hyena-transfer-{0}" -f $AnalysisId.ToString()
        $privateKeyPath = "$transferDirectory/id_ed25519"
        $publicKeyPath = "$privateKeyPath.pub"
        $knownHostsPath = "$transferDirectory/known_hosts"
        $publicKeyTag = "hyena-transfer-{0}" -f $AnalysisId.ToString()
        $dastAddress = Get-DastPrivateAddress
        $staged = $false
        try {
            # Multipass cannot transfer instance-to-instance. Instead, the analysis VM opens
            # one short-lived SSH connection directly to the DAST VM. Artifact bytes never
            # enter the Windows filesystem or process output.
            Write-Verbose "Creating source-side ephemeral key directory"
            Invoke-CheckedCommand "multipass" @(
                "exec", $SourceVm, "--", "sudo", "install", "-d", "-m", "0700", "-o", "root", "-g", "root", $transferDirectory
            ) | Out-Null
            Write-Verbose "Generating source-side ephemeral SSH key"
            Invoke-CheckedCommand "multipass" @(
                "exec", $SourceVm, "--", "sudo", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", $publicKeyTag, "-f", $privateKeyPath
            ) | Out-Null
            $publicKey = ([string](Invoke-CheckedCommand "multipass" @(
                "exec", $SourceVm, "--", "sudo", "cat", $publicKeyPath
            ))).Trim()
            if ($publicKey -notmatch "^ssh-ed25519 [A-Za-z0-9+/=]+ $publicKeyTag$") {
                throw "Ephemeral transfer public key is invalid"
            }
            Write-Verbose "Reading the DAST SSH host key"
            $hostKey = Get-DastHostKey
            Write-Verbose "Authorizing the ephemeral key on DAST"
            Write-Verbose "Writing source-side pinned known-hosts entry"
            Invoke-CheckedCommand "multipass" @(
                "exec", $DastVm, "--", "sudo", "install", "-d", "-m", "0700", "-o", "ubuntu", "-g", "ubuntu", "/home/ubuntu/.ssh"
            ) | Out-Null
            Write-Verbose "Opening one exact source-to-DAST SSH rule"
            Invoke-CheckedCommand "multipass" @(
                "exec", $DastVm, "--", "sudo", "bash", "-lc", "printf '%s\n' '$publicKey' >> /home/ubuntu/.ssh/authorized_keys"
            ) | Out-Null
            Write-Verbose "Transferring opaque bytes directly between VMs"
            Invoke-CheckedCommand "multipass" @(
                "exec", $DastVm, "--", "sudo", "chown", "ubuntu:ubuntu", "/home/ubuntu/.ssh/authorized_keys"
            ) | Out-Null
            Invoke-CheckedCommand "multipass" @(
                "exec", $DastVm, "--", "sudo", "chmod", "0600", "/home/ubuntu/.ssh/authorized_keys"
            ) | Out-Null
            Invoke-CheckedCommand "multipass" @(
                "exec", $SourceVm, "--", "sudo", "bash", "-lc", "printf '$dastAddress $hostKey\n' > $knownHostsPath"
            ) | Out-Null
            Invoke-CheckedCommand "multipass" @(
                "exec", $SourceVm, "--", "sudo", "chmod", "0600", $knownHostsPath
            ) | Out-Null
            Invoke-CheckedCommand "multipass" @(
                "exec", $SourceVm, "--", "sudo", "ufw", "allow", "out", "to", $dastAddress, "port", "22", "proto", "tcp"
            ) | Out-Null
            Invoke-CheckedCommand "multipass" @(
                "exec", $SourceVm, "--", "sudo", "scp", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=$knownHostsPath", "-i", $privateKeyPath, $sourcePath, "ubuntu@${dastAddress}:$uploadPath"
            ) | Out-Null
            Write-Verbose "Publishing the verified DAST staging object"
            Invoke-CheckedCommand "multipass" @("exec", $DastVm, "--", "sudo", "install", "-m", "0400", "-o", "root", "-g", "root", $uploadPath, $destinationPath) | Out-Null
            Assert-RemoteIdentity -VmName $DastVm -Path $destinationPath
            $staged = $true
            Write-Output "Artifact staged with verified SHA-256 and size; content was not displayed."
        }
        finally {
            Remove-EphemeralTransferAccess -TransferDirectory $transferDirectory -KnownHostsPath $knownHostsPath -PrivateKeyPath $privateKeyPath -PublicKeyTag $publicKeyTag -DastAddress $dastAddress -RemoveDestinationDirectory (-not $staged)
        }
    }
    exit 0
}

if ($PSCmdlet.ShouldProcess("${DastVm}:$destinationDirectory", "Remove one validated DAST transfer directory")) {
    $resolved = Invoke-CheckedCommand "multipass" @("exec", $DastVm, "--", "sudo", "realpath", "-m", $destinationDirectory)
    if ([string]$resolved -cne $destinationDirectory -or -not $destinationDirectory.StartsWith("$destinationRoot/")) {
        throw "Refusing to clean an unexpected remote path"
    }
    Invoke-CheckedCommand "multipass" @("exec", $DastVm, "--", "sudo", "rm", "-rf", "--", $destinationDirectory) | Out-Null
    Write-Output "Validated DAST transfer directory removed."
}
