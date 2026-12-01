param(
    # The package runs as this account and can read its name (getpass.getuser(),
    # %USERNAME%, the profile path). "dast-runner" named the analysis outright --
    # the same fingerprint removed from the Linux runtimes -- so the
    # default is an ordinary name. PyPI/windows/analyze.py records any name that
    # still reads as an analysis environment as an observation gap.
    [string]$RunnerUser = "dev",
    # The guest's computer name, set once on the base image. Pass an ordinary name
    # here when the current one reads as an analysis environment; the script
    # refuses to continue on such a name otherwise.
    [string]$ComputerName = "",
    [string]$LauncherSource = ".\run-analysis.ps1"
)

$ErrorActionPreference = "Stop"
# Same markers as identity_gaps in PyPI/windows/analyze.py.
function Test-AnalysisName([string]$Name) {
    $n = $Name.ToLowerInvariant()
    if (@("box", "instance", "lili-pc") -contains $n) { return $true }
    if ($n -match "^[0-9a-f]+$") { return $true }
    foreach ($marker in @("dast", "sandbox", "analysis", "analyzer", "malware", "virus", "cuckoo")) {
        if ($n.Contains($marker)) { return $true }
    }
    return $false
}
if (Test-AnalysisName $RunnerUser) {
    throw "RunnerUser '$RunnerUser' reads as an analysis environment; choose an ordinary account name."
}
$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this provisioning script from an elevated PowerShell prompt."
}

$renamePending = $false
if ($ComputerName) {
    if (Test-AnalysisName $ComputerName) {
        throw "ComputerName '$ComputerName' reads as an analysis environment; choose an ordinary name."
    }
    if ($ComputerName -ne $env:COMPUTERNAME) {
        Rename-Computer -NewName $ComputerName -Force
        $renamePending = $true
    }
} elseif (Test-AnalysisName $env:COMPUTERNAME) {
    throw "This computer is named '$env:COMPUTERNAME', which reads as an analysis environment. Re-run with -ComputerName <ordinary name>."
}

$launcherDir = "C:\Dast"
$harnessDir = "C:\Dast\run"
$workspace = "C:\workspace"
New-Item -ItemType Directory -Force -Path $launcherDir, $harnessDir, $workspace | Out-Null
Copy-Item -LiteralPath $LauncherSource -Destination "$launcherDir\run-analysis.ps1" -Force

if (-not (Get-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue)) {
    $password = Read-Host "Password for the local $RunnerUser account" -AsSecureString
    New-LocalUser -Name $RunnerUser -Password $password -PasswordNeverExpires | Out-Null
} else {
    $password = Read-Host "Password for the existing local $RunnerUser account" -AsSecureString
}

# The package can modify only the disposable workspace.  It cannot modify the
# launcher or the scheduled task that establishes its security context.
$runnerIdentity = "$env:COMPUTERNAME\$RunnerUser"

# Password-backed scheduled tasks require SeBatchLogonRight. Register-ScheduledTask
# can succeed without granting it, leaving an apparently healthy task that always
# fails with LogonUserExEx / 0x80070569. Preserve every existing assignee and add
# only the dedicated runner account.
$rightsTemplate = Join-Path $env:TEMP "dast-user-rights-$PID.inf"
$rightsDatabase = Join-Path $env:TEMP "dast-user-rights-$PID.sdb"
$rightsLog = Join-Path $env:TEMP "dast-user-rights-$PID.log"
try {
    & secedit.exe /export /cfg $rightsTemplate /areas USER_RIGHTS | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not export local user rights." }
    $runnerSid = (Get-LocalUser -Name $RunnerUser).SID.Value
    $wanted = "*$runnerSid"
    $found = $false
    $lines = @(Get-Content -LiteralPath $rightsTemplate)
    $lines = @($lines | ForEach-Object {
        if ($_ -match "^SeBatchLogonRight\s*=") {
            $found = $true
            $values = @(
                ($_ -split "=", 2)[1].Trim() -split "," |
                    ForEach-Object { $_.Trim() } |
                    Where-Object { $_ }
            )
            if ($values -notcontains $wanted) { $values += $wanted }
            "SeBatchLogonRight = " + ($values -join ",")
        } else {
            $_
        }
    })
    if (-not $found) { $lines += "SeBatchLogonRight = $wanted" }
    $lines | Set-Content -LiteralPath $rightsTemplate -Encoding Unicode
    "y" | & secedit.exe /configure /db $rightsDatabase /cfg $rightsTemplate `
        /overwrite /areas USER_RIGHTS /log $rightsLog | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not grant SeBatchLogonRight; see $rightsLog."
    }
} finally {
    Remove-Item -LiteralPath $rightsTemplate, $rightsDatabase, $rightsLog `
        -Force -ErrorAction SilentlyContinue
}

& icacls.exe $launcherDir `
    /inheritance:r `
    /grant:r `
    "*S-1-5-18:(OI)(CI)F" `
    "*S-1-5-32-544:(OI)(CI)F" `
    "${runnerIdentity}:(OI)(CI)RX" `
    /T | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Could not lock down the trusted harness directory."
}
# `/T` applies the directory's inheritable entries to descendants, but icacls can
# leave an existing file with a protected empty DACL. Set the launcher file ACL
# explicitly so the limited task can read it while only SYSTEM/admins can modify it.
& icacls.exe "$launcherDir\run-analysis.ps1" `
    /inheritance:r `
    /grant:r `
    "*S-1-5-18:F" `
    "*S-1-5-32-544:F" `
    "${runnerIdentity}:RX" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Could not lock down the trusted launcher file."
}

$acl = Get-Acl -LiteralPath $workspace
$rule = New-Object Security.AccessControl.FileSystemAccessRule(
    $RunnerUser,
    "Modify",
    "ContainerInherit,ObjectInherit",
    "None",
    "Allow"
)
$acl.SetAccessRule($rule)
Set-Acl -LiteralPath $workspace -AclObject $acl

$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Dast\run-analysis.ps1"
$principalConfig = New-ScheduledTaskPrincipal `
    -UserId $runnerIdentity `
    -LogonType Password `
    -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 20) `
    -MultipleInstances IgnoreNew
$task = New-ScheduledTask -Action $action -Principal $principalConfig -Settings $settings

$passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($password)
$plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
try {
    Register-ScheduledTask `
        -TaskName "Analyze" `
        -TaskPath "\Dast\" `
        -InputObject $task `
        -User $runnerIdentity `
        -Password $plainPassword `
        -Force | Out-Null
} finally {
    $plainPassword = $null
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
}

Write-Host "Created \Dast\Analyze as limited user $RunnerUser."
if ($renamePending) {
    Write-Host "Computer renamed to $ComputerName. Restart the guest, shut it down, and save the base image."
}
