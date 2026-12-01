r"""The Linux constants from Dast/PyPI/backend/app/signals.py, restated for Windows.

Only the values move. Every rule that consumes them -- shell spawn, downloader
invocation, autorun write, sensitive path hit, VM fingerprint probe -- keeps its shape,
its threshold and its severity, because the grading policy is shared and one grade has
to mean the same thing on both runtimes.

Paths use forward slashes throughout. Two reasons: the shared rules split paths on "/"
and would never cut a backslash path correctly, and `/workspace` resolves to
`C:\workspace` on Windows anyway (measured, including `sys.path.insert` and a
subsequent import) -- which is what lets the Linux sweep runners and the instrumentation
bootstrap run here unmodified.
"""

from __future__ import annotations

# Interpreters a package can spawn for arbitrary execution. `sh`/`bash` exist on Windows
# only if someone installed them, and their presence is itself worth seeing, so the POSIX
# names stay alongside the native ones.
SHELLS = {
    "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "wscript", "wscript.exe", "cscript", "cscript.exe",
    "mshta", "mshta.exe",
    "rundll32", "rundll32.exe", "regsvr32", "regsvr32.exe",
    "sh", "bash",
}

# `certutil` was already in the Linux list -- it is a Windows binary, and its presence
# there is a reminder that this list was never purely about the host OS. `curl` ships
# with Windows 10 1803 and later.
DOWNLOADERS = {
    "curl", "curl.exe",
    "certutil", "certutil.exe",
    "bitsadmin", "bitsadmin.exe",
    "wget", "wget.exe",
}

# Persistence reachable as a *path*. The registry Run keys are the other half and are
# not paths at all, which is why AUTORUN_REGISTRY_KEYS exists separately.
AUTORUN_PATTERNS = (
    "/start menu/programs/startup",
    "/windows/system32/tasks",            # Scheduled Tasks, written as files
    "/documents/windowspowershell/profile",
    "profile.ps1",
    "/appdata/roaming/microsoft/windows/start menu",
)

# The registry half of persistence. A hit raises the same `autostart_writes` behaviour
# the path list does, so the grade does not depend on which mechanism was used.
AUTORUN_REGISTRY_KEYS = (
    r"\software\microsoft\windows\currentversion\run",
    r"\software\microsoft\windows\currentversion\runonce",
    r"\software\microsoft\windows\currentversion\policies\explorer\run",
    r"\system\currentcontrolset\services",
    r"\software\microsoft\windows nt\currentversion\winlogon",
    r"\environment",
)

# What an infostealer actually goes after on a developer's Windows machine. The Linux
# list is SSH keys and cloud credentials; here it is browser credential stores, the same
# cloud config under a different root, and the DPAPI master keys that decrypt the rest.
SENSITIVE_PATHS = (
    "/appdata/local/google/chrome/user data",
    "/appdata/roaming/mozilla/firefox/profiles",
    "/appdata/local/microsoft/edge/user data",
    "/appdata/roaming/microsoft/protect",   # DPAPI master keys
    "/appdata/roaming/discord/local storage",
    "/.aws/credentials",
    "/.azure",
    "/.ssh/id_",
    "/appdata/roaming/filezilla",
    "/appdata/local/microsoft/credentials",
    "/psreadline/consolehost_history.txt",
)

# Where VM-aware malware looks before deciding whether to run. On Linux these are DMI
# files under /sys; on Windows they are registry keys and WMI classes.
VM_FINGERPRINT_MARKERS = (
    r"\hardware\description\system\systembiosversion",
    r"\software\vmware, inc.\vmware tools",
    r"\software\oracle\virtualbox guest additions",
    r"\system\currentcontrolset\services\vboxguest",
    r"\system\currentcontrolset\services\vmtools",
    "win32_computersystem",
    "win32_bios",
    "vboxservice.exe",
    "vmtoolsd.exe",
)

# The guest workspace. `/site` under it is what counts as "inside the package".
WORKSPACE = "c:/workspace"
WORKSPACE_SITE = "c:/workspace/site"

# Constants deliberately NOT restated, because they describe the internet and CI systems
# rather than the host OS: _EXFIL_DOMAINS, _CI_ENV_KEYS, _HARNESS_PIP_STAGES.
PORTABLE_CONSTANTS = ("_EXFIL_DOMAINS", "_CI_ENV_KEYS", "_HARNESS_PIP_STAGES")
