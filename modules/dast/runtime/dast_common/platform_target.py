"""Which runtime an artifact belongs in, decided before either one starts.

The Linux runtime cannot observe a package that only acts on Windows. It installs, it
runs, and nothing happens -- which reaches the verdict layer as "no behaviour observed"
and reads like evidence of harmlessness. A Windows-only package produces nothing there.

So this runs at DAST input, on the artifact alone, before anything is booted. It decides
whether Linux, Windows, or both runtimes are required and nothing else: it never says
whether a package is malicious, and it never runs the code it reads.

Two inputs decide it:

  1. The distribution tag. A ``win_amd64`` wheel is not merely gated at runtime -- pip
     on Linux will not even select it, so the Linux runtime would receive a different
     artifact than a Windows victim does. Source scanning never sees this case because
     there is often no ``.py`` payload to scan.
  2. The source, when there is any. Windows-only markers with no Linux-capable path
     anywhere mean the Linux runtime would take a branch the real victim never does.

``tier`` splits the Windows verdicts by what it would take to observe them:

  T3  PowerShell/cmd, registry, a dropped PE -- only a real Windows runtime sees these.
  T2  Windows paths or a platform gate, but the payload itself uses portable APIs.

Both require Dast-win. If a POSIX-capable path is present too, the verdict is ``both``
and the Linux path also runs. The tier travels with the verdict so a queue can be
drained T3-first when Windows capacity is the scarce resource.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from pathlib import Path

# Emitted as a SAST-style signal type so DAST candidate selection reads this the same
# way it reads every other signal -- one frozenset in eligibility.py holding both
# ecosystems' names, as `install-lifecycle-trigger` (npm) and `py-install-hook` (PyPI)
# already do. Routing then falls out of a decision that is already being made.
SIGNAL_TYPE = "py-windows-only-execution"
MULTI_PLATFORM_SIGNAL_TYPE = "py-multi-platform-execution"

TARGET_LINUX = "linux"
TARGET_WINDOWS = "windows"
TARGET_BOTH = "both"

# Windows-only distribution tags. A wheel carrying one of these is never installed on
# Linux at all, so this is an artifact-selection problem, not a branch-gating one.
_WHEEL_WINDOWS_TAGS = ("win_amd64", "win32", "win_arm64", "win_ia64")

# --- T3: needs a real Windows kernel to observe -------------------------------
# Python's Windows-only stdlib and the pywin32 bindings. On Linux these raise at import
# or attribute access, so execution stops here and nothing downstream runs.
_WIN_API = re.compile(
    r"\b(?:winreg|_winreg|win32api|win32con|win32com|win32process|win32gui|win32file|"
    r"win32security|pywintypes|msvcrt|CREATE_NO_WINDOW)\b"
    r"|\bos\.startfile\b"
    r"|\bctypes\.(?:windll|WinDLL|oledll|OleDLL)\b",
    re.IGNORECASE,
)
# Interpreters that only exist on Windows. On Linux the spawn attempt is visible but the
# child never runs, so everything the payload actually does is lost.
_WIN_SHELL = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd\.exe|wscript(?:\.exe)?|"
    r"cscript(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|"
    r"bitsadmin(?:\.exe)?|schtasks(?:\.exe)?|reg\s+add)\b"
    r"|%COMSPEC%",
    re.IGNORECASE,
)
# `start` is cmd.exe's builtin, not a program -- on Linux it is simply not found.
_WIN_START = re.compile(r"\b(?:os\.system|system)\s*\(\s*f?[\"']start\s", re.IGNORECASE)
# A remote Windows executable is the whole payload; the package is just the dropper.
_WIN_PE_PAYLOAD = re.compile(
    r"https?://[^\s'\"]+\.(?:exe|dll|vbs|ps1|bat|scr|msi)\b", re.IGNORECASE
)

# --- T2: Windows-flavoured, but the payload itself is portable ----------------
_WIN_PATH = re.compile(
    r"[A-Za-z]:\\\\?(?:Windows|Users|ProgramData|Program Files)"
    r"|%(?:APPDATA|LOCALAPPDATA|USERPROFILE|TEMP|SYSTEMROOT|PROGRAMDATA)%"
    r"|\\\\?AppData\\\\?",
    re.IGNORECASE,
)
_WIN_GATE = re.compile(
    r"sys\.platform\s*(?:==|!=|\.startswith\s*\(\s*)\s*[\"']win"
    r"|os\.name\s*(?:==|!=)\s*[\"']nt[\"']"
    r"|platform\.system\s*\(\s*\)\s*(?:==|!=)\s*[\"']Windows[\"']",
    re.IGNORECASE,
)

# --- Linux capability ---------------------------------------------------------
# If any of this is present the Linux runtime has something real to observe, and the
# package stays on the existing path. Routing it to the scarcer Windows runtime would
# buy nothing.
_POSIX = re.compile(
    r"/bin/|/tmp/|/etc/|/usr/(?:bin|lib)|/dev/tcp/|/proc/|/var/"
    r"|\bos\.name\s*==\s*[\"']posix[\"']"
    r"|\bsys\.platform\s*(?:==|\.startswith\s*\(\s*)\s*[\"'](?:linux|darwin)"
    r"|\b(?:bash|sh|zsh|dash)\s+-[ci]\b"
    # argv-list form: subprocess.run(["bash", "-c", ...]). The shell name and its flag
    # are separate quoted elements, so the whitespace form above never matches what
    # Python code actually looks like.
    r"|[\"'](?:/bin/)?(?:bash|sh|zsh|dash)[\"']\s*,"
    r"|~/\.(?:ssh|aws|bashrc|profile)",
    re.IGNORECASE,
)

# A base64 literal long enough to hide a payload in. Decoded and rescanned, so a Windows
# command hidden inside one is not read as a plain string.
_B64_LITERAL = re.compile(r"[\"']([A-Za-z0-9+/=]{24,})[\"']")
_MAX_B64_BLOBS = 40
_MAX_DECODED_CHARS = 50_000
_MAX_FILE_CHARS = 300_000


@dataclass(frozen=True)
class Evidence:
    """One concrete match, so a verdict can be argued with rather than trusted."""

    file: str
    line: int
    marker: str
    excerpt: str


@dataclass(frozen=True)
class PlatformVerdict:
    target: str
    tier: str | None = None  # "T3" | "T2", only when target is windows
    reason: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    signal_type: str | None = None

    @property
    def windows_only(self) -> bool:
        return self.target == TARGET_WINDOWS

    @property
    def runs_on_windows(self) -> bool:
        return self.target in (TARGET_WINDOWS, TARGET_BOTH)

    @property
    def runs_on_linux(self) -> bool:
        return self.target in (TARGET_LINUX, TARGET_BOTH)

    def as_payload(self) -> dict:
        return {
            "target": self.target,
            "tier": self.tier,
            "reason": self.reason,
            "signal_type": self.signal_type,
            "evidence": [
                {"file": e.file, "line": e.line, "marker": e.marker, "excerpt": e.excerpt}
                for e in self.evidence
            ],
        }


_LINUX = PlatformVerdict(target=TARGET_LINUX, reason="no Windows-only gate found")


def classify_wheel_name(filename: str) -> PlatformVerdict | None:
    """Windows verdict from the distribution tag alone, or None if the tag says nothing.

    Checked before any source scan: pip on Linux refuses a `win_amd64` wheel outright,
    so there is no branch to gate and often no `.py` file to read either.
    """
    stem = Path(filename).name.lower()
    if not stem.endswith((".whl", ".zip")):
        return None
    for tag in _WHEEL_WINDOWS_TAGS:
        if f"-{tag}." in stem or f"-{tag}-" in stem:
            return PlatformVerdict(
                target=TARGET_WINDOWS,
                tier="T3",
                reason=f"distribution tagged {tag}; Linux pip never selects this artifact",
                evidence=[Evidence(file=stem, line=0, marker=tag, excerpt=stem)],
                signal_type=SIGNAL_TYPE,
            )
    return None


def _excerpt(line: str, match: re.Match, width: int = 90) -> str:
    stripped = line.strip()
    if len(stripped) <= width:
        return stripped
    start = max(0, match.start() - width // 3)
    return stripped[start : start + width]


def _scan_text(text: str, label: str) -> tuple[list[Evidence], list[Evidence], bool]:
    """Return (T3 hits, T2 hits, saw_posix) for one file's text."""
    t3: list[Evidence] = []
    t2: list[Evidence] = []
    saw_posix = bool(_POSIX.search(text))
    for number, line in enumerate(text.splitlines(), start=1):
        for marker, pattern in (
            ("windows-api", _WIN_API),
            ("windows-shell", _WIN_SHELL),
            ("windows-start", _WIN_START),
            ("remote-pe-payload", _WIN_PE_PAYLOAD),
        ):
            if (match := pattern.search(line)):
                t3.append(Evidence(label, number, marker, _excerpt(line, match)))
        for marker, pattern in (("windows-path", _WIN_PATH), ("platform-gate", _WIN_GATE)):
            if (match := pattern.search(line)):
                t2.append(Evidence(label, number, marker, _excerpt(line, match)))
    return t3, t2, saw_posix


def _decoded_blobs(text: str) -> str:
    """Base64 literals decoded back to text, so a hidden command still matches."""
    out = []
    for blob in _B64_LITERAL.findall(text)[:_MAX_B64_BLOBS]:
        try:
            plain = base64.b64decode(blob, validate=True).decode("utf-8", "replace")
        except (ValueError, UnicodeError):
            continue
        if len(plain) <= _MAX_DECODED_CHARS:
            out.append(plain)
    return "\n".join(out)


def classify_source_tree(root: Path) -> PlatformVerdict:
    """Choose every runtime needed to cover the package's own Python source.

    Windows evidence plus a POSIX-capable path is not a reason to discard either branch:
    it is a dual-platform package and must run in both guests.  A package with no Windows
    evidence stays on the established Linux path.
    """
    sources = [p for p in root.rglob("*.py") if p.is_file()]
    if not sources:
        return PlatformVerdict(target=TARGET_LINUX, reason="no Python source to classify")

    t3: list[Evidence] = []
    t2: list[Evidence] = []
    saw_posix = False
    for path in sources:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:_MAX_FILE_CHARS]
        except OSError:
            continue
        label = path.relative_to(root).as_posix()
        a, b, posix = _scan_text(text, label)
        t3 += a
        t2 += b
        saw_posix = saw_posix or posix
        if (decoded := _decoded_blobs(text)):
            a, b, posix = _scan_text(decoded, f"{label} (base64)")
            t3 += a
            t2 += b
            saw_posix = saw_posix or posix

    if not (t3 or t2):
        return _LINUX
    hits = t3 or t2
    if saw_posix:
        return PlatformVerdict(
            target=TARGET_BOTH,
            tier="T3" if t3 else "T2",
            reason=(
                f"{', '.join(sorted({e.marker for e in hits}))} plus a Linux-capable path; "
                "both runtimes are required"
            ),
            evidence=hits[:10],
            signal_type=MULTI_PLATFORM_SIGNAL_TYPE,
        )
    return PlatformVerdict(
        target=TARGET_WINDOWS,
        tier="T3" if t3 else "T2",
        reason=f"{', '.join(sorted({e.marker for e in hits}))} with no Linux-capable path",
        evidence=hits[:10],
        signal_type=SIGNAL_TYPE,
    )


def classify(artifact_name: str, source_root: Path | None) -> PlatformVerdict:
    """The routing call: distribution tag first, then source.

    The tag is decisive on its own -- a Windows wheel is never the artifact a Linux run
    would install -- so it is checked before reading any source.
    """
    if (by_tag := classify_wheel_name(artifact_name)) is not None:
        return by_tag
    if source_root is None:
        return PlatformVerdict(target=TARGET_LINUX, reason="no source tree supplied")
    return classify_source_tree(source_root)
