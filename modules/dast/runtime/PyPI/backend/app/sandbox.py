import json
import random
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import Version
from .config import settings

_DEFAULT_PYTHON_VERSION = "3.12"
_RESOURCE_PROBE_IMAGE = f"python:{_DEFAULT_PYTHON_VERSION}-slim"
# Official python:X.Y-slim tags we've actually run gVisor + our sitecustomize instrumentation against.
# Anything a package's Requires-Python needs outside this range falls back to the default rather than
# guessing at an untested image tag.
_SUPPORTED_PYTHON_VERSIONS = ("3.8", "3.9", "3.10", "3.11", "3.12", "3.13")
_REPO_ROOT = Path(__file__).resolve().parents[3]
_SANDBOX_CONTEXT = _REPO_ROOT / "PyPI" / "sandbox"
_SANDBOX_DOCKERFILE = _SANDBOX_CONTEXT / "Dockerfile"
_IMAGE_BUILD_LOCK = threading.Lock()


def python_image_for_version(version: str) -> str:
    return f"{settings.sandbox_image_repository}:{version}"


_DEFAULT_PYTHON_IMAGE = python_image_for_version(_DEFAULT_PYTHON_VERSION)


class SandboxUnavailable(RuntimeError): pass


# Fixed non-root identity for every sandboxed container -- deliberately NOT
# os.getuid()/os.getgid() of the calling process (the previous behavior).
# The versioned analysis image (PyPI/sandbox/Dockerfile) defines this identity too, but --user remains
# explicit on both docker create and docker exec. That keeps package code non-root even if an operator
# substitutes another compatible image or the backend itself runs as root -- "--user <caller-uid>" would
# otherwise be the only thing providing non-root execution and silently degrade to root when the backend
# runs as root. package.py chmods the per-analysis workspace so this uid can read/write it no matter
# which uid created it.
SANDBOX_UID = 10001
SANDBOX_GID = 10001
# The name USER/LOGNAME report for that uid. A name like "analyzer" is what a package
# reading getpass.getuser() would see -- a name no developer machine has, and so a fingerprint of this
# sandbox in its own right. Must match the user PyPI/sandbox/Dockerfile creates.
SANDBOX_USER = "dev"
# Its home, as a developer machine would have it. The root filesystem is read-only, so
# this path is the per-analysis {workspace}/home bind-mounted in -- the directory the credential
# canary is planted in (package.plant_credential_canary). HOME=/tmp and /workspace/home were both
# paths no developer machine has.
SANDBOX_HOME = f"/home/{SANDBOX_USER}"

# Without --hostname, Docker names a container after the first 12 hex digits of its id, and recon
# templates test for exactly that (os.hostname() matching /^[0-9a-f]+$/) before deciding whether to
# exfiltrate -- see npm/collectors/sandbox-hostname.sh, which draws from the same pool. Drawn per
# analysis, because a fixed name would be the next fingerprint. Known analysis-environment names
# (box, instance, sandbox, dast, ...) and CI-looking names stay out of it.
_SANDBOX_HOSTNAMES = ("dev-laptop", "ubuntu-desktop", "workstation", "web-prod", "home-pc", "macbook-pro", "dev-server-2")


def sandbox_hostname() -> str:
    return random.choice(_SANDBOX_HOSTNAMES)


def select_python_image(requires_python: str | None) -> str:
    """Picks a versioned DAST build image satisfying the package's declared Requires-Python.

    Every selected image is built from PyPI/sandbox/Dockerfile and contains the same baseline build
    toolchain.  Only the Python version changes, so a compatibility retry does not silently lose git,
    a compiler, or native-library headers.

    (PEP 440 specifier) — some real-world packages (seen on actual malicious samples generated from a
    stale cookiecutter template) only support e.g. '<3.9,>=3.8.0' and simply can't build/install under
    whatever single Python version the sandbox happens to run. Prefers the existing default (3.12) whenever
    it already satisfies the constraint — which covers the overwhelming majority of ordinary packages, who
    just declare a lower bound like '>=3.8' with no upper bound — so this only ever deviates for a package
    that genuinely can't run under 3.12; ordinary analyses keep using the already-pulled-and-tested image
    instead of racing a first-time pull of some other version against a sandboxed stage's own timeout."""
    if not requires_python:
        return python_image_for_version(_DEFAULT_PYTHON_VERSION)
    try:
        spec = SpecifierSet(requires_python)
    except InvalidSpecifier:
        return python_image_for_version(_DEFAULT_PYTHON_VERSION)
    if spec.contains(_DEFAULT_PYTHON_VERSION, prereleases=True):
        return python_image_for_version(_DEFAULT_PYTHON_VERSION)
    candidates = [v for v in _SUPPORTED_PYTHON_VERSIONS if spec.contains(v, prereleases=True)]
    if not candidates:
        return python_image_for_version(_DEFAULT_PYTHON_VERSION)
    chosen = max(candidates, key=Version)
    return python_image_for_version(chosen)


def python_image_candidates(requires_python: str | None, limit: int = 3) -> list[str]:
    """Primary image followed by bounded, declared-compatible retry images.

    The minimum catches packages that still rely on APIs removed from newer
    Python 3 releases; the maximum catches the opposite case.  Python 2 is
    intentionally outside the analyzer's supported target.
    """
    primary = select_python_image(requires_python)
    try:
        spec = SpecifierSet(requires_python or "")
        versions = [v for v in _SUPPORTED_PYTHON_VERSIONS if spec.contains(v, prereleases=True)]
    except InvalidSpecifier:
        versions = list(_SUPPORTED_PYTHON_VERSIONS)
    if not versions:
        return [primary]
    ordered = [primary, python_image_for_version(min(versions, key=Version)),
               python_image_for_version(max(versions, key=Version))]
    return list(dict.fromkeys(ordered))[:max(1, limit)]


def python_version_from_image(image: str) -> str:
    version = image.rsplit(":", 1)[-1]
    if version not in _SUPPORTED_PYTHON_VERSIONS:
        raise ValueError(f"unsupported PyPI sandbox image tag: {image!r}")
    return version


def ensure_python_image_available(image: str, timeout: int = 900) -> None:
    """Build the selected versioned analysis image once, before target execution begins.

    The old implementation pulled raw ``python:X.Y-slim`` images.  Those images lacked git and the
    native build toolchain, so changing Python versions fixed compatibility while reintroducing the
    same build failures.  The trusted repository Dockerfile is now the single source for every version.
    A process-local lock prevents the two API workers from trying to build the same tag concurrently.
    """
    try:
        inspect = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True, timeout=10)
        if inspect.returncode == 0:
            return
        with _IMAGE_BUILD_LOCK:
            inspect = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True, timeout=10)
            if inspect.returncode == 0:
                return
            version = python_version_from_image(image)
            build = subprocess.run(
                ["docker", "build", "--build-arg", f"PYTHON_VERSION={version}", "-t", image,
                 "-f", str(_SANDBOX_DOCKERFILE), str(_SANDBOX_CONTEXT)],
                capture_output=True, text=True, timeout=timeout,
            )
            if build.returncode != 0:
                detail = (build.stderr or build.stdout or "").strip()[-1000:]
                raise SandboxUnavailable(f"sandbox image build failed for {image}: {detail}")
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise SandboxUnavailable(f"sandbox image unavailable for {image}: {exc}") from exc


# Compatibility for callers outside this repository that used the previous helper name.
ensure_python_image_pulled = ensure_python_image_available


_RESOURCE_LIMIT_VERIFY_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "verify-resource-limits.sh"
_RESOURCE_LIMIT_STAMP_MAX_AGE_S = 86400


def verify_resource_limits(runtime: str) -> tuple[bool, str]:
    """Empirically confirms --pids-limit is actually enforced under `runtime`,
    instead of trusting that requesting it means it happened -- see
    scripts/verify-resource-limits.sh's own header for why. gVisor's forbidden
    --ignore-cgroups setting silently drops Docker's own
    --memory/--cpus/--pids-limit enforcement without erroring. A
    --pids-limit=8 probe spawned 40+ processes with zero resistance.

    Cached (stamped, like ensure_build_backends_cached above) since this is a
    property of the environment, not of any one analysis -- checked once per
    _RESOURCE_LIMIT_STAMP_MAX_AGE_S, not once per sandboxed stage (this runs
    through check_runtime(), which every sandboxed run_stage call hits)."""
    stamp = settings.data_dir / "_cache" / f"resource-limits-verified-{runtime}"
    try:
        if stamp.exists() and (time.time() - stamp.stat().st_mtime) <= _RESOURCE_LIMIT_STAMP_MAX_AGE_S:
            return True, "ready"
    except OSError:
        pass
    try:
        result = subprocess.run(
            ["bash", str(_RESOURCE_LIMIT_VERIFY_SCRIPT), _RESOURCE_PROBE_IMAGE, runtime],
            capture_output=True, text=True, timeout=45,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, f"resource-limit verification probe failed to run: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[-500:]
        return False, f"resource-limit enforcement could not be verified under runtime={runtime}: {detail}"
    try:
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.touch()
    except OSError:
        pass  # best-effort cache -- a failed write just means re-verifying next time, not a wrong result now
    return True, "ready"


def check_runtime() -> tuple[bool, str, str]:
    """Returns (ready, reason, runtime). Prefers PyPI's dedicated traced runtime."""
    if shutil.which("docker") is None:
        return False, "docker is unavailable", settings.sandbox_runtime
    result = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=10)
    if result.returncode:
        return False, result.stderr.strip() or "Docker daemon is unavailable", settings.sandbox_runtime
    runtime = subprocess.run(["docker", "info", "--format", "{{json .Runtimes}}"], capture_output=True, text=True, timeout=10)
    if settings.sandbox_runtime not in runtime.stdout:
        return False, f"Docker runtime {settings.sandbox_runtime!r} is not configured", settings.sandbox_runtime
    trace = settings.trace_runtime
    resolved_runtime = trace if trace in runtime.stdout else settings.sandbox_runtime
    limits_ok, limits_reason = verify_resource_limits(resolved_runtime)
    if not limits_ok:
        return False, limits_reason, resolved_runtime
    return True, "ready", resolved_runtime


def home_mount_args(workspace: Path) -> list[str]:
    """Mounts {workspace}/home at SANDBOX_HOME. A bind --mount (unlike -v) fails instead of
    silently creating a root-owned host directory when the source is missing."""
    return ["--mount", f"type=bind,src={(workspace / 'home').resolve()},dst={SANDBOX_HOME}"]

def docker_command(workspace: Path, command: list[str], network: str, runtime: str = settings.sandbox_runtime, env: dict[str, str] | None = None, dns: str | None = None, docker_network: str | None = None, python_image: str = _DEFAULT_PYTHON_IMAGE, container_name: str | None = None, hostname: str | None = None) -> list[str]:
    # Restricted remains offline until an explicit allowlist proxy is configured. sinkhole needs its own
    # per-analysis docker network (docker_network) instead of the default bridge, so its NAT rule can
    # target that network's subnet specifically without catching other containers on the host.
    network_arg = docker_network if docker_network else ("none" if network in {"disabled", "restricted"} else "bridge")
    # A fixed non-root uid, not this process's own: the backend may itself run as
    # root, and passing that through would run the analyzed package as root.
    user_args = ["--user", f"{SANDBOX_UID}:{SANDBOX_GID}"]
    # Running as a uid with no /etc/passwd entry inside a stock python image means
    # anything calling getpass.getuser() dies with "KeyError: getpwuid(): uid not found".
    # Some malicious sdists failed to build for exactly that reason --
    # a defect in this sandbox, not behavior of the package. getpass checks
    # LOGNAME/USER/LNAME/USERNAME before it touches pwd, so naming the user is enough;
    # HOME is the bind-mounted SANDBOX_HOME because the root filesystem is read-only and
    # build tools expect a home to exist. The caller's env still wins.
    identity_env = {"USER": SANDBOX_USER, "LOGNAME": SANDBOX_USER, "HOME": SANDBOX_HOME}
    env_args = [arg for key, value in {**identity_env, **(env or {})}.items() for arg in ("-e", f"{key}={value}")]
    # Docker's embedded resolver on user-defined networks (127.0.0.11) cannot
    # reliably forward to a DNS listener bound to that same bridge gateway.
    # Sinkhole.start writes this one trusted file; mount only that file rather
    # than exposing another host directory to the target.
    resolv_conf = (workspace / "sinkhole-resolv.conf").resolve()
    dns_args = ["--mount", f"type=bind,src={resolv_conf},dst=/etc/resolv.conf,readonly"] if dns else []
    # --name lets a timed-out stage (see run_stage) reach the container directly: killing the "docker run"
    # client process (what subprocess.run's own timeout does) never stops the container itself, since the
    # client just proxies its I/O -- without a name to target, a hung/malicious payload keeps running on
    # the host past the reported timeout, exactly the leaked-container failure mode npm's run.sh hit before
    # the SIGTERM/SIGKILL fix (this is docker's version of that same problem).
    name_args = ["--name", container_name] if container_name else []
    # /tmp is exec, matching npm's sandbox (run.sh): pip builds native sdists under /tmp/pip-* and some
    # of those run test binaries from the build tree, which noexec broke. It also lets a dropper that
    # writes-then-executes in /tmp actually run, so the analyzer observes it instead of a blocked exec.
    return ["docker", "run", "--rm", *name_args, "--hostname", hostname or sandbox_hostname(), "--runtime", runtime, "--network", network_arg, *dns_args, *user_args, "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--read-only", "--tmpfs", f"/tmp:rw,exec,nosuid,size={settings.sandbox_tmpfs_size}", "--cpus", "1", "--memory", settings.sandbox_memory, "--pids-limit", "128", "--ulimit", "nofile=1024:2048", "--ulimit", "fsize=1073741824:1073741824", *env_args, "-v", f"{workspace}:/workspace:rw", *home_mount_args(workspace), python_image, *command]


def docker_create_command(workspace: Path, network: str, runtime: str, container_name: str, dns: str | None = None, docker_network: str | None = None, python_image: str = _DEFAULT_PYTHON_IMAGE, registry_host_ip: str | None = None, hostname: str | None = None) -> list[str]:
    """Builds one long-lived container that every sandboxed stage in an analysis `docker exec`s
    into, instead of docker_command()'s fresh `docker run` per stage -- see run_stage/
    start_sandbox_container. Carries every hardening flag docker_command() does; only the
    per-stage `command` and `env` differ, since those move to docker_exec_command() instead of
    being fixed at container creation.

    Reusing one container is what lets a stage that gave up waiting on a slow/sleeping payload
    (see run_stage's timeout handling) leave it running in the background instead of killing it --
    a later stage's own gVisor session then still observes whatever it does, and a lingering
    process from an earlier stage doesn't vanish just because that stage's own command returned.
    Mirrors npm's run.sh, which creates one container up front and `docker exec`s every later
    step (require-probe, fs-diff, ...) into it rather than starting a new one per step.
    """
    network_arg = docker_network if docker_network else ("none" if network in {"disabled", "restricted"} else "bridge")
    user_args = ["--user", f"{SANDBOX_UID}:{SANDBOX_GID}"]
    resolv_conf = (workspace / "sinkhole-resolv.conf").resolve()
    dns_args = ["--mount", f"type=bind,src={resolv_conf},dst=/etc/resolv.conf,readonly"] if dns else []
    # With the analysis plane's relay, the two registry names resolve from /etc/hosts to the
    # sinkhole, so pip's registry traffic makes no DNS query at all: its only network activity is
    # the connect to the registry front port, which the runtime labels as a registry fetch. Without
    # this every pip resolution was a DNS connect to the sinkhole, indistinguishable from the
    # package's own lookups.
    host_args = (
        [arg for name in ("pypi.org", "files.pythonhosted.org") for arg in ("--add-host", f"{name}:{registry_host_ip}")]
        if registry_host_ip else []
    )
    return [
        "docker", "create", "--rm", "--name", container_name, "--hostname", hostname or sandbox_hostname(), "--runtime", runtime, "--network", network_arg,
        *dns_args, *host_args, *user_args, "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--read-only",
        "--tmpfs", f"/tmp:rw,exec,nosuid,size={settings.sandbox_tmpfs_size}", "--cpus", "1", "--memory", settings.sandbox_memory,
        # Cumulative for the whole analysis now (one container, reused by every stage) rather than
        # a fresh 128 per stage (docker_command()'s value) -- raised so a native-addon build's own
        # process fan-out during install doesn't leave later import/probe stages starved of headroom.
        "--pids-limit", "256",
        "--ulimit", "nofile=1024:2048", "--ulimit", "fsize=1073741824:1073741824",
        "-v", f"{workspace}:/workspace:rw", *home_mount_args(workspace), python_image,
        # Keeps the container alive for docker exec; the image's own python3 guarantees this
        # works without depending on which coreutils/busybox `sleep` variant the image ships.
        "python3", "-c", "import time; time.sleep(2**31)",
    ]


def docker_exec_command(container_name: str, command: list[str], env: dict[str, str] | None = None) -> list[str]:
    """Runs one stage's command inside the container docker_create_command() already started.

    Unlike docker_command()'s `docker run`, killing this exec's own client process (what
    subprocess.run's timeout does in run_stage) never reaches the process it started inside the
    container -- docker does not propagate that across the exec boundary. That is exactly what
    lets a timed-out stage give up *waiting* on a slow/sleeping payload without killing it,
    mirroring npm's soft-cap (collectors/package-log.sh) instead of the old per-stage
    `docker rm -f` in run_stage's TimeoutExpired handler.
    """
    user_args = ["--user", f"{SANDBOX_UID}:{SANDBOX_GID}"]
    identity_env = {"USER": SANDBOX_USER, "LOGNAME": SANDBOX_USER, "HOME": SANDBOX_HOME}
    env_args = [arg for key, value in {**identity_env, **(env or {})}.items() for arg in ("-e", f"{key}={value}")]
    return ["docker", "exec", *user_args, *env_args, container_name, *command]


def start_sandbox_container(workspace: Path, network: str, runtime: str, dns: str | None, docker_network: str | None, python_image: str, registry_host_ip: str | None = None, hostname: str | None = None) -> str:
    """Creates and starts the one container this analysis's sandboxed stages will all `docker
    exec` into (see docker_create_command). Raises RuntimeError with the same "sandbox
    unavailable" wording run_stage already used for a failed runtime check, so package.py's
    existing exception handling and pypi_adapter._decide_pypi_outcome's substring match both
    keep working unchanged."""
    container_name = f"dast-{uuid.uuid4().hex[:12]}"
    # The home mount needs its source; plant_credential_canary normally made it already.
    (workspace / "home").mkdir(parents=True, exist_ok=True)
    create = subprocess.run(docker_create_command(workspace, network, runtime, container_name, dns, docker_network, python_image, registry_host_ip=registry_host_ip, hostname=hostname), capture_output=True, text=True, timeout=30)
    if create.returncode != 0:
        raise RuntimeError(f"sandbox unavailable: docker create failed: {create.stderr.strip()[-500:]}")
    start = subprocess.run(["docker", "start", container_name], capture_output=True, text=True, timeout=30)
    if start.returncode != 0:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        raise RuntimeError(f"sandbox unavailable: docker start failed: {start.stderr.strip()[-500:]}")
    # `docker start` returning success does not guarantee the container can accept `docker exec`
    # yet -- under sustained load the very first exec right after start can fail (observed: "unable
    # to upgrade to tcp, received 409", and separately the container already gone with "No such
    # container") even though `docker start` itself reported success. Every sandboxed stage below
    # (install/import/call/probe) docker-execs into this same container, so a missed
    # readiness check here fails every stage of the analysis with a confusing downstream error
    # instead of one clear one. Poll with `docker exec ... true` (cheap, no observable side effect)
    # instead of a fixed sleep, so this costs ~nothing when the container is already ready (the
    # common case) and only waits as long as actually needed when it isn't.
    ready_deadline = time.monotonic() + 10
    last_exec_error = ""
    while time.monotonic() < ready_deadline:
        probe = subprocess.run(["docker", "exec", container_name, "true"], capture_output=True, text=True, timeout=5)
        if probe.returncode == 0:
            break
        last_exec_error = probe.stderr.strip()
        time.sleep(0.2)
    else:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        raise RuntimeError(f"sandbox unavailable: container never became exec-ready: {last_exec_error[-500:]}")
    return container_name


def stop_sandbox_container(container_name: str) -> None:
    """Best-effort teardown at the very end of the analysis (see analyze_package's `finally`) --
    the only point a stage's container is actually killed now, instead of run_stage killing it
    the moment any individual stage's own timeout is hit."""
    try:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=15)
    except (subprocess.TimeoutExpired, OSError):
        pass


def sandbox_container_id(container_name: str) -> str | None:
    """Returns Docker's immutable ID used by gVisor ContextData.container_id."""
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.Id}}", container_name],
            capture_output=True, text=True, timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    value = result.stdout.strip()
    return value if result.returncode == 0 and value else None
