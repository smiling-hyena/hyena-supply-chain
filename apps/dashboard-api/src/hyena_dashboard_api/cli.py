"""Run the report viewer."""

from __future__ import annotations

import argparse
import copy
import ipaddress
import os
import sys

import uvicorn
from uvicorn.config import LOGGING_CONFIG

from hyena_dashboard_api.admin import LOGIN_MODE_VARIABLE, account_login_enabled
from hyena_dashboard_api.app import (
    DASHBOARD_PASSWORD_FILE_VARIABLE,
    DASHBOARD_PASSWORD_VARIABLE,
    configured_credentials,
)


def _is_loopback(host: str) -> bool:
    """Whether binding here can only be reached from this machine."""

    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        # A hostname that is not plainly loopback. Treated as reachable from
        # elsewhere, because guessing the other way is the mistake that exposes
        # the reports.
        return False


# glibc's `mallopt` option for the number of malloc arenas.
_M_ARENA_MAX = -8


def limit_memory(megabytes: int) -> bool:
    """Cap this process's address space so it fails alone instead of starving the machine.

    The viewer shares the host with the workers, and the host has no swap. A viewer that
    grows without bound makes the kernel spend a long time reclaiming before it kills it,
    long enough for network services on the host to time out.
    With a cap an allocation past it raises ``MemoryError`` in the request that made it.

    Arenas are held to two first: glibc otherwise reserves one per thread up to eight per
    core, address space the cap would count without any of it being used. Returns whether
    the cap is in place (``False`` off Linux: a development host runs uncapped).
    """

    if sys.platform != "linux":
        return False
    import resource

    try:
        import ctypes

        ctypes.CDLL("libc.so.6").mallopt(_M_ARENA_MAX, 2)
    except (OSError, AttributeError):
        pass
    limit = megabytes * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--memory-limit-mb",
        type=int,
        default=0,
        help="address-space cap for this process in MiB; 0 leaves it uncapped",
    )
    args = parser.parse_args()
    if args.memory_limit_mb < 0:
        parser.error("--memory-limit-mb must be 0 or positive")

    if account_login_enabled() and not os.environ.get("DATABASE_URL"):
        print(
            f"[!] {LOGIN_MODE_VARIABLE}=accounts keeps logins in the database and needs "
            "DATABASE_URL",
            file=sys.stderr,
        )
        raise SystemExit(2)

    # Reports carry evidence excerpts: attacker code, hardcoded addresses, the
    # sandbox's own canary credential string. Serving that to anything beyond this
    # machine without a password is not a configuration anyone should be able to
    # reach by accident, so binding outward without one stops here rather than
    # starting and hoping the network is friendly.
    if (
        not _is_loopback(args.host)
        and not account_login_enabled()
        and configured_credentials() is None
    ):
        print(
            f"[!] --host {args.host} would serve the reports beyond this machine, and no "
            f"password is set.\n"
            f"    Set {LOGIN_MODE_VARIABLE}=accounts (administrator login), "
            f"{DASHBOARD_PASSWORD_FILE_VARIABLE} or {DASHBOARD_PASSWORD_VARIABLE}, "
            "or bind 127.0.0.1.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    if args.memory_limit_mb and not limit_memory(args.memory_limit_mb):
        print(
            "[!] --memory-limit-mb is not supported on this platform; running uncapped",
            file=sys.stderr,
        )

    log_config = copy.deepcopy(LOGGING_CONFIG)
    log_config["loggers"]["hyena_dashboard_api"] = {
        "handlers": ["default"],
        "level": "INFO",
        "propagate": False,
    }
    uvicorn.run(
        "hyena_dashboard_api.app:create_app",
        host=args.host,
        port=args.port,
        factory=True,
        log_config=log_config,
    )


if __name__ == "__main__":
    main()
