import re
import shlex
from pathlib import Path
from types import SimpleNamespace

import pytest

from modules.dast.runtime.PyPI.backend.app import collectors

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    "text,prefix,parsed",
    [
        ("", "partial", 0),
        # ARP only, nothing unparsed, nothing dropped: the capture missed nothing, and
        # what it saw is that the package produced no IP traffic. That is an
        # observation, so it is complete -- calling it partial would add a failure to runs
        # that lost nothing.
        ("12:00:00 ARP, Request\n", "success", 0),
        ("12:00:00 IP 192.0.2.1.1234 > 192.0.2.2.80: TCP\n", "success", 1),
        ("12:00:00 IP 192.0.2.1.1234 > 192.0.2.2.80: TCP\n12:00:01 ARP, Reply\n", "success", 1),
        ("12:00:00 IP 192.0.2.1.1234 > 192.0.2.2.80: TCP\n12:00:01 IP malformed\n", "partial", 1),
    ],
)
def test_capture_and_parsed_counts_are_distinct(tmp_path, monkeypatch, text, prefix, parsed):
    capture = tmp_path / "synthetic.pcap"
    capture.write_bytes(b"synthetic header; decoder mocked")
    collector = collectors.PcapCollector("sinkhole", capture)
    monkeypatch.setattr(
        collector,
        "proc",
        SimpleNamespace(
            terminate=lambda: None, communicate=lambda **kw: ("", "0 packets dropped by kernel")
        ),
    )
    monkeypatch.setattr(
        collectors.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=text, stderr=""),
    )
    collector.stop()
    assert collector.status.startswith(prefix)
    assert collector.parsed_packets == parsed
    assert sum(item["packets"] for item in collector.summary()) == parsed
    coverage = collector.observation()
    assert (
        coverage["captured_frames"] == parsed + coverage["arp_frames"] + coverage["unparsed_frames"]
    )
    assert coverage["status"] == ("complete" if prefix == "success" else "partial")


@pytest.mark.parametrize(
    "statistics,dropped,expected",
    [
        ("0 packets dropped by kernel", 0, "complete"),
        ("3 packets dropped by kernel", 3, "partial"),
        ("", None, "partial"),
    ],
)
def test_kernel_loss_or_missing_statistics_cannot_look_complete(
    tmp_path, monkeypatch, statistics, dropped, expected
):
    capture = tmp_path / "synthetic.pcap"
    capture.write_bytes(b"synthetic; decoder mocked")
    collector = collectors.PcapCollector("sinkhole", capture, interface="any")
    monkeypatch.setattr(
        collector,
        "proc",
        SimpleNamespace(terminate=lambda: None, communicate=lambda **kw: ("", statistics)),
    )
    calls = []

    def decode(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout="12:00:00 IP6 2001:db8::1.1234 > 2001:db8::2.80: TCP\n",
            stderr="",
        )

    monkeypatch.setattr(collectors.subprocess, "run", decode)
    collector.stop()
    collector.stop()  # Cleanup is idempotent; counters must not double.
    coverage = collector.observation()
    assert coverage["kernel_dropped"] == dropped
    assert coverage["status"] == expected
    assert coverage["parsed_ip_packets"] == 1
    assert coverage["counts_may_include_interface_duplicates"] is True
    assert calls == [
        (["tcpdump", "-r", str(capture), "-nn"], dict(capture_output=True, text=True, timeout=30))
    ]


@pytest.mark.parametrize("failure", ["timeout", "unavailable", "invalid"])
def test_decoder_failure_is_unavailable_not_no_traffic(tmp_path, monkeypatch, failure):
    capture = tmp_path / "synthetic.pcap"
    capture.write_bytes(b"synthetic; decoder mocked")
    collector = collectors.PcapCollector("sinkhole", capture)
    monkeypatch.setattr(
        collector,
        "proc",
        SimpleNamespace(
            terminate=lambda: None, communicate=lambda **kw: ("", "0 packets dropped by kernel")
        ),
    )

    def decode(*args, **kwargs):
        if failure == "timeout":
            raise collectors.subprocess.TimeoutExpired("tcpdump", 30)
        if failure == "unavailable":
            raise OSError("synthetic decoder unavailable")
        return SimpleNamespace(returncode=1, stdout="", stderr="synthetic invalid capture")

    monkeypatch.setattr(collectors.subprocess, "run", decode)
    collector.stop()
    assert collector.status.startswith("failed")
    assert collector.observation()["status"] == "unavailable"
    assert collector.parsed_packets == 0


def test_an_empty_npm_capture_is_not_reported_as_a_quiet_run(tmp_path: Path) -> None:
    """Many captures held zero packets and nothing said why.

    A pcap with no packets can mean the package never talked or that the capture
    missed what it did. tcpdump reports both numbers on exit, so they are read
    back; a run with no statistics at all is `unknown`, never `complete`, because
    the whole point is to stop reading silence as evidence of quiet.
    """

    from hyena_dast import npm_adapter

    clean = tmp_path / "clean"
    (clean / "run-1").mkdir(parents=True)
    (clean / "run-1" / "network.stats").write_text(
        "12 packets captured\n12 packets received by filter\n0 packets dropped by kernel\n",
        encoding="utf-8",
    )
    observed = npm_adapter.load_packet_observation(clean, "run-1")
    assert observed["status"] == "complete"
    assert observed["captured"] == 12

    lossy = tmp_path / "lossy"
    (lossy / "run-2").mkdir(parents=True)
    (lossy / "run-2" / "network.stats").write_text(
        "40 packets captured\n95 packets received by filter\n55 packets dropped by kernel\n",
        encoding="utf-8",
    )
    assert npm_adapter.load_packet_observation(lossy, "run-2") == {
        "status": "incomplete",
        "captured": 40,
        "received_by_filter": 95,
        "dropped_by_kernel": 55,
    }

    # An older runtime, or a capture killed before it could report.
    assert npm_adapter.load_packet_observation(tmp_path, "missing")["status"] == "unknown"


def test_npm_capture_writes_each_packet_as_it_arrives() -> None:
    """An install runs about a second -- short enough to end with packets still buffered."""

    collector = (REPOSITORY_ROOT / "modules/dast/runtime/npm/collectors/tcpdump.sh").read_text()

    assert "--immediate-mode" in collector
    assert "-U" in collector
    # Statistics are on stderr; discarding it is what left an empty capture unexplained.
    assert "2>&1" not in collector
    assert ".stats" in collector


def test_npm_capture_command_passes_only_the_host_filter() -> None:
    """A stray token after the options joins tcpdump's filter expression.

    A continuation written as the two characters backslash-n instead of backslash
    and a newline made the filter "host <ip> n"; tcpdump refused it and no npm run
    wrote a capture.
    """

    collector = (REPOSITORY_ROOT / "modules/dast/runtime/npm/collectors/tcpdump.sh").read_text()
    joined = re.sub(r"\\\r?\n", " ", collector)
    command = next(line for line in joined.splitlines() if "tcpdump " in line and "sudo" in line)
    argv = shlex.split(command.split(">", 1)[0])
    assert argv[:2] == ["sudo", "-n"] and argv[2] == "tcpdump"
    positional = [
        a
        for i, a in enumerate(argv[3:], 3)
        if not a.startswith("-") and not argv[i - 1].startswith("-")
    ]
    assert positional == ["$FILTER"]
    assert 'FILTER="host $IP"' in collector
    # The front's own traffic is the only thing left out, and only when a front runs.
    assert 'FILTER="host $IP and not (host $FRONT_IP and tcp port 8443)"' in collector
