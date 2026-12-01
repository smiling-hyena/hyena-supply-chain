from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("strace_collector", Path(__file__).with_name("gvisor-strace.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def owned_log(container_id):
    return (
        f"I0911 01:00:00.000000 1 main.go:1] Args: [/usr/bin/runsc boot {container_id}]\n"
        "I0911 01:00:01.000000 1 strace.go:570] [ 2: 2] node E nanosleep({Sec: 3, NSec: 0}, 0x0)\n"
    )


class StraceCollectorTest(unittest.TestCase):
    def test_only_new_owned_logs_are_archived_without_deleting_sources(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            cid = "a" * 64
            body = owned_log(cid)
            (source / "old").write_text(body)
            inventory = root / "mark.json"
            module.mark(source, inventory)
            (source / "own").write_text(body)
            (source / "foreign").write_text(body.replace(cid, "b" * 64))
            output = root / "events.jsonl"
            records, matched, sources = module.collect(source, inventory, cid, output)
            self.assertEqual((records, matched), (1, 1))
            self.assertEqual(sources, ["own"])
            records = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["source_file"], "own")
            self.assertTrue(records[0]["time"])
            self.assertEqual(len(list(source.iterdir())), 3)

    def test_multiple_retry_container_logs_are_archived_together(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            inventory = root / "mark.json"
            module.mark(source, inventory)
            first, second = "a" * 64, "b" * 64
            (source / "first").write_text(owned_log(first))
            (source / "second").write_text(owned_log(second))
            output = root / "events.jsonl"

            records, matched, sources = module.collect(source, inventory, [first, second], output)

            self.assertEqual((records, matched), (2, 2))
            self.assertEqual(sources, ["first", "second"])

    def test_year_rollover_uses_recording_reference(self):
        value = module.timestamp("I1231 23:59:59.000000 rest", datetime(2027, 1, 1, tzinfo=timezone.utc))
        self.assertTrue(value.startswith("2026-12-31"))
        self.assertEqual(module.timestamp("bad", datetime.now(timezone.utc)), "")

    def test_missing_directory_is_not_empty_success(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(OSError):
                module.mark(Path(folder) / "missing", Path(folder) / "mark")

    def test_syscall_names_inside_arguments_are_not_selected(self):
        self.assertIsNone(module.SYSCALL.search('strace.go:570] [ 2: 2] node E execve(0x1 /usr/bin/node, ["chmod(x)"])'))

    def test_no_owned_log_is_a_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            inventory = root / "mark"
            module.mark(source, inventory)
            with self.assertRaises(RuntimeError):
                module.collect(source, inventory, "a" * 64, root / "events")

    def test_failed_collection_leaves_no_archive_behind(self):
        # An empty archive would be read downstream as "collected, nothing
        # happened" -- the one confusion this collector exists to prevent.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            inventory = root / "mark"
            module.mark(source, inventory)
            output = root / "events.jsonl"
            with self.assertRaises(RuntimeError):
                module.collect(source, inventory, "a" * 64, output)
            self.assertFalse(output.exists())
            self.assertFalse(output.with_name(output.name + ".partial").exists())

    def test_allow_empty_distinguishes_zero_chmod_from_broken_collection(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            inventory = root / "mark"
            module.mark(source, inventory)
            cid = "a" * 64
            (source / "own").write_text(
                f"I0911 01:00:00.000000 1 main.go:1] Args: [/usr/bin/runsc boot {cid}]\n"
                "I0911 01:00:01.000000 1 strace.go:570] [ 2: 2] node E openat(AT_FDCWD /tmp/x, 0x1)\n"
            )
            output = root / "events.jsonl"
            records, matched, sources = module.collect(
                source, inventory, cid, output, allow_empty=True,
            )
            self.assertEqual((records, matched, sources), (0, 1, ["own"]))
            self.assertTrue(output.exists())
            self.assertEqual(output.read_text(), "")

    def test_status_records_success_and_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            status = root / "status.json"
            module.write_status(status, "collect", True, records=7, matched_files=1)
            written = json.loads(status.read_text())
            self.assertEqual((written["ok"], written["records"], written["matched_files"]), (True, 7, 1))
            self.assertEqual(written["source_files"], [])
            module.write_status(status, "collect", False, error="boom")
            self.assertEqual(json.loads(status.read_text())["ok"], False)

    def _cli(self, logdir, source, *args):
        return subprocess.run(
            [sys.executable, str(Path(__file__).with_name("gvisor-strace.py")), *args, str(logdir), "--source", str(source)],
            capture_output=True, text=True, timeout=60,
        )

    def test_remove_sources_deletes_only_this_containers_archived_logs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            logdir = root / "run"
            logdir.mkdir()
            cid = "a" * 64
            (source / "old").write_text(owned_log(cid))
            self.assertEqual(self._cli(logdir, source, "mark").returncode, 0)
            (source / "own").write_text(owned_log(cid))
            (source / "foreign").write_text(owned_log("b" * 64))

            result = self._cli(logdir, source, "collect", "--container-id", cid, "--remove-sources")

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sorted(p.name for p in source.iterdir()), ["foreign", "old"])
            status = json.loads((logdir / "gvisor-strace-status.json").read_text())
            self.assertEqual((status["ok"], status["removed_files"]), (True, ["own"]))
            archived = [json.loads(line) for line in (logdir / "gvisor-strace.jsonl").read_text().splitlines()]
            self.assertEqual([record["source_file"] for record in archived], ["own"])

    def test_a_failed_collection_removes_nothing(self):
        # No supplemental records and no --allow-empty: the collection fails, so the
        # owned log is still the only copy of whatever went wrong.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            logdir = root / "run"
            logdir.mkdir()
            cid = "a" * 64
            self.assertEqual(self._cli(logdir, source, "mark").returncode, 0)
            (source / "own").write_text(f"I0911 01:00:00.000000 1 main.go:1] Args: [/usr/bin/runsc boot {cid}]\n")

            result = self._cli(logdir, source, "collect", "--container-id", cid, "--remove-sources")

            self.assertNotEqual(result.returncode, 0)
            self.assertEqual([p.name for p in source.iterdir()], ["own"])
            self.assertFalse(json.loads((logdir / "gvisor-strace-status.json").read_text())["ok"])

    def test_without_the_flag_sources_stay(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "shared"
            source.mkdir()
            logdir = root / "run"
            logdir.mkdir()
            cid = "a" * 64
            self.assertEqual(self._cli(logdir, source, "mark").returncode, 0)
            (source / "own").write_text(owned_log(cid))

            self.assertEqual(self._cli(logdir, source, "collect", "--container-id", cid).returncode, 0)

            self.assertEqual([p.name for p in source.iterdir()], ["own"])
            self.assertEqual(json.loads((logdir / "gvisor-strace-status.json").read_text())["removed_files"], [])


if __name__ == "__main__":
    unittest.main()
