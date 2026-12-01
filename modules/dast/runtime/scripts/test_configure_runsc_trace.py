import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("runtime_config", Path(__file__).with_name("configure_runsc_trace.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RuntimeConfigTest(unittest.TestCase):
    def test_preserves_other_settings_and_both_collectors(self):
        config = {"storage-driver": "vfs", "runtimes": {"other": {"path": "other"}, "runsc-trace": {"path": "/usr/bin/runsc", "runtimeArgs": ["--ignore-cgroups", "--strace-syscalls=chmod", "--pod-init-config=old"]}}}
        updated = module.configure(config, "/repo/npm/sandbox/session.json", "full")
        args = updated["runtimes"]["runsc-trace"]["runtimeArgs"]
        self.assertNotIn("--ignore-cgroups", args)
        self.assertIn("--strace", args)
        self.assertIn("--pod-init-config=/repo/npm/sandbox/session.json", args)
        self.assertFalse(any(arg.startswith("--strace-syscalls") for arg in args))
        self.assertEqual(updated["storage-driver"], "vfs")
        self.assertEqual(updated["runtimes"]["other"], {"path": "other"})
        self.assertEqual(copy.deepcopy(updated), module.configure(updated, "/repo/npm/sandbox/session.json", "full"))

    def test_supplemental_is_the_default(self):
        # A call without --mode ran full and could fill the sandbox VM's disk.
        args = module.configure({}, "/session")["runtimes"]["runsc-trace"]["runtimeArgs"]
        self.assertIn("--strace-syscalls=nanosleep,clock_nanosleep,chmod,fchmod,fchmodat", args)

    def test_the_command_line_defaults_to_supplemental_too(self):
        # The Pod's trace session refresh calls the script without --mode at every start.
        with tempfile.TemporaryDirectory() as root:
            config = Path(root, "daemon.json")
            session = Path(__file__).resolve().parent.parent / "npm" / "sandbox" / "session.json"
            argv = ["configure_runsc_trace.py", "--config", str(config), "--session", str(session),
                    "--slots", "2", "--slot-dir", root, "--slot-table", str(Path(root, "trace-slots"))]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                module.main()
            runtimes = json.loads(config.read_text())["runtimes"]
        for name in ("runsc-trace", "runsc-trace-slot1"):
            self.assertIn("--strace-syscalls=nanosleep,clock_nanosleep,chmod,fchmod,fchmodat", runtimes[name]["runtimeArgs"])

    def test_full_is_asked_for_explicitly(self):
        args = module.configure({}, "/session", "full")["runtimes"]["runsc-trace"]["runtimeArgs"]
        self.assertIn("--strace", args)
        self.assertFalse(any(arg.startswith("--strace-syscalls") for arg in args))

    def test_separate_flag_values_are_replaced_together(self):
        config = {"runtimes": {"runsc-trace": {"path": "/usr/bin/runsc", "runtimeArgs": ["--pod-init-config", "/old", "--debug-log", "/old-logs/", "--ignore-cgroups"]}}}
        args = module.configure(config, "/session")["runtimes"]["runsc-trace"]["runtimeArgs"]
        self.assertNotIn("/old", args)
        self.assertNotIn("/old-logs/", args)
        self.assertNotIn("--ignore-cgroups", args)


    def test_ignore_cgroups_is_removed_in_every_form(self):
        config = {"runtimes": {
            "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--ignore-cgroups=true", "--network=host"]},
            "runsc-trace": {"path": "/usr/bin/runsc", "runtimeArgs": ["--ignore-cgroups", "true", "--platform=systrap"]},
        }}
        updated = module.configure(config, "/session")
        self.assertEqual(updated["runtimes"]["runsc"]["runtimeArgs"], ["--network=host"])
        args = updated["runtimes"]["runsc-trace"]["runtimeArgs"]
        self.assertFalse(any("ignore-cgroups" in arg for arg in args))
        self.assertNotIn("true", args)
        self.assertIn("--platform=systrap", args)

    def test_plain_runsc_without_args_is_left_alone(self):
        updated = module.configure({"runtimes": {"runsc": {"path": "/usr/bin/runsc"}}}, "/session")
        self.assertEqual(updated["runtimes"]["runsc"], {"path": "/usr/bin/runsc"})


if __name__ == "__main__":
    unittest.main()
