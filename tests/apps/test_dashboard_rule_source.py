import base64
import gzip
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hyena_dashboard_api.rule_source import (
    comment_free_code,
    decode_snapshot,
    describe_rule,
    keep_current_rule_source,
    report_rule_source,
)

FILES = {
    "rules.py": (
        "from hyena_sast.helpers import matches\n"
        "\n"
        "def scan(value):\n"
        "    if matches(value):\n"
        '        return Finding(rule_id="demo-rule", confidence=0.9)\n'
    ),
    "helpers.py": 'EXPECTED = "windows"\n\ndef matches(value):\n    return value == EXPECTED\n',
}


def snapshot(files=FILES):
    raw = json.dumps(files, sort_keys=True).encode()
    return {
        "schema": "hyena.sast.rule-source.v1",
        "codec": "gzip+base64",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "data": base64.b64encode(gzip.compress(raw)).decode(),
    }


class RuleSourceTests(unittest.TestCase):
    def test_pattern_header_uses_the_pinned_constructor_name(self):
        files = {"patterns.py": 'PATTERNS = (Pattern(id="demo-rule", match="env"),)\n'}
        result = describe_rule(files, "demo-rule")
        section = result["sections"][0]
        self.assertEqual(section["display_title"], "Pattern")
        self.assertEqual(section["title"], "demo-rule · identifier reference")
        self.assertIn('Pattern(id="demo-rule"', section["code"])

    def test_comments_and_docstrings_are_hidden_but_literals_keep_hashes(self):
        source = (
            "def inspect():\n"
            '    """挤岅梩 崸榥 # 櫼挝溘姼 廴楴咔 労梩\n'
            "    哤楌 挤岅 欄\n"
            '    """\n'
            "    # 亀抬 楴椠\n"
            '    pattern = r"a#b"  # 嚤沽 挤岅\n'
            '    return "https://example.invalid/#fragment"\n'
        )
        displayed = comment_free_code(source)
        self.assertNotIn("挤岅", displayed)
        self.assertNotIn("亀抬 楴椠", displayed)
        self.assertIn('pattern = r"a#b"', displayed)
        self.assertIn('return "https://example.invalid/#fragment"', displayed)
        self.assertIn("挤岅梩 崸榥", source)

    def test_unicode_inline_docstring_and_multiline_data_are_preserved(self):
        source = 'def 亀抬(): "挤岅"; return """first\n\n# literal data\nlast""" # comment\n'
        displayed = comment_free_code(source)
        self.assertNotIn("挤岅", displayed)
        self.assertNotIn("# comment", displayed)
        self.assertIn('return """first\n\n# literal data\nlast"""', displayed)
        import ast

        ast.parse(displayed)

    def test_display_transform_does_not_rewrite_the_pinned_source(self):
        files = {
            **FILES,
            "helpers.py": (
                'EXPECTED = "windows#value"\n'
                "\n"
                "def matches(value):\n"
                '    """挤岅 崸榥"""\n'
                "    # 亀抬 挤岅\n"
                "    return value == EXPECTED\n"
            ),
        }
        pinned = snapshot(files)
        report = {
            "sast_signals": {
                "signals": [
                    {
                        "signal_id": "one",
                        "signal_type": "demo-rule",
                        "payload": {"rule_source_snapshot": pinned},
                    }
                ]
            }
        }
        result = report_rule_source(report, "one")
        helper = next(s for s in result["primary_sections"] if s["title"] == "matches")
        self.assertNotIn("挤岅", helper["display_code"])
        self.assertIn("挤岅", helper["code"])
        self.assertEqual(decode_snapshot(pinned), files)

    def test_rule_block_and_transitive_imported_helpers_are_complete(self):
        result = describe_rule(FILES, "demo-rule")
        self.assertTrue(result["mapped"])
        self.assertEqual(
            result["conditions"], [{"title": "Detection condition", "code": "matches(value)"}]
        )
        self.assertEqual(result["sections"][0]["start"], 4)
        self.assertIn("if matches(value):", result["sections"][0]["code"])
        self.assertIn("confidence=0.9", result["sections"][0]["code"])
        helper = next(s for s in result["sections"] if s["title"] == "matches")
        self.assertEqual(helper["display_title"], "matches")
        self.assertEqual(helper["file"], "helpers.py")
        self.assertTrue(helper["core"])
        self.assertTrue(next(s for s in result["sections"] if s["title"] == "EXPECTED")["core"])
        self.assertIn("return value == EXPECTED", helper["code"])
        self.assertTrue(any(s["title"] == "EXPECTED" for s in result["sections"]))
        self.assertEqual(result["files"], FILES)

    def test_loop_rule_includes_its_setup_without_unrelated_sibling_rules(self):
        files = {
            "rules.py": (
                "def check(text):\n"
                "    confirmed = verify(text)\n"
                "    for match in matches(text):\n"
                "        valid = match in confirmed\n"
                '        emit(rule_id="loop-rule", confidence=0.9 if valid else 0.5)\n'
                "    unrelated_other_rule(text)\n"
                "\n"
                "def verify(text):\n"
                "    return set()\n"
            )
        }
        result = describe_rule(files, "loop-rule")
        self.assertIn("confirmed = verify(text)", result["sections"][0]["code"])
        self.assertIn("for match in matches(text)", result["sections"][0]["code"])
        self.assertNotIn("unrelated_other_rule", result["sections"][0]["code"])
        self.assertTrue(next(s for s in result["sections"] if s["title"] == "verify")["core"])

    def test_snapshot_integrity_and_expansion_bound(self):
        self.assertEqual(decode_snapshot(snapshot()), FILES)
        corrupt = snapshot()
        corrupt["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            decode_snapshot(corrupt)
        with self.assertRaises(ValueError):
            decode_snapshot(snapshot({"big.py": "#" * 4_000_001}))

    def test_reported_snapshot_keeps_its_original_producer(self):
        report = {
            "sast_signals": {
                "signals": [{"signal_id": "s1", "signal_type": "demo-rule", "payload": {}}]
            }
        }
        with patch(
            "hyena_dashboard_api.rule_source._current_source_root", side_effect=FileNotFoundError
        ):
            self.assertEqual(report_rule_source(report, "s1")["status"], "unavailable")
        with self.assertRaises(KeyError):
            report_rule_source(report, "not-a-sast-signal")
        signal = report["sast_signals"]["signals"][0]
        signal["payload"]["rule_source_snapshot"] = snapshot()
        signal["producer"] = {"name": "analyzer", "version": "old-version"}
        result = report_rule_source(report, "s1")
        self.assertEqual(result["status"], "available")
        self.assertEqual(result["producer"]["version"], "old-version")
        self.assertEqual(result["sha256"], snapshot()["sha256"])
        self.assertNotIn("files", result)
        self.assertTrue(any(s["kind"] == "enclosing" for s in result["sections"]))

    def test_missing_snapshot_uses_current_source_without_historical_line_numbers(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, code in FILES.items():
                (Path(directory) / name).write_text(code)
            # This statement must only be parsed, never executed by the viewer.
            (Path(directory) / "unrelated.py").write_text('raise RuntimeError("never import")\n')
            report = {
                "sast_signals": {
                    "producer": {"name": "old-analyzer", "version": "old-version"},
                    "signals": [
                        {
                            "signal_id": "s1",
                            "signal_type": "demo-rule",
                            "payload": {"rule_origin": [{"file": "old.py", "line": 999}]},
                        }
                    ],
                }
            }
            before = json.dumps(report, sort_keys=True)
            with patch.dict(os.environ, {"HYENA_DASHBOARD_RULE_SOURCE_DIR": directory}):
                result = report_rule_source(report, "s1")
            self.assertEqual(result["status"], "available")
            self.assertEqual(result["source_kind"], "current")
            self.assertIsNone(result["producer"])
            self.assertNotIn(result["path_basis"], {"recorded", "unmatched_origin"})
            self.assertNotIn("files", result)
            self.assertEqual(json.dumps(report, sort_keys=True), before)

    def test_recorded_source_and_integrity_failure_do_not_use_the_current_fallback(self):
        pinned = snapshot()
        report = {
            "sast_signals": {
                "signals": [
                    {
                        "signal_id": "s1",
                        "signal_type": "demo-rule",
                        "payload": {"rule_source_snapshot": pinned},
                    }
                ]
            }
        }
        with patch("hyena_dashboard_api.rule_source._current_rule_source") as current:
            self.assertEqual(report_rule_source(report, "s1")["source_kind"], "recorded")
            pinned["sha256"] = "0" * 64
            result = report_rule_source(report, "s1")
            self.assertEqual(result["status"], "unavailable")
            self.assertEqual(result["source_kind"], "recorded")
            current.assert_not_called()

    def test_current_source_cache_tracks_edits_and_enforces_the_read_limit(self):
        from hyena_dashboard_api import rule_source

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, code in FILES.items():
                (root / name).write_text(code)
            with patch.dict(os.environ, {"HYENA_DASHBOARD_RULE_SOURCE_DIR": directory}):
                first = rule_source._current_rule_source("demo-rule", None)
                helper = root / "helpers.py"
                prior = helper.stat()
                helper.write_text(FILES["helpers.py"].replace("windows", "linux__"))
                os.utime(helper, ns=(prior.st_atime_ns, prior.st_mtime_ns + 1_000_000_000))
                second = rule_source._current_rule_source("demo-rule", None)
                self.assertNotEqual(first["sha256"], second["sha256"])
                self.assertTrue(any("linux__" in s["code"] for s in second["sections"]))
                self.assertFalse(rule_source._current_rule_source("unknown-rule", None)["mapped"])
                (root / "huge.py").write_text("#" * (rule_source.LIMIT + 1))
                with self.assertRaises(ValueError):
                    rule_source._current_rule_source("demo-rule", None)

    def test_active_ecosystem_source_is_preferred_over_legacy_rule_copy(self):
        files = {**FILES, "legacy.py": FILES["rules.py"]}
        result = describe_rule(files, "demo-rule", preferred_file="rules.py")
        self.assertEqual(result["sections"][0]["file"], "rules.py")

    def test_every_lifecycle_path_is_shown_without_result_construction(self):
        files = {
            "analyzer.py": (
                "from hyena_sast.manifest import extract_install_scripts, has_implicit_node_gyp\n"
                'GYP_SCRIPT_KEY = "gyp:binding"\n'
                "def scan(package_dir, package_json):\n"
                "    install_scripts = extract_install_scripts(package_json)\n"
                "    implicit_node_gyp = has_implicit_node_gyp(package_dir, package_json)\n"
                "    if implicit_node_gyp and not any(name.startswith(GYP_SCRIPT_KEY) "
                "for name in install_scripts):\n"
                '        record(NpmFinding(flag_id="install-lifecycle-trigger", confidence=1.0))\n'
                "    for script_name, command in install_scripts.items():\n"
                '        record(NpmFinding(flag_id="install-lifecycle-trigger", confidence=1.0))\n'
            ),
            "manifest.py": (
                'INSTALL_SCRIPT_KEYS = ("preinstall", "install", "postinstall", "prepare")\n'
                "def extract_install_scripts(package_json):\n"
                '    scripts = package_json.get("scripts", {})\n'
                "    return {key: scripts[key] for key in INSTALL_SCRIPT_KEYS if key in scripts}\n"
                "def has_implicit_node_gyp(package_dir, package_json):\n"
                '    return (package_dir / "binding.gyp").is_file()\n'
            ),
        }
        result = describe_rule(files, "install-lifecycle-trigger", preferred_file="analyzer.py")
        paths = result["inspection_paths"]
        self.assertEqual(len(paths), 2)
        self.assertEqual(
            {p["title"] for p in paths}, {"Install script check", "Automatic node-gyp build"}
        )
        visible = "\n".join(s["code"] for s in paths + result["inspection_checks"])
        for expected in [
            "install_scripts.items()",
            "def extract_install_scripts",
            "def has_implicit_node_gyp",
            "postinstall",
            "prepare",
        ]:
            self.assertIn(expected, visible)
        self.assertNotIn("NpmFinding(", visible)
        self.assertNotIn("confidence=", visible)
        displayed = "\n".join(item["code"] for item in result["display_checks"])
        self.assertIn("def extract_install_scripts", displayed)
        self.assertIn("def has_implicit_node_gyp", displayed)
        self.assertNotIn("install_scripts.items()", displayed)
        self.assertNotIn("package_json =", displayed)

    def test_dynamic_rule_mapping_is_not_invented(self):
        result = describe_rule(FILES, "unknown-rule")
        self.assertFalse(result["mapped"])
        self.assertEqual(result["sections"], [])
        self.assertEqual(result["files"], FILES)

    def test_repeated_signals_reuse_the_pinned_rule_without_caching_producer_identity(self):
        from hyena_dashboard_api import rule_source

        rule_source._describe_snapshot.cache_clear()
        report = {
            "sast_signals": {
                "signals": [
                    {
                        "signal_id": "one",
                        "signal_type": "demo-rule",
                        "producer": {"version": "one"},
                        "payload": {"rule_source_snapshot": snapshot()},
                    },
                    {
                        "signal_id": "two",
                        "signal_type": "demo-rule",
                        "producer": {"version": "two"},
                        "payload": {},
                    },
                ]
            }
        }
        with patch.object(rule_source, "describe_rule", wraps=describe_rule) as describe:
            first = report_rule_source(report, "one")
            second = report_rule_source(report, "two")
        self.assertEqual(describe.call_count, 1)
        self.assertEqual(first["sections"], second["sections"])
        self.assertEqual(second["producer"]["version"], "two")
        rule_source._describe_snapshot.cache_clear()


def _reference_report(digest):
    reference = {"schema": "hyena.sast.rule-source.v1", "codec": "gzip+base64", "sha256": digest}
    return {
        "sast_signals": {
            "signals": [
                {
                    "signal_id": "summary",
                    "signal_type": "sast-summary",
                    "payload": {"rule_source_snapshot": reference},
                },
                {"signal_id": "s1", "signal_type": "demo-rule", "payload": {}},
            ]
        }
    }


class RuleSourceReferenceTests(unittest.TestCase):
    """SAST records only the analyzer digest; the dashboard keeps the source by digest."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.analyzer = self.root / "analyzer"
        self.analyzer.mkdir()
        for name, code in FILES.items():
            (self.analyzer / name).write_text(code)
        self.store = self.root / "rule-sources"
        self.env = patch.dict(
            os.environ,
            {
                "HYENA_DASHBOARD_RULE_SOURCE_DIR": str(self.analyzer),
                "HYENA_RULE_SNAPSHOT_DIR": str(self.store),
            },
        )
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.directory.cleanup()

    def test_the_installed_analyzer_is_kept_under_its_digest(self):
        kept = keep_current_rule_source()
        digest = snapshot()["sha256"]
        self.assertEqual(kept, self.store / f"{digest}.json.gz")
        assert kept is not None
        self.assertEqual(json.loads(gzip.decompress(kept.read_bytes())), FILES)
        before = kept.stat().st_mtime_ns
        keep_current_rule_source()
        self.assertEqual(kept.stat().st_mtime_ns, before)

    def test_a_reference_reads_the_kept_source_after_the_analyzer_changed(self):
        keep_current_rule_source()
        (self.analyzer / "rules.py").write_text("def other():\n    return 1\n")
        result = report_rule_source(_reference_report(snapshot()["sha256"]), "s1")
        self.assertEqual(result["status"], "available")
        self.assertEqual(result["source_kind"], "recorded")
        self.assertEqual(result["sha256"], snapshot()["sha256"])

    def test_a_reference_matching_the_installed_analyzer_needs_no_store(self):
        result = report_rule_source(_reference_report(snapshot()["sha256"]), "s1")
        self.assertEqual(result["status"], "available")
        self.assertFalse(self.store.exists())

    def test_an_unknown_reference_is_unavailable_not_the_current_source(self):
        result = report_rule_source(_reference_report("a" * 64), "s1")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["source_kind"], "recorded")


if __name__ == "__main__":
    unittest.main()
