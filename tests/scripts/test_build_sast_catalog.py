"""Keep the public rule catalog tied to the source without running collected code."""

from scripts.build_sast_catalog import OUTPUT, SOURCE, build_catalog, render_catalog


def test_checked_in_catalog_matches_current_source():
    assert OUTPUT.read_text(encoding="utf-8") == render_catalog()


def test_catalog_covers_rule_declarations_branches_and_metadata():
    rules = {rule["id"]: rule for rule in build_catalog()["rules"]}
    assert "sast-summary" not in rules
    assert rules["reads-env-vars"]["ecosystems"] == ["npm"]
    assert rules["py-reads-secret-env"]["ecosystems"] == ["pypi"]
    assert set(rules["py-reads-secret-env"]["severities"]) == {"high", "low"}
    assert rules["registry-history"]["ecosystems"] == ["npm", "pypi"]
    for rule_id in (
        "py-build-command-execution",  # Conditional rule ID.
        "py-process-execution",
        "py-ephemeral-tunnel-endpoint",  # ID assigned before constructing a Finding.
        "credential-flows-to-network",  # ID passed through a helper.
        "install-lifecycle-trigger",  # Multiple generators share one ID.
        "sast-scan-time-budget-exceeded",  # Coverage is distinct from detection.
    ):
        assert rule_id in rules
    assert len(rules["install-lifecycle-trigger"]["sources"]) == 2
    for rule in rules.values():
        for origin in rule["sources"]:
            assert (SOURCE / origin["file"]).is_file()
            assert origin["line"] > 0
