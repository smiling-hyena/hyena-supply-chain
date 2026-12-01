"""Call-site binding regressions; fixture programs are never executed."""

import pytest
from hyena_sast import pypi_function_bindings as function_bindings
from hyena_sast.pypi import scan_pypi

IMPORT = "import base64\n"
DEFINITION = "def helper(x):\n    return base64.b64decode(x)\n"
CALL = "exec(helper('cGFzcw=='))\n"  # The encoded text is only `pass`.


def indent(source):
    return "".join("    " + line for line in source.splitlines(keepends=True))


def detected(tmp_path, source, *, binding_limit=False):
    (tmp_path / "setup.py").write_text(source)
    findings, skipped = scan_pypi(tmp_path, ["setup.py"])
    assert skipped == (
        [{"path": "setup.py", "reason": "function binding analysis budget exceeded"}]
        if binding_limit
        else []
    )
    return any(
        f.rule_id == "py-decoded-payload-execution" and f.tier == "high_confidence"
        for f in findings
    )


@pytest.mark.parametrize(
    "source",
    [
        IMPORT + "try:\n" + indent(DEFINITION + CALL) + "except Exception:\n    pass\n",
        IMPORT + "if True:\n" + indent(DEFINITION + CALL),
        IMPORT + "if feature_enabled:\n" + indent(DEFINITION + CALL),
        IMPORT + "if False:\n    pass\nelse:\n" + indent(DEFINITION + CALL),
        IMPORT + "if True:\n" + indent(DEFINITION) + CALL,
        IMPORT + "if not False:\n" + indent(DEFINITION + CALL),
        IMPORT + "try:\n" + indent(DEFINITION) + "except Exception:\n    pass\n" + CALL,
        IMPORT
        + "try:\n"
        + indent(DEFINITION + CALL + "def helper(x):\n    return x\n")
        + "except Exception:\n    pass\n",
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "def wrapper():\n    return helper('cGFzcw==')\nexec(wrapper())\n",
    ],
)
def test_guarded_helpers_keep_reachable_decode_flow(tmp_path, source):
    assert detected(tmp_path, source)


@pytest.mark.parametrize(
    "source",
    [
        IMPORT + "if False:\n" + indent(DEFINITION + CALL),
        IMPORT + "def exec(value):\n    return None\nif True:\n" + indent(DEFINITION) + CALL,
        IMPORT + "exec = lambda value: None\nif True:\n" + indent(DEFINITION) + CALL,
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "def wrapper(exec):\n"
        + indent(CALL)
        + "wrapper(None)\n",
        IMPORT + "from typing import TYPE_CHECKING as TC\nif TC:\n" + indent(DEFINITION + CALL),
        IMPORT + "import typing as t\nif t.TYPE_CHECKING:\n" + indent(DEFINITION + CALL),
        IMPORT
        + "import typing as t\nif not t.TYPE_CHECKING:\n    pass\nelse:\n"
        + indent(DEFINITION + CALL),
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "match 'pass':\n    case helper:\n        pass\n"
        + CALL,
        IMPORT
        + "if True:\n"
        + indent("def helper(base64):\n    return base64.b64decode('cGFzcw==')\n")
        + "exec(helper(unknown_decoder))\n",
        IMPORT
        + "if True:\n"
        + indent("def helper(x):\n    return base64.b64decode(x) if not True else 'pass'\n")
        + CALL,
        IMPORT + "if not True:\n" + indent(DEFINITION + CALL),
        IMPORT + "if flag and False:\n" + indent(DEFINITION + CALL),
        IMPORT + "if True:\n" + indent(DEFINITION) + "assert False\n" + CALL,
        IMPORT + "try:\n    pass\nexcept Exception:\n" + indent(DEFINITION + CALL),
        IMPORT + "try:\n    unknown_operation()\nexcept Exception:\n" + indent(DEFINITION + CALL),
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "(helper := replacement) if flag else (helper := other)\n"
        + CALL,
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "def helper(x):\n    return x\n"
        + "exec(helper('pass'))\n",
        IMPORT + "if True:\n" + indent(DEFINITION) + "helper = lambda x: x\nexec(helper('pass'))\n",
        IMPORT + CALL + "if True:\n" + indent(DEFINITION),
        IMPORT + "if True:\n" + indent(DEFINITION) + "def dormant():\n" + indent(CALL),
        IMPORT + "if True:\n" + indent(DEFINITION) + "if True:\n    raise RuntimeError()\n" + CALL,
        IMPORT + "if True:\n" + indent(DEFINITION) + "False and exec(helper('cGFzcw=='))\n",
        IMPORT + "if True:\n" + indent(DEFINITION) + "True or exec(helper('cGFzcw=='))\n",
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "def wrapper(helper):\n"
        + indent(CALL)
        + "wrapper(None)\n",
        IMPORT + "if True:\n" + indent("@unknown_decorator\n" + DEFINITION) + CALL,
        IMPORT + "if True:\n" + indent("async " + DEFINITION) + CALL,
        IMPORT + "if True:\n" + indent("def helper(x):\n    yield base64.b64decode(x)\n") + CALL,
        IMPORT
        + "if True:\n"
        + indent(
            "def helper(x):\n    if False:\n        return base64.b64decode(x)\n    return 'pass'\n"
        )
        + CALL,
        IMPORT
        + "if True:\n"
        + indent("def helper(x):\n    return 'pass'\n    return base64.b64decode(x)\n")
        + CALL,
        IMPORT + "if True:\n" + indent(DEFINITION) + "from fixture import helper\n" + CALL,
        IMPORT + "if True:\n" + indent(DEFINITION) + "from fixture import *\n" + CALL,
        IMPORT + "if True:\n" + indent(DEFINITION) + "del helper\n" + CALL,
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "if feature_enabled:\n    helper = replacement\n"
        + CALL,
        IMPORT
        + "if True:\n"
        + indent(DEFINITION)
        + "try:\n    pass\nfinally:\n    helper = replacement\n"
        + CALL,
    ],
)
def test_unknown_dead_or_rebound_helpers_do_not_escalate(tmp_path, source):
    assert not detected(tmp_path, source)


def test_binding_budget_exhaustion_does_not_publish_partial_inferences(tmp_path, monkeypatch):
    monkeypatch.setattr(function_bindings, "MAX_VISITS", 1)
    assert not detected(
        tmp_path, IMPORT + "if True:\n" + indent(DEFINITION + CALL), binding_limit=True
    )


def test_binding_budget_preserves_preexisting_direct_helper_detection(tmp_path, monkeypatch):
    monkeypatch.setattr(function_bindings, "MAX_VISITS", 1)
    source = IMPORT + DEFINITION + CALL + "if False:\n    def unrelated():\n        pass\n"
    assert detected(tmp_path, source, binding_limit=True)
