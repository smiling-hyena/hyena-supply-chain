"""Bounded work and cache lifetime regressions over inert, unexecuted source."""

import ast
import gc
import weakref
from collections import Counter

import pytest
from hyena_sast import pypi
from hyena_sast import pypi_syntax as syntax


def test_large_source_is_parsed_once_during_its_analysis(monkeypatch):
    source = "DESCRIPTION = " + repr("x" * 1_100_000) + "\n"
    parses = 0
    original = ast.parse

    def parsed(*args, **kwargs):
        nonlocal parses
        parses += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(ast, "parse", parsed)
    with syntax.file_analysis(source, "module.py"):
        assert pypi._source_findings("module.py", source, "runtime") == []
        assert pypi._ast_findings("module.py", source, "runtime") == []
    assert parses == 1


def test_file_parse_is_not_reused_for_other_source_or_options():
    with syntax.file_analysis("VALUE = 1\n", "module.py"):
        first = syntax.parse_python("VALUE = 1\n", filename="module.py")
        assert syntax.parse_python("VALUE = 1\n", filename="module.py") is first
        assert syntax.parse_python("VALUE = 2\n", filename="module.py") is not first
        assert syntax.parse_python("VALUE = 1\n", filename="other.py") is not first
        assert (
            syntax.parse_python("VALUE = 1\n", filename="module.py", type_comments=True)
            is not first
        )


def test_file_scope_reuses_parse_errors_and_resets_after_exception(monkeypatch):
    parses = 0
    original = ast.parse

    def parsed(*args, **kwargs):
        nonlocal parses
        parses += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(ast, "parse", parsed)
    with pytest.raises(RuntimeError), syntax.file_analysis("def broken(:", "module.py"):
        for _ in range(3):
            with pytest.raises(SyntaxError):
                syntax.parse_python("def broken(:", filename="module.py")
        raise RuntimeError("fixture")
    assert parses == 1
    assert syntax._FILE_PARSE.get() is None
    assert syntax._FACT_CACHES.get() is None
    assert syntax._ANALYSIS_MEMOS.get() is None
    assert syntax.parse_python("VALUE = 1\n", filename="module.py").body


def test_many_scopes_are_not_evicted_between_passes(monkeypatch):
    source = "\n".join(f"def f{i}(value):\n    return value\n" for i in range(256))
    tree = ast.parse(source)
    visits = Counter()
    original = ast.iter_child_nodes

    def children(node):
        visits[id(node)] += 1
        return original(node)

    monkeypatch.setattr(ast, "iter_child_nodes", children)
    with syntax.file_analysis(source, "module.py"):
        for function in tree.body:
            assert isinstance(function, ast.FunctionDef)
            pypi._scope_nodes(function)
        first_pass = visits.copy()
        for function in tree.body:
            assert isinstance(function, ast.FunctionDef)
            nodes = pypi._scope_nodes(function)
            nodes.clear()
        assert visits == first_pass
        first_function = tree.body[0]
        assert isinstance(first_function, ast.FunctionDef)
        assert pypi._scope_nodes(first_function)


def test_structural_fact_budget_does_not_change_traversal(monkeypatch):
    monkeypatch.setattr(syntax, "_MAX_FILE_FACT_ITEMS", 10)
    tree = ast.parse("\n".join(f"v{i} = {i}" for i in range(30)))
    expected = tuple(ast.walk(tree))
    with syntax.file_analysis("", "module.py"):
        assert syntax.ast_nodes(tree) == expected
        assert syntax.ast_nodes(tree) == expected
        cache = syntax._FACT_CACHES.get()
        assert cache is not None
        assert cache.items <= 10


def test_scan_releases_ast_and_mutable_analysis_caches(tmp_path, monkeypatch):
    source = 'import os\nif False:\n    token = os.getenv("GH_TOKEN")\n'
    (tmp_path / "module.py").write_text(source)
    references = []
    original = ast.parse

    def parsed(*args, **kwargs):
        tree = original(*args, **kwargs)
        references.append(weakref.ref(tree))
        return tree

    monkeypatch.setattr(ast, "parse", parsed)
    pypi.scan_pypi(tmp_path, ["module.py"])
    gc.collect()
    assert references and all(reference() is None for reference in references)
    assert syntax._ANALYSIS_MEMOS.get() is None


@pytest.mark.parametrize("reverse", [False, True])
def test_return_origin_propagation_rechecks_only_dependents(monkeypatch, reverse):
    count = 80
    definitions = [f"def f{i}():\n    return f{i + 1}()\n" for i in range(count - 1)]
    definitions.append(f'def f{count - 1}():\n    return base64.b64decode("eA==")\n')
    if reverse:
        definitions.reverse()
    source = "import base64\n" + "\n".join(definitions)
    evaluations = 0
    original = pypi._expression_taints

    def counted(*args, **kwargs):
        nonlocal evaluations
        evaluations += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(pypi, "_expression_taints", counted)
    with syntax.file_analysis(source, "module.py"):
        tree = syntax.parse_python(source, filename="module.py")
        summaries = pypi._function_taint_summaries(tree, {"base64": "base64"}, frozenset())
    assert all("decoded" in summaries[f"f{i}"] for i in range(count))
    assert evaluations <= count * 3


def test_recursive_return_origins_still_converge():
    source = (
        "import base64\ndef first():\n    return second()\n"
        'def second():\n    return first() + base64.b64decode("eA==")\n'
    )
    with syntax.file_analysis(source, "module.py"):
        tree = syntax.parse_python(source, filename="module.py")
        summaries = pypi._function_taint_summaries(tree, {"base64": "base64"}, frozenset())
    assert "decoded" in summaries["first"]
    assert "decoded" in summaries["second"]


@pytest.mark.parametrize("reverse", [False, True])
def test_parameter_origin_propagation_preserves_live_round_order(reverse):
    definitions = [
        f"def f{i}(value):\n    f{i + 1}(base64.b64decode(value))\n" for i in range(20)
    ] + ["def f20(value):\n    return value\n"]
    if reverse:
        definitions.reverse()
    source = "import base64\n" + "\n".join(definitions) + '\nf0(base64.b64decode("eA=="))\n'
    with syntax.file_analysis(source, "module.py"):
        tree = syntax.parse_python(source, filename="module.py")
        aliases = {"base64": "base64"}
        summaries = pypi._function_taint_summaries(tree, aliases, frozenset())
        parameters = pypi._local_function_parameter_taints(tree, aliases, frozenset(), summaries)
    assert all("decoded_literal" in parameters[f"f{i}"]["value"] for i in range(21))
