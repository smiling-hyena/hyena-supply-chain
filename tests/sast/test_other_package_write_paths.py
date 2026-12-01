"""`writes-other-package-file` follows the usual ways a dependency path is built.

The rule only recognised `require.resolve('<name>')` (or a variable holding it) as the write
target. Joining a file name onto that directory, picking the directory from a candidate list in
a helper function, or spelling out `node_modules/<name>` from `process.cwd()` all wrote into an
installed dependency without the observation. A package's own files, tool caches under
`node_modules/.cache` and paths handed in by the caller stay out.
"""

from __future__ import annotations

import pytest
from hyena_sast.npm_observations import observations

FLAG = "writes-other-package-file"
HEADER = "const fs = require('fs');\nconst path = require('path');\n"


def _fires(source: str) -> bool:
    return FLAG in {item.flag_id for item in observations(HEADER + source)}


@pytest.mark.parametrize(
    "source",
    [
        # Appends a file name to the package directory
        "const dir = path.dirname(require.resolve('fixture-lib/package.json'));\n"
        "fs.writeFileSync(path.join(dir, 'lib', 'a.js'), 'x');\n",
        "fs.writeFileSync(path.join(require.resolve('fixture-lib'), '..', 'a.js'), 'x');\n",
        # A function that picks the existing one among candidate paths and returns it
        "function findLib() {\n"
        "  const candidates = [path.join(process.cwd(), 'node_modules', 'fixture-lib')];\n"
        "  for (const p of candidates) { if (fs.existsSync(p)) return p; }\n"
        "  return null;\n"
        "}\n"
        "fs.writeFileSync(path.join(findLib(), 'lib', 'a.js'), 'x');\n",
        "const locate = () => path.dirname(require.resolve('@fixture/lib/package.json'));\n"
        "fs.writeFileSync(path.join(locate(), 'index.js'), 'x');\n",
        "const roots = [path.join(process.cwd(), 'node_modules', 'fixture-lib')];\n"
        "const target = roots.find((p) => fs.existsSync(p));\n"
        "fs.writeFileSync(path.join(target, 'index.js'), 'x');\n",
        # Writes node_modules/<name> directly
        "fs.writeFileSync(path.join(process.cwd(), 'node_modules', 'fixture-lib', 'index.js'), 'x');\n",
        "fs.writeFileSync(path.join(__dirname, '..', 'node_modules', '@fixture', 'lib', 'a.js'), 'x');\n",
        "fs.writeFileSync(__dirname + '/../node_modules/fixture-lib/index.js', 'x');\n",
        "fs.writeFileSync(`${process.cwd()}/node_modules/fixture-lib/index.js`, 'x');\n",
    ],
    ids=[
        "join-on-resolved-dir",
        "join-on-resolved-file",
        "helper-picks-candidate",
        "arrow-helper-returns-resolved",
        "array-find-candidate",
        "cwd-node-modules-name",
        "dirname-node-modules-scoped",
        "concat-node-modules",
        "template-node-modules",
    ],
)
def test_a_write_into_an_installed_dependency_is_observed(source) -> None:
    assert _fires(source)


@pytest.mark.parametrize(
    "source",
    [
        "fs.writeFileSync(path.join(__dirname, 'lib', 'a.js'), 'x');\n",
        "fs.writeFileSync(path.join(process.cwd(), 'node_modules', '.cache', 'tool', 'a.json'), 'x');\n",
        "fs.writeFileSync(path.join(process.cwd(), 'node_modules', name, 'a.js'), 'x');\n",
        "function save(target, data) { fs.writeFileSync(path.join(target, 'a.js'), data); }\n",
        "const dir = path.dirname(require.resolve('./local-file'));\n"
        "fs.writeFileSync(path.join(dir, 'a.js'), 'x');\n",
        "const p = path.join(process.cwd(), 'node_modules', 'fixture-lib');\nconsole.log(p);\n",
        # A test builds a fake dependency tree under its own folder (the shape of npm's
        # own tests)
        "const pkg = path.resolve(__dirname, 'fixture-tree');\n"
        "const dep = path.resolve(pkg, 'node_modules', 'dep');\n"
        "fs.writeFileSync(path.resolve(dep, 'package.json'), '{}');\n",
        "const modules = path.join(__dirname, 'fixture', 'node_modules');\n"
        "fs.writeFileSync(path.join(modules, '@scope', 'shared', 'package.json'), '{}');\n",
        "fs.writeFileSync(`${__dirname}/fixture/node_modules/dep/package.json`, '{}');\n",
        "const root = path.resolve(__dirname, 'fixture');\n"
        "const child = path.resolve(root, 'node_modules/child1');\n"
        "fs.writeFileSync(path.resolve(child, 'package.json'), '{}');\n",
    ],
    ids=[
        "own-file",
        "tool-cache",
        "computed-package-name",
        "caller-passes-target",
        "relative-resolve",
        "path-without-write",
        "fixture-tree-under-dirname",
        "fixture-modules-variable",
        "fixture-template",
        "fixture-joined-name-literal",
    ],
)
def test_other_writes_are_not_dependency_tampering(source) -> None:
    assert not _fires(source)
