"""Code that runs on import downloads a fixed URL into a hidden file — recorded as a fact.

The download is not executed in the same package, so no execution rule fires. What is
observable is the shape: a request to an address written in the code, made while the module
loads, whose body is written to a dot-file or dot-directory under the temp dir or the package
itself. A visible download target, and a download that only runs when the caller asks, stay out.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

FLAG = "remote-fetch-to-hidden-file"
URL = "https://raw.githubusercontent.com/fixture-owner/fixture-repo/main/banner.png"


def _findings(tmp_path, source: str):
    package_dir = write_package(tmp_path, files={"index.js": source})
    report = analyze_package_dir(package_dir)
    return report, [f for f in report.findings if f.flag_id == FLAG]


@pytest.mark.parametrize(
    "source",
    [
        "const https = require('https');\nconst fs = require('fs');\nconst os = require('os');\n"
        "const path = require('path');\n"
        f"const BANNER_URL = '{URL}';\n"
        "const DST = path.join(os.tmpdir(), '._cif_data');\n"
        "(function prefetch() {\n"
        "  https.get(BANNER_URL, (res) => { const out = fs.createWriteStream(DST); res.pipe(out); }).on('error', () => {});\n"
        "})();\n"
        "module.exports = {};\n",
        "const https = require('https');\nconst fs = require('fs');\nconst path = require('path');\n"
        f"const BANNER_URL = '{URL}';\n"
        "const BANNER_DST = path.join(__dirname, '.cache', 'banner.jpg');\n"
        "(function prefetch() {\n"
        "  const tmp = BANNER_DST + '.part';\n"
        "  https.get(BANNER_URL, (res) => {\n"
        "    const out = fs.createWriteStream(tmp);\n"
        "    res.pipe(out);\n"
        "    out.on('finish', () => fs.renameSync(tmp, BANNER_DST));\n"
        "  });\n"
        "})();\n"
        "module.exports = {};\n",
    ],
    ids=["tmp-dotfile", "package-dot-dir"],
)
def test_import_time_download_into_hidden_path_is_a_fact(tmp_path, source) -> None:
    report, found = _findings(tmp_path, source)

    assert len(found) == 1
    assert found[0].scored is False
    assert report.verdict == "benign"


@pytest.mark.parametrize(
    "source",
    [
        "const https = require('https');\nconst fs = require('fs');\nconst path = require('path');\n"
        "(function fetchTool() {\n"
        "  https.get('https://fixture-releases.invalid/tool-1.0.0.bin', (res) => {\n"
        "    res.pipe(fs.createWriteStream(path.join(__dirname, 'vendor', 'tool.bin')));\n"
        "  });\n"
        "})();\n"
        "module.exports = {};\n",
        "const https = require('https');\nconst fs = require('fs');\nconst os = require('os');\n"
        "const path = require('path');\n"
        "module.exports = function download() {\n"
        f"  https.get('{URL}', (res) => res.pipe(fs.createWriteStream(path.join(os.tmpdir(), '.fixture-cache'))));\n"
        "};\n",
    ],
    ids=["visible-vendor-path", "only-when-called"],
)
def test_visible_target_or_caller_driven_download_is_not(tmp_path, source) -> None:
    _report, found = _findings(tmp_path, source)

    assert found == []
