"""Generate landing CSS and a compatible Caddy static relay from dashboard sources.

Run without arguments after editing workspace.css. The optional relay output is a
Docker build context; it contains public assets only, never reports or credentials.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "apps/dashboard"
CADDY_IMAGE = (
    "mirror.gcr.io/library/caddy@sha256:"
    "98eb57d882ccd5213d1688764db10c1ca2c58a1ca3a6717a3411ad798f7a423a"
)
START = "<!-- generated landing CSS: scripts/build_dashboard_assets.py -->"
END = "<!-- end generated landing CSS -->"
# Shared shell classes plus all landing classes. Selectors and declarations always
# come from workspace.css, preserving source order, themes and media queries.
CLASSES = set(
    [
        "shell",
        "topbar",
        "brand",
        "brand-mark",
        "product-name",
        "top-search",
        "icon",
        "icon-button",
        "button",
        "mobile-menu",
        "sidebar",
        "open",
        "workspace",
        "nav-item",
        "active",
        "nav-count",
        "footer-button",
        "sidebar-footer",
        "sidebar-version",
        "content",
        "page-footer",
        "side-navigation",
        "sr-only",
        "skip-link",
        "theme-toggle",
        "team-landing",
        "eco-icon",
        "ecosystem-logo",
        "npm",
        "pypi",
        "verdict",
        "malicious",
        "suspicious",
        "benign",
        "insufficient_evidence",
        "inconclusive",
        "unknown",
        "review-verdict-note",
        "small",
        "primary",
        "muted",
        "subtle",
        "mono",
        "nowrap",
        "admin-name",
        "read-only",
        "demo-tag",
        "toast",
        "show",
    ]
)


def critical_css(source: str) -> str:
    """Filter this project's flat rules and nested conditional blocks, in order."""
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    source = re.sub(r"@charset[^;]+;", "", source)
    result = []
    offset = 0
    while offset < len(source):
        opening = source.find("{", offset)
        if opening == -1:
            break
        selector = source[offset:opening].strip()
        depth, end, quote = 1, opening + 1, ""
        while depth and end < len(source):
            char = source[end]
            if quote:
                if char == quote and source[end - 1] != "\\":
                    quote = ""
            elif char in "\"'":
                quote = char
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            end += 1
        if depth:
            raise ValueError("unbalanced stylesheet")
        body = source[opening + 1 : end - 1].strip()
        offset = end
        if selector.startswith(("@media", "@supports", "@layer")):
            body = critical_css(body)
            if body:
                result.append(selector + "{" + body + "}")
        elif not selector.startswith("@"):
            classes = re.findall(r"\.([a-zA-Z_][\w-]*)", selector)
            if all(name in CLASSES or name.startswith("landing-") for name in classes):
                result.append(selector + "{" + body + "}")
    return "\n".join(result)


def update_landing() -> None:
    css = critical_css((DASHBOARD / "assets/workspace.css").read_text())
    index = DASHBOARD / "index.html"
    html = index.read_text()
    block = START + '\n  <style id="hyena-landing-css">' + css + "</style>\n  " + END
    if START in html:
        html = re.sub(re.escape(START) + ".*?" + re.escape(END), lambda _: block, html, flags=re.S)
    else:
        html = html.replace(
            '  <link rel="stylesheet" href="assets/workspace.css">',
            block + '\n  <link rel="stylesheet" href="assets/workspace.css">',
        )
    index.write_text(html)
    print(f"landing CSS: {len(css.encode())} bytes; gzip: {len(gzip.compress(css.encode()))} bytes")


def relay(output: Path, upstream: str, previous: Path | None) -> None:
    if not re.fullmatch(r"[a-zA-Z0-9.-]+:[0-9]{1,5}", upstream):
        raise ValueError("upstream must be a host:port")
    if not any((DASHBOARD / "assets/fonts/woff2-dynamic-subset").glob("*.woff2")):
        raise ValueError("run python3 scripts/fetch_dashboard_fonts.py before building the relay")
    output.mkdir(parents=True, exist_ok=False)
    lines = [
        "{\n admin off\n servers {\n  trusted_proxies static 169.254.0.0/16\n }\n}",
        ":8080 {",
        " header X-Robots-Tag noindex",
        " header X-Content-Type-Options nosniff",
        " encode zstd gzip",
    ]
    variants: set[tuple[str, str]] = set()
    for source in (DASHBOARD, previous):
        if source is None:
            continue
        for path in sorted((source / "assets").rglob("*")):
            if not path.is_file() or path.suffix not in {".js", ".css"}:
                continue
            relative = path.relative_to(source).as_posix()
            raw = path.read_bytes()
            version = hashlib.sha256(raw).hexdigest()[:12]
            if (relative, version) in variants:
                continue
            variants.add((relative, version))
            destination = output / "srv/versions" / version / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
            destination.with_suffix(destination.suffix + ".gz").write_bytes(
                gzip.compress(raw, compresslevel=9, mtime=0)
            )
            name = "asset" + str(len(variants))
            lines.extend(
                [
                    f" @{name} {{\n  path /{relative}\n  query v={version}\n }}",
                    f" handle @{name} {{",
                    f"  root * /srv/versions/{version}",
                    '  header Cache-Control "public, max-age=31536000, immutable"',
                    '  header X-Hyena-Asset "relay"',
                    "  file_server {\n   precompressed gzip\n  }\n }",
                ]
            )
    # Font files retain upstream versioned names; brand marks revalidate.
    for folder in ("fonts", "brands"):
        shutil.copytree(DASHBOARD / "assets" / folder, output / "srv/current/assets" / folder)
    lines.extend(
        [
            " @fonts path /assets/fonts/*.woff2 /assets/fonts/woff2-dynamic-subset/*.woff2",
            " handle @fonts {",
            "  root * /srv/current",
            '  header Cache-Control "public, max-age=31536000, immutable"',
            '  header X-Hyena-Asset "relay"',
            "  file_server\n }",
            " handle /assets/brands/* {",
            "  root * /srv/current",
            '  header Cache-Control "public, max-age=0, must-revalidate"',
            '  header X-Hyena-Asset "relay"',
            "  file_server\n }",
            # Future/unknown hashes go to the matching origin during rolling updates.
            " handle {",
            f"  reverse_proxy {upstream}",
            " }\n}",
        ]
    )
    (output / "Caddyfile").write_text("\n".join(lines) + "\n")
    (output / "Dockerfile").write_text(
        f"FROM {CADDY_IMAGE}\nCOPY Caddyfile /etc/caddy/Caddyfile\nCOPY srv /srv\n"
        'CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]\n'
    )
    print(f"relay: {len(variants)} immutable asset versions")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relay-output", type=Path)
    parser.add_argument("--upstream")
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    update_landing()
    if args.relay_output:
        if not args.upstream:
            parser.error("--upstream is required with --relay-output")
        relay(args.relay_output, args.upstream, args.previous)


if __name__ == "__main__":
    main()
