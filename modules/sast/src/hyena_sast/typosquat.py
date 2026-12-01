"""Manifest-only typosquat detection against a curated popular-package list.

Why this exists: some malicious packages have **zero** SAST signals — the name is one
edit from a popular name and the entire attack is the name; the payload either isn't in
the artifact or matches no behavior pattern. The name itself is the observable.

Scope is deliberately narrow — edit distance against a fixed list of well-known
names, nothing else:

- No "popular prefix + suffix" heuristic (``chai-set``-style squats). Legitimate
  ecosystems are full of ``react-*``/``lodash-*`` packages; that pattern cannot
  be separated from normal naming without a reputation feed.
- Scoped npm names (``@scope/name``) are exempt. ``@types/lodash`` and
  ``@storybook/react`` are the normal pattern there, and scope-squats attack the
  scope string, which edit distance on the base name cannot see anyway.
- A name that IS on the popular list is exempt — the popular packages themselves
  are not squats.
- PyPI treats ``_``/``.``/``-`` as the same name (PEP 503); a punctuation-only
  variant of a popular PyPI name is the same project, so it is exempt there. On
  npm those are distinct names, so ``cross_env`` vs ``cross-env`` counts.

The result is a CONTEXT/LOW signal: a lead for the LLM and for DAST candidate
combination, never a verdict by itself — same discipline as
``implausible-version``.
"""

from __future__ import annotations

from dataclasses import dataclass

# Curation criteria: well-known names in each ecosystem, plus benign pairs within edit distance 2
# of each other (react/preact etc.), both of which are included. Names on the list are exempt, so
# the larger the list, the fewer "benign but similar to another popular name" false positives and
# the higher the recall. Names shorter than 4 characters are excluded (distance 1 is common by
# chance).
POPULAR_NPM: frozenset[str] = frozenset(
    {
        # Widely known benign package
        "lodash",
        "axios",
        "express",
        "chalk",
        "commander",
        "semver",
        "uuid",
        "dotenv",
        "react",
        "react-dom",
        "vue",
        "debug",
        "minimist",
        "glob",
        "rimraf",
        "mkdirp",
        "yargs",
        "inquirer",
        "prettier",
        "eslint",
        "typescript",
        "webpack",
        "rollup",
        "vite",
        "esbuild",
        "babel-loader",
        "jest",
        "mocha",
        "chai",
        "sinon",
        "supertest",
        "nodemon",
        "ts-node",
        "tslib",
        "zod",
        "yup",
        "joi",
        "ajv",
        "moment",
        "dayjs",
        "date-fns",
        "luxon",
        "classnames",
        "clsx",
        "immer",
        "redux",
        "zustand",
        "recoil",
        "swr",
        "graphql",
        "apollo-server",
        "mongoose",
        "sequelize",
        "knex",
        "mysql2",
        "sqlite3",
        "redis",
        "ioredis",
        "node-fetch",
        "got",
        "superagent",
        "cheerio",
        "jsdom",
        "puppeteer",
        "playwright",
        "socket.io",
        "cors",
        "helmet",
        "morgan",
        "body-parser",
        "cookie-parser",
        "multer",
        "passport",
        "jsonwebtoken",
        "bcrypt",
        "argon2",
        "crypto-js",
        "nanoid",
        "shortid",
        "query-string",
        "url-parse",
        "path-to-regexp",
        "picomatch",
        "fast-glob",
        "chokidar",
        "fs-extra",
        "graceful-fs",
        "archiver",
        "adm-zip",
        "form-data",
        "mime-types",
        "content-type",
        "etag",
        "statuses",
        "http-errors",
        "winston",
        "pino",
        "bunyan",
        "loglevel",
        "signale",
        "listr2",
        "enquirer",
        "prompts",
        "figlet",
        "boxen",
        "cli-table3",
        "columnify",
        "strip-ansi",
        "ansi-styles",
        "supports-color",
        "color-convert",
        "picocolors",
        "kleur",
        "execa",
        "cross-spawn",
        "which",
        # Added: well-known names and protection of near pairs
        "preact",
        "next",
        "nuxt",
        "svelte",
        "angular",
        "jquery",
        "underscore",
        "ramda",
        "bluebird",
        "async",
        "request",
        "gulp",
        "grunt",
        "parcel",
        "tailwindcss",
        "postcss",
        "autoprefixer",
        "sass",
        "less",
        "styled-components",
        "react-router",
        "react-router-dom",
        "redux-thunk",
        "redux-saga",
        "vue-router",
        "vuex",
        "pinia",
        "rxjs",
        "core-js",
        "ethers",
        "web3",
        "hardhat",
        "truffle",
        "electron",
        "discord.js",
        "mongodb",
        "amqplib",
        "kafkajs",
        "bullmq",
        "nodemailer",
        "sharp",
        "jimp",
        "three",
        "chart.js",
        "leaflet",
        "validator",
        "sanitize-html",
        "dompurify",
        "marked",
        "markdown-it",
        "highlight.js",
        "prismjs",
        "moment-timezone",
        "express-session",
        "compression",
        "serve-static",
        "http-proxy-middleware",
        "concurrently",
        "husky",
        "lint-staged",
        "npm-run-all",
        "wait-on",
        "open",
        "opener",
        "dotenv-expand",
        "claude-code",
        "openai",
        "langchain",
    }
)

POPULAR_PYPI: frozenset[str] = frozenset(
    {
        # Widely known benign package
        "requests",
        "urllib3",
        "idna",
        "certifi",
        "charset-normalizer",
        "click",
        "flask",
        "jinja2",
        "markupsafe",
        "werkzeug",
        "itsdangerous",
        "django",
        "fastapi",
        "starlette",
        "uvicorn",
        "pydantic",
        "sqlalchemy",
        "alembic",
        "psycopg2-binary",
        "pymysql",
        "redis",
        "celery",
        "kombu",
        "numpy",
        "pandas",
        "scipy",
        "matplotlib",
        "seaborn",
        "scikit-learn",
        "statsmodels",
        "pillow",
        "opencv-python",
        "beautifulsoup4",
        "lxml",
        "soupsieve",
        "html5lib",
        "pyyaml",
        "toml",
        "tomli",
        "python-dotenv",
        "attrs",
        "cattrs",
        "marshmallow",
        "jsonschema",
        "rich",
        "typer",
        "tqdm",
        "colorama",
        "tabulate",
        "humanize",
        "arrow",
        "pendulum",
        "python-dateutil",
        "pytz",
        "tzdata",
        "packaging",
        "setuptools",
        "wheel",
        "pip-tools",
        "virtualenv",
        "pytest",
        "pytest-cov",
        "coverage",
        "mypy",
        "ruff",
        "black",
        "isort",
        "flake8",
        "pylint",
        "bandit",
        "pre-commit",
        "httpx",
        "aiohttp",
        "websockets",
        "boto3",
        "botocore",
        "google-auth",
        "paramiko",
        "cryptography",
        # Added: well-known names and protection of near pairs
        "tensorflow",
        "torch",
        "keras",
        "transformers",
        "datasets",
        "tokenizers",
        "huggingface-hub",
        "openai",
        "anthropic",
        "langchain",
        "tiktoken",
        "jupyter",
        "notebook",
        "ipython",
        "ipykernel",
        "plotly",
        "bokeh",
        "streamlit",
        "gradio",
        "gunicorn",
        "greenlet",
        "gevent",
        "tornado",
        "sanic",
        "awscli",
        "s3transfer",
        "jmespath",
        "sphinx",
        "mkdocs",
        "poetry",
        "pipenv",
        "hatchling",
        "cython",
        "numba",
        "joblib",
        "networkx",
        "sympy",
        "nltk",
        "spacy",
        "gensim",
        "xgboost",
        "lightgbm",
        "catboost",
        "optuna",
        "mlflow",
        "wandb",
        "loguru",
        "structlog",
        "sentry-sdk",
        "orjson",
        "ujson",
        "simplejson",
        "msgpack",
        "protobuf",
        "grpcio",
        "pyarrow",
        "openpyxl",
        "xlsxwriter",
        "python-docx",
        "pypdf",
        "reportlab",
        "qrcode",
        "faker",
        "factory-boy",
        "freezegun",
        "responses",
        "hypothesis",
        "selenium",
        "scrapy",
        "feedparser",
        "validators",
        "phonenumbers",
        "email-validator",
        "passlib",
        "bcrypt",
        "pyjwt",
        "oauthlib",
        "requests-oauthlib",
        "authlib",
        "python-multipart",
        "watchdog",
        "psutil",
        "distro",
        "platformdirs",
        "appdirs",
        "filelock",
        "cachetools",
        "diskcache",
        "tenacity",
        "backoff",
        "schedule",
        "apscheduler",
        "croniter",
        "dateparser",
        "chardet",
        "python-slugify",
        "inflection",
        "pygments",
        "langchain-openai",
        "langchain-core",
        "langchain-community",
        "llama-index",
        "chromadb",
        "faiss-cpu",
    }
)

_MIN_TARGET_LEN = 4


@dataclass(frozen=True, slots=True)
class TyposquatMatch:
    target: str
    distance: int


def _damerau_levenshtein(a: str, b: str, cap: int) -> int:
    """Restricted Damerau-Levenshtein (adjacent transposition counts as 1)."""

    if abs(len(a) - len(b)) > cap:
        return cap + 1
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        current = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                current[j] = min(current[j], previous2[j - 2] + 1)
        previous2, previous = previous, current
    return previous[len(b)]


def _canonical_pypi(name: str) -> str:
    """PEP 503: ``_``, ``.``, ``-`` runs are one and the same separator."""

    out: list[str] = []
    previous_sep = False
    for ch in name:
        if ch in "-_.":
            if not previous_sep:
                out.append("-")
            previous_sep = True
        else:
            out.append(ch)
            previous_sep = False
    return "".join(out)


def typosquat_match(name: str, ecosystem: str) -> TyposquatMatch | None:
    """Return the closest popular-name near-miss, or None.

    ``ecosystem`` is ``"npm"`` or ``"pypi"``. Distance allowed: 1 for popular
    names shorter than 8 characters, 2 from 8 up. Exemptions per module
    docstring: scoped npm names, exact membership, PyPI punctuation variants.
    """

    candidate = name.strip().lower()
    if len(candidate) < _MIN_TARGET_LEN or candidate.startswith("@"):
        return None
    populars = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    if candidate in populars:
        return None
    if ecosystem == "pypi":
        canonical = _canonical_pypi(candidate)
        if canonical in populars or any(_canonical_pypi(p) == canonical for p in populars):
            return None

    best: TyposquatMatch | None = None
    for popular in populars:
        if len(popular) < _MIN_TARGET_LEN:
            continue
        max_distance = 1 if len(popular) < 8 else 2
        distance = _damerau_levenshtein(candidate, popular, max_distance)
        if 0 < distance <= max_distance and (best is None or distance < best.distance):
            best = TyposquatMatch(target=popular, distance=distance)
            if distance == 1:
                break
    return best
