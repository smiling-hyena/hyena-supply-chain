# PyPI SAST benchmark method

This page describes how the PyPI static analyzer is benchmarked and which behaviors that work added to the rules.
Measured results are not published. No package is installed, imported or executed during a measurement; only static text
and the AST are analyzed. The corpora and JSONL results are stored only under `data/`, which is excluded from Git.

## Corpus

### Malicious proxy

- Source: DataDog `malicious-software-packages-dataset`
- Commit: `e4321f59e78de05e39dfabf0869c9173844ce16a`
- Scope: the encrypted ZIPs in `samples/pypi`

These are samples that DataDog classified as malicious after human review, but most of them were first found by GuardDog
rules, so they do not represent all malicious PyPI packages. A recall figure measured on this sample is agreement with
this sample, not absolute performance.

For comparison, we reviewed the rule structure of [GuardDog](https://github.com/DataDog/guarddog) at commit
`12d036e755b5baf361a9bd4f65c97e3013864781`. We did not copy per-package or per-campaign IOCs. We took over only the
general principle of combining a capability with a real threat sink.

### Benign proxy

- Source: the top list by downloads over the last 30 days from `hugovk/top-pypi-packages`
- Scope: for the top 1,500 projects, the latest non-yanked sdist, or a universal wheel if there is none
- Packages the safety policy rejects (for example sdists that contain links) or that have no supported distribution file
  of 100 MiB or less are excluded from the measurement and recorded as excluded, not treated as safe

We use the latest versions of popular packages as the benign proxy. This is not a corpus in which every version was
independently verified as safe.

## Safe measurement method

1. First check every path, duplicate path, symlink, file count and total extracted size in the DataDog ZIP.
2. Temporarily extract only `.py`, `.pth`, `.exe`, `setup.cfg`, `pyproject.toml` and the extension-less scripts that a
   Python launcher reachable from the build points to exactly by `__file__`, with permission `0600`. For `.exe`, read
   only the structure header and the static execution path. Only when the single file in the outer ZIP is itself a ZIP
   (a collection wrapper) do we inspect one extra level, applying the same limits to the summed file count and extracted
   size of both.
3. Delete the temporary directory immediately after statically scanning one package.
4. For the benign corpus, verify the size and SHA-256 given by the PyPI JSON API, then extract with the existing
   preparer.
5. Keep only the analysis results as JSONL, and on interruption resume from the completed records.

## Rule changes made from benchmark runs

A rule change is kept only if it raises agreement with the malicious proxy without adding escalations on the benign proxy.
Broad high-confidence rules were tried and discarded because they flagged benign packages. Each change below was
checked against both proxies.

Behaviors the rules cover as a result:

- PowerShell `-EncodedCommand` execution
- The `base64 -d | bash` form
- `curl -F/-T` file upload
- Destinations on `workers.dev`, Discord webhooks, Telegram bots and paste services
- `oast.*` destinations that are not in the general list
- Dynamic execution of a decode result
- `curl` and `wget` executed through a URL variable on the build/import path
- Import-time local function and thread target network execution
- Decode/decompress → `exec` or dynamic import flows split across several statements
- Network response → `exec` or process execution flow
- Local helper decode return value → process execution flow
- Destination list → loop variable → f-string → network call flow
- Requests from `requests.Session`, `httpx.Client`, `aiohttp.ClientSession` and `urllib3.PoolManager`
- Call name normalization for dotted imports without an alias (`import urllib.request`)
- Keep an ordinary runtime GET as context and raise only a request actually passed to a suspicious destination
- Avoid false positives from development secret lookups and the conditional requests of URL/local file dispatchers
- Immediate execution of a dynamic callable built from a `chr` number sequence
- Dynamic builtin alias built with `eval` → later code expression execution
- Decoded destination → URL argument flow
- Whole `os.environ` mapping → URL-encode/request object → network flow
- Separate network URL and body arguments, and avoid false positives from single environment variable lookups
- Prevent parser failure caused by malformed IPv6 URLs
- Prevent recursion exhaustion on deeply concatenated string ASTs
- Track same-scope command variables inside lists and keyword arguments, and partially static f-strings
- Identify remote commands of `curl.exe` and `wget.exe` on Windows
- Normalize the call names of literal `__import__('base64')` and `__import__('zlib')` decode calls
- Identify the structure in which a literal `join(map(chr, [...]))` or generator result goes to a dynamic execution sink
- Connect network→execution inside `NamedTemporaryFile.write(literal_source)` with external tempfile execution
- Quickly exclude files without the required syntax from embedded analysis, to bound cost while keeping the overall
  detection results
- Username, hostname and working path at build/import → network flow
- Separate the flow of a network response → later request body from network-based destination selection
- Avoid false positives from normal per-OS, per-CPU and per-kernel downloads and runtime host telemetry
- Literal and `join(chr(...))` return value of a lambda with no arguments → process command flow
- Keep dynamic lambdas and harmless compiler/version commands as context
- Scoped `connect/send/sendall/sendto` flow of `with socket.socket(...)` and TLS wrappers
- Install-time DNS `sendto` and the raw TLS request flow containing host information
- Avoid false positives from `AF_UNIX`, `AF_LOCAL` and same-named socket variables across functions
- Cross-file build reachability from a registered setup command → local module function
- Prevent build propagation for unregistered commands, functions that are not called, and development or ambiguous
  module paths
- Transitive build reachability from a registered setup command → local import → import-time statement → local function
- Bound the cost of transitive analysis with a module path index and a worklist
- `decrypt` and `decrypt_and_verify` result → dynamic execution value flow such as `exec` and `eval`
- Avoid decrypt-execution false positives from standalone decrypt and same-named variables across functions
- Accumulated reconstruction value of `chr(ord(a) ^ ord(b))` → dynamic execution value flow
- Avoid false positives from ordinary XOR operations and reconstructed values that are not executed
- Reconstructed value in a class definition body → dynamic execution flow, and isolation of same-named variables between
  classes
- Network response inside a bounded literal Python source → nested dynamic execution flow
- Avoid false positives from literal sources that are only `compile`d and from network-only and execution-only sources
- Static analysis of executable import lines in `.pth` startup and of nested literal sources
- Avoid false positives from path-only, comment and network-only `.pth` lines and functions that are not called
- decode→exec flow contained in the `-c` code fragment of a Python interpreter
- Avoid decode→exec text false positives from a plain Python `-c` decode and non-Python commands
- Import-time process launcher → network+process flow of a local Python script pinned to `__file__`
- Avoid cross-file false positives from relative paths, launcher/target functions that are not called, and development
  scripts
- One-level static analysis of a collection wrapper whose only file is a ZIP, and summing the nested extraction budget
- Connect an import/build-reachable `ctypes` loader with a PE, ELF or Mach-O payload disguised as `.py`
- Avoid false positives from normal native extensions, unreachable loaders and same-named local objects, and avoid
  misreading binary with a source regex
- Import-reachable decoded bytes → temporary `.py` binary write → same-path Python execution flow
- Avoid false positives from build, development, unreachable functions, literal scripts and execution of other temporary
  paths
- Identify a scheme-less public IPv4 download in `curl` and `wget` of a build process
- Avoid bare-IP download false positives from loopback, private and documentation IPv4 and `curl -F/-T` uploads
- Bounded literal network+process source of a registered build command → `.py` write/rename → Python execution flow
- Avoid false positives from unregistered commands, execution of other files and network-only embedded sources
- Static `python -m` of a registered build command → reachability of the only local module/package `__main__` script
- Prevent build propagation for dynamic value insertion, external or ambiguous modules, development paths and
  unregistered commands
- Same FD of a connected socket → direct wiring to stdin, stdout and stderr of a literal shell process
- Avoid false positives from unconnected, reassigned and mixed sockets, non-shell processes, plain PIPE/DEVNULL and
  development fixtures
- Real file write, move, copy and download toward the Windows Startup directory at build/import
- Avoid false positives from Startup strings, reads, the general Start Menu, reassigned destinations and unreachable
  runtime functions
- Write to the Unix user home shell startup file by a registered install hook, and character code path restoration
- Avoid persistence false positives from `.zshrc` in a temporary directory, read modes, look-alike file names and
  unreachable writes
- Generative binary first write of PE, ELF and Mach-O literal bytes → same-path process execution flow
- Avoid native payload false positives from append, non-structural headers, other execution paths and unreachable
  functions
- Real DNS callback at build/import that looks up a high-entropy alphanumeric label under a public suffix
- Avoid false positives from ordinary distribution hosts, letters-only long labels, reassignment, and development or
  unreachable DNS lookups
- Cross-file reachability of an imported Thread/Process target that a registered build/import really `.start()`s
- Prevent build propagation for workers that are only created, reassignment before start, unregistered commands and
  development targets
- Import/build reachability of a local function call from the inline lambda of an imported Thread/Process that is really
  `.start()`ed
- Prevent lambda propagation for unstarted and reassigned workers and shadowed namespaces/constructors
- `__file__`-pinned path of a build-reachable Python process → static analysis of an extension-less local script
- Exclude from analysis unreferenced, dynamic and relative execution paths and ordinary extension-less package data
- Build/import-reachable file write to `Library/LaunchAgents/*.plist` in the user home
- Avoid persistence false positives from relative LaunchAgents fixtures, non-plist files and unreachable runtime writes
- Combination of an import-time Discord bot's structured literal token + capture command + `file=` send
- Avoid false positives from environment variable tokens, general bot responses, capture or file send alone, and
  development bots
- Discard the plain keylogging API candidate because of the `GetAsyncKeyState` game input counterexample
- Exact command flow: curl output target → `chmod +x` of the same target → execution of the same target
- Track assignment identity, reachability and branches linking several process calls and a written shell script
- Avoid false positives from download only, different or reassigned targets, upload, Unix socket curl, and unreachable
  or development scripts
- Lower an unreachable runtime decoded dynamic import from high confidence to context, and keep it when import/build
  reaches it
- Propagate the direct local synchronous function call of an executable `.pth` line as real import reachability
- Avoid `.pth` false positives from import-only lines, alias reassignment, ambiguous or development targets, and direct
  async/generator calls
- Trace the only top-level re-export chain of a function that a registered build hook called directly
- Avoid build false positives from reassignment, multiple or ambiguous re-exports, unregistered hooks and direct
  async/generator calls
- Exact path combination of a structure-verified bundled PE with `__file__`-based build/import process execution
- Avoid false positives from a PE's presence alone, wrong headers, other or dynamic execution paths, and unreachable
  runtime native execution
- Direct data flow from hostname, username and working path → a lookup destination including a public DNS suffix
- Avoid false positives from plain DNS, local hostnames, reserved suffixes, reassignment, scope mixing and unreachable
  runtime DNS
- One-step flow from the arguments of a reachable host recon call → the external DNS destination of a local helper
- Prevent taint mixing from helper argument reassignment, unrelated arguments, unreachable tainted calls and a separate
  safe call
- Direct data flow from a `browser_cookie3` value → loop/container/helper → real HTTP upload body
- Avoid false positives from code that only collects cookies, unrelated uploads, reassignment, development paths and
  general container taint
- Limited recovery on an AST syntax error, only for the combination of 3 or more browser sources + `cookie.value` +
  POST/PUT
- Real code execution of a dynamic builtin alias hidden by tuple/list unpack, and tracking of sequential reassignment
- Avoid false positives from uncalled aliases, general callable unpacking, reassignment, function-local shadowing and
  development fixtures
- Combination of a direct dynamic builtin alias inside an executed temporary Python literal with network response
  execution
- Avoid false positives from embedded alias reassignment, local shadowing, unreachable functions and execution of other
  temporary files
- Combination of a builtin `eval`/`exec` alias restored by a literal codec with a static network response execution
  source
- Prevent reassignment, local shadowing, uncalled aliases, unknown codecs, safe sources and broad syntax recovery
- Direct data flow from open/read of sensitive credential files → variables/compression → real request body
- Avoid false positives from path mentions, separate network calls, payload reassignment, and dynamic or reassigned
  module aliases
- Combination of a registered build/import flow's urllib response → binary write → same-path
  `WinExec`/`ShellExecuteA`/`ShellExecuteW` execution
- Avoid false positives from other or reassigned paths, local bytes writes, unregistered commands and mutually exclusive
  branches

## Reproduction commands

```bash
uv run python scripts/benchmark_pypi.py \
  data/datadog-malicious-packages/samples/pypi \
  --output data/sast-benchmark/datadog-e4321f5.jsonl

uv run python scripts/benchmark_pypi_benign.py \
  data/pypi-benign/top-pypi-packages-30-days-current.json \
  --output data/sast-benchmark/benign-top1500.jsonl \
  --limit 1500
```

Neither harness executes package code. The result file also serves as resume state, so running again with the same
`--output` path skips the packages that are already done.
