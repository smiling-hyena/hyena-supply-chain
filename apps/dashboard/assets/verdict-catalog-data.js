// Generated from modules/llm/src/hyena_llm/semantic.py. Do not edit by hand.
window.HyenaVerdictCatalogData = {
 "policy": "hyena-verdict-consistency-v62",
 "basis": "main a1741ff",
 "file": "modules/llm/src/hyena_llm/semantic.py",
 "kinds": {
  "data_exfiltration": "Data exfiltration",
  "download_and_execute": "Download and execute",
  "hidden_execution": "Hidden code execution",
  "shell_with_network": "Shell execution with network",
  "self_propagation": "Self-propagation",
  "out_of_band_listener": "Out-of-band listener host",
  "standalone_static_shape": "Standalone risky shape",
  "consistency": "Verdict consistency (downgrade, confirm benign, risk score)"
 },
 "ecosystems": {
  "both": "Both",
  "npm": "npm only",
  "pypi": "PyPI only"
 },
 "rules": [
  {
   "id": "PYPI_TYPED_INSTALL_HOOK_SENSITIVE_EXFIL",
   "order": 1,
   "group": "malicious",
   "title": "Sensitive data exfiltration chain in a PyPI install hook",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "A trusted SAST signal links the install hook, the call path, the sensitive source and the network sink through the AST.",
   "note": "PyPI only.",
   "version": "v1",
   "line": 1718,
   "ecosystem": "pypi"
  },
  {
   "id": "PYPI_BUILD_TIME_MACHINE_EXFIL",
   "order": 2,
   "group": "malicious",
   "title": "Machine information exfiltration at build time",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "Code run by the build puts host reconnaissance data or an environment snapshot into a network request.",
   "note": "PyPI only.",
   "version": "v29",
   "line": 5237,
   "ecosystem": "pypi"
  },
  {
   "id": "PYPI_WRITE_TO_TUNNEL_OR_COLLECTOR",
   "order": 3,
   "group": "malicious",
   "title": "Sent to an ephemeral tunnel or request collector",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "A request graded as exfiltration writes to an ephemeral tunnel or request collector named in the same file.",
   "note": "PyPI only.",
   "version": "v29",
   "line": 5247,
   "ecosystem": "pypi"
  },
  {
   "id": "DAST_OBSERVED_HARDCODED_IP_EXFIL",
   "order": 4,
   "group": "malicious",
   "title": "Connection to a fixed IP address observed",
   "kind": "data_exfiltration",
   "evidence": [
    "dynamic"
   ],
   "condition": "The sandbox observed the package code run and connect to a fixed IP address that was not resolved through DNS.",
   "note": "Connections and executed code from the sandbox or dependencies are not counted as the package's own (v60). The actor marking left by the extractor is checked first, and package code running inside the require probe is still the package's. Excluded when only empty GETs go to private LAN addresses (10/8, 172.16/12, 192.168/16) and no value planted by the sandbox was carried. 169.254.169.254, public IPs, and connections with no HTTP record are left as they are (v61).",
   "version": "v6",
   "line": 3962,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_SELF_PROPAGATION",
   "order": 5,
   "group": "malicious",
   "title": "Self-propagation (npm publish) observed",
   "kind": "self_propagation",
   "evidence": [
    "dynamic",
    "static"
   ],
   "condition": "The package calls npm publish from its own code, not from a package.json release script (static signal), and its own execution was observed.",
   "note": "Calls from release scripts are excluded. The sandbox's own records alone do not satisfy it (v39). A module load or call probe alone does not satisfy it either; a process started by the package must be observed (v57).",
   "version": "v8",
   "line": 3998,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE",
   "order": 6,
   "group": "malicious",
   "title": "Execution of obfuscated communication code",
   "kind": "hidden_execution",
   "evidence": [
    "dynamic",
    "static"
   ],
   "condition": "The package's own execution was observed, and static analysis found both obfuscation in the published code and an outbound HTTP sink.",
   "note": "Not confirmed when 20 or more files are obfuscated, the network sink is outside those files, and no network activity from the package was observed (a whole product obfuscated for licensing). A record of Node failing while loading a dependency is not counted as execution, but if package network activity is seen, it stays as is (v61).",
   "version": "v12",
   "line": 4065,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_DROP_THEN_EXEC",
   "order": 7,
   "group": "malicious",
   "title": "Execution of downloaded content",
   "kind": "download_and_execute",
   "evidence": [
    "dynamic"
   ],
   "condition": "Execution of decoded or downloaded content was observed, together with behavior that normal build steps do not show.",
   "note": "If the runtime recorded the origin of what eval executed, the decision depends on whether it actually connects to the decoded content; a literal eval written in a file is excluded. Without a line number, the decode and the execution are not treated as the same place (v60). Base64 decoding of binary assets (wasm, PNG, JPEG, GIF, RIFF, woff, TTF/OTF) is not treated as a payload, and an empty `Function('')` is not treated as execution (v61).",
   "version": "v5",
   "line": 4158,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK",
   "order": 8,
   "group": "malicious",
   "title": "External communication after shell execution",
   "kind": "shell_with_network",
   "evidence": [
    "dynamic"
   ],
   "condition": "The package was observed starting a shell and sending a request to a destination outside its own package registry.",
   "note": "Traffic that goes only to the package's own registry is excluded. Excluded when all destinations are well-known services such as registries, release hosts, AI inference APIs, HTTPDNS, official install scripts, public CDNs, Google sign-in, NuGet, and connectivity checks, and nothing leaked (v57). Telemetry SaaS, api.github.com, and model hubs allow writes, so they are not covered by this exception. Requests that carried no value planted by the sandbox and go to registries, releases, AI APIs (and sign-in hosts such as platform.claude.com), well-known services, shared utilities, or the own domain of a publisher with an established history are treated as explained requests and removed before judging. Requests in old reports with no planted-value record are not treated as explained (v61). The package's own shell is required, not the shell count in the summary, and both the verdict and the citation must be a captured request (one received by the sinkhole); a connection attempt is not cited (v60). Excluded when traffic goes only to an own domain whose registered domain starts with the package name, unless there is exfiltration evidence (v60).",
   "version": "v6",
   "line": 4198,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK_ATTEMPT",
   "order": 9,
   "group": "malicious",
   "title": "External connection attempt after shell execution",
   "kind": "shell_with_network",
   "evidence": [
    "dynamic"
   ],
   "condition": "The package started a shell, loaded a sensitive module, then tried to connect to a destination outside its own registry. This holds even if the sinkhole did not receive the request body.",
   "note": "Loopback connections are excluded regardless of port (v49). Excluded when all destinations are well-known services and nothing leaked (v57). The package's own shell is required, not the shell count in the summary. The same applies to the exception for an own domain starting with the package name (v60). Explained requests (same criteria as above) are also removed from attempts (v61).",
   "version": "v10",
   "line": 4273,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_SHELL_SPAWN_WITH_STATIC_NETWORK_SINK",
   "order": 10,
   "group": "malicious",
   "title": "Shell execution with a static network sink",
   "kind": "shell_with_network",
   "evidence": [
    "dynamic",
    "static"
   ],
   "condition": "A shell was observed starting and a sensitive module being loaded, static analysis found an external HTTP sink in the executed code, and it also found a destination or reconnaissance evidence (webhook-bin, ip-discovery-service, http-to-public-ip, http-module-exfil). It holds even if the network was not reached during execution.",
   "note": "Excluded when all destinations are well-known services and nothing leaked (v57). credential-flows-to-network has not counted as evidence since v56: it could not be told apart from an API client sending its own key to that service and raised false positives. The package's own shell is required, not the shell count in the summary, and the destination and reconnaissance signals must be in executed code or in the same file as the sink (v60).",
   "version": "v15",
   "line": 4387,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK",
   "order": 11,
   "group": "malicious",
   "title": "Environment variable enumeration followed by communication",
   "kind": "data_exfiltration",
   "evidence": [
    "dynamic"
   ],
   "condition": "The package was observed enumerating all environment variables and then showing network activity within the correlation time window.",
   "note": "Copying the environment to pass to a child process is not counted as enumeration (v51). Accepted if the child starts within 1 second (widened from 100 ms in v60), and not accepted if the same process sent a request afterward.",
   "version": "v5",
   "line": 4451,
   "ecosystem": "npm"
  },
  {
   "id": "DAST_OBSERVED_SENSITIVE_READ_TO_NETWORK",
   "order": 12,
   "group": "malicious",
   "title": "Sensitive path read followed by communication",
   "kind": "data_exfiltration",
   "evidence": [
    "dynamic"
   ],
   "condition": "The same run read a sensitive path and had network activity.",
   "note": "",
   "version": "v5",
   "line": 4489,
   "ecosystem": "pypi"
  },
  {
   "id": "PYPI_INSTALL_BEACON_TO_LITERAL_ADDRESS",
   "order": 13,
   "group": "malicious",
   "title": "Machine information sent to a fixed address at install time",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "A file run at install time sends machine identification data to a fixed address. The destination must be an address, not a name, and machine information must be collected.",
   "note": "PyPI only.",
   "version": "v26",
   "line": 4516,
   "ecosystem": "pypi"
  },
  {
   "id": "DAST_OBSERVED_BUILD_SHELL_OR_DOWNLOADER",
   "order": 14,
   "group": "malicious",
   "title": "Shell or download process during build",
   "kind": "download_and_execute",
   "evidence": [
    "dynamic"
   ],
   "condition": "The PyPI runtime observed a shell or download process running during the build or install. Normal builds do not do this, and no network destination is required.",
   "note": "Commands that ask which devices can build (for example GPU device queries) are excluded.",
   "version": "v10",
   "line": 4540,
   "ecosystem": "pypi"
  },
  {
   "id": "SAST_HIGH_CONFIDENCE_TIER_CHAIN",
   "order": 15,
   "group": "malicious",
   "title": "High-confidence static analysis grade",
   "kind": "standalone_static_shape",
   "evidence": [
    "static"
   ],
   "condition": "Static analysis rated a shape that is risky by itself, with no destination (reverse shell, piped install script, encoded payload execution and similar), at the top confidence grade.",
   "note": "When a runtime CLI that is not an install hook only downloads a vendor's official installer with `curl | sh`, it is not treated as a chain. The path is pinned too (ollama.com/install.sh, tailscale.com/install.sh, claude.ai/install.sh, and the official installer list in static analysis); lookalike domains or other downloads appended afterward are left as they are. A bare `curl | bash` with no argument and `/dev/tcp/` with no host or port are sentences like security prompt examples, so they are not treated as a chain (v61).",
   "version": "v14",
   "line": 5262,
   "ecosystem": "both"
  },
  {
   "id": "NPM_INSTALL_TO_SENSITIVE_NETWORK_SINK",
   "order": 16,
   "group": "malicious",
   "title": "Sensitive data sent from an install hook target file",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "The file an install hook points to contains both a sensitive source and a network sink.",
   "note": "Excluded when the only destination confirmed in execution is the package's own registry (not excluded if nothing was observed). Reading platform information is not treated as a sensitive source (v24), and install-time measurement that sends only what it discloses is excluded. A file whose existence the hook command only checks (`existsSync('x.js')`) is not treated as a target file (v59). npm only.",
   "version": "v1",
   "line": 5350,
   "ecosystem": "npm"
  },
  {
   "id": "NPM_INSTALL_TO_DOWNLOAD_AND_PROCESS_EXECUTION",
   "order": 17,
   "group": "malicious",
   "title": "Download and execution in an install hook target file",
   "kind": "download_and_execute",
   "evidence": [
    "static"
   ],
   "condition": "The file an install hook points to contains both a download command (URL) and process execution.",
   "note": "Excluded when the only destination confirmed in execution is the package's own registry. If every download URL is an official installer or a well-known distribution host (astral.sh, bun.sh, rustup, etc.), it is not counted as a download; if any other URL exists, it stays as is. A file whose existence is only checked is not treated as a target (v59). npm only.",
   "version": "v1",
   "line": 5374,
   "ecosystem": "npm"
  },
  {
   "id": "NPM_INLINE_LIFECYCLE_DOWNLOAD_EXECUTION",
   "order": 18,
   "group": "malicious",
   "title": "Download and execution in an install command",
   "kind": "download_and_execute",
   "evidence": [
    "static"
   ],
   "condition": "The install hook command itself contains a remote URL and process execution.",
   "note": "npm only.",
   "version": "v5",
   "line": 4582,
   "ecosystem": "npm"
  },
  {
   "id": "NPM_INLINE_LIFECYCLE_SENSITIVE_EXFIL",
   "order": 19,
   "group": "malicious",
   "title": "Sensitive data sent from an install command",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "The install hook command itself reads a sensitive source and sends it to a network sink.",
   "note": "npm only.",
   "version": "v5",
   "line": 4591,
   "ecosystem": "npm"
  },
  {
   "id": "NPM_OBFUSCATED_SENSITIVE_EXFIL_FILE",
   "order": 20,
   "group": "malicious",
   "title": "Sensitive data sent from an obfuscated file",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "One file contains a sensitive source, an encoded payload, a remote URL and a network sink.",
   "note": "npm only. Functions that assemble URLs, templates such as `https://${host}` and `/bot${token}`, `000/xxx` placeholders and documentation IPs, and lists of three or more domains are not counted as exfiltration destinations (v57). A data flow of a secret going to the network must be traced in the same file (a credential or sensitive file flow signal, or a flow with a destination); a secret and a host being close together is not enough (v60).",
   "version": "v5",
   "line": 4715,
   "ecosystem": "npm"
  },
  {
   "id": "PYPI_INSTALL_HOOK_TO_SENSITIVE_NETWORK_SINK",
   "order": 21,
   "group": "malicious",
   "title": "Sensitive data sent from a PyPI install hook module",
   "kind": "data_exfiltration",
   "evidence": [
    "static"
   ],
   "condition": "A module called by name from a custom install hook reads a sensitive source in the same place and sends it to an exfiltration destination.",
   "note": "PyPI only.",
   "version": "v1",
   "line": 5216,
   "ecosystem": "pypi"
  },
  {
   "id": "OAST_LISTENER_DOMAIN_LITERAL",
   "order": 22,
   "group": "malicious",
   "title": "Out-of-band interaction receiver domain",
   "kind": "out_of_band_listener",
   "evidence": [
    "static"
   ],
   "condition": "The package code names an out-of-band interaction receiver domain, that is, a host that only records that a machine connected to it.",
   "note": "Evaluated last, so a package explained by another rule keeps that rule's name. Evidence from PyPI development code is excluded (v51). A wildcard such as `*.oastify.com` is treated as a blank and not counted as a domain (v61).",
   "version": "v42",
   "line": 5401,
   "ecosystem": "both"
  },
  {
   "id": "CLI_TOOL_RULE_NEEDS_EXFILTRATION",
   "order": 23,
   "group": "record",
   "title": "Command-line tools are not confirmed without exfiltration evidence",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "A malicious-confirmation rule matched, but the package is an npm command-line tool (it has a `bin` entry point and no install hook), the model's raw verdict is not malicious, and the sandbox has no exfiltration evidence (a collection domain, a raw IP connection, a request carrying decoy or host information, or a decoy key sent outside its official service). In this case the rule does not confirm malicious; it only records which rule matched, and the verdict stays at the model's label (usually suspicious). It does not apply to rules about running obfuscated communication code.",
   "note": "",
   "effect": "Keep label, record confirmation hold",
   "version": "v58",
   "line": 335,
   "ecosystem": "both"
  },
  {
   "id": "UNCITED_SUSPICIOUS_TO_INSUFFICIENT_EVIDENCE",
   "order": 24,
   "group": "downgrade",
   "title": "Suspicious verdict downgraded for lack of citations",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "The model answered suspicious and cited no evidence signal ID. The risk score is lowered to 0.49 or below.",
   "note": "",
   "effect": "Suspicious → insufficient evidence",
   "version": "v2",
   "line": 375,
   "ecosystem": "both"
  },
  {
   "id": "LOW_CONFIDENCE_SUSPICIOUS_TO_INSUFFICIENT_EVIDENCE",
   "order": 25,
   "group": "downgrade",
   "title": "Suspicious verdict with confidence 0 downgraded",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "The model reported the confidence of a suspicious verdict as 0 (0.01 or below).",
   "note": "",
   "effect": "Suspicious → insufficient evidence",
   "version": "v2",
   "line": 377,
   "ecosystem": "both"
  },
  {
   "id": "GROUNDED_LEGITIMATE_CONTEXT_TO_BENIGN",
   "order": 26,
   "group": "downgrade",
   "title": "Benign confirmed for legitimate context",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "Every cited signal is an expected context or limited to development code, and the model explicitly explained a legitimate purpose. Not applied if the model's probability score is 0.45 or higher. The risk score is lowered to 0.2 or below.",
   "note": "",
   "effect": "Suspicious → benign",
   "version": "v2",
   "line": 423,
   "ecosystem": "both"
  },
  {
   "id": "EXPLAINED_CAPABILITIES_TO_BENIGN",
   "order": 27,
   "group": "downgrade",
   "title": "Benign confirmation for explained capabilities",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "The model answered suspicious and every signal it cited is explained. The evidence that explains them: low-risk capability signals outside install hooks, harness and dependency records, and traffic going only to registries, release hosts, model hubs, an AI provider for its own key, HTTPDNS, or the own domain of a publisher with an established history. Does not apply if the report has a strong static grade (exfiltration, credential, high-confidence, evasion), dependency delivery or typosquat, a collection domain or raw IP connection, or a request carrying decoys or host information, or if a cited signal points toward suspicious. Also does not apply if a source and sink are cited as a pair, only process execution is cited, or the home directory and another source were read together. Does not apply if a signal that is both source and sink (for example, a credential-to-network flow) is cited (v59). Does not apply if the model's probability score is 0.85 or higher (v59). Risk is lowered to 0.2 or below.",
   "note": "",
   "effect": "Suspicious → benign",
   "version": "v57",
   "line": 456,
   "ecosystem": "both"
  },
  {
   "id": "EXPLAINED_CAPABILITIES_TO_INSUFFICIENT_EVIDENCE",
   "order": 28,
   "group": "downgrade",
   "title": "Suspicion cleared for explained capabilities",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "Same conditions as the rule above, but the model's probability score is 0.45 or higher and below 0.85. It is not confirmed as benign; it is set to insufficient evidence and taken off the review queue. Risk is lowered to 0.49 or below.",
   "note": "",
   "effect": "Suspicious → insufficient evidence",
   "version": "v57",
   "line": 458,
   "ecosystem": "both"
  },
  {
   "id": "REGISTRY_ESTABLISHED_HISTORY_TO_BENIGN",
   "order": 29,
   "group": "downgrade",
   "title": "Benign confirmed from established registry history",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "SAST has no findings beyond weak hints, DAST was not selected or left no observation, and the registry history meets the set criteria. This is evidence about the history, not the code.",
   "note": "",
   "effect": "Insufficient evidence → benign",
   "version": "v17",
   "line": 497,
   "ecosystem": "both"
  },
  {
   "id": "INSTALL_HOOK_RUNS_MISSING_FILE_TO_SUSPICIOUS",
   "order": 30,
   "group": "downgrade",
   "title": "Runs a file the install hook lacks",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "An install hook runs a file that is not in the package (manifest-missing-hook-target) and the model answered insufficient evidence. Publishers with an established registration history are excluded. It is not confirmed as malicious; it is set to suspicious and put on the review queue. Risk 0.6 or higher, confidence 0.5 or higher.",
   "note": "",
   "effect": "Insufficient evidence → suspicious",
   "version": "v59",
   "line": 531,
   "ecosystem": "both"
  },
  {
   "id": "UNVERIFIED_MALICIOUS_DOWNGRADE",
   "order": 31,
   "group": "downgrade",
   "title": "Malicious verdict downgraded for lack of a confirming rule",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "No malicious-confirmation rule matched, but the model answered malicious. With a citation it is lowered to suspicious, without one to insufficient evidence, and risk is capped at 0.79 or below.",
   "note": "",
   "effect": "Malicious → suspicious or insufficient evidence",
   "version": "v2",
   "line": 564,
   "ecosystem": "both"
  },
  {
   "id": "HIGH_PROBABILITY_SCORE_SUSPICIOUS_PRIORITY",
   "order": 32,
   "group": "adjust",
   "title": "Raise review priority for a high probability score",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "If a verdict that stays suspicious has a probability score of 0.85 or higher, the risk score and confidence are raised to increase review priority. It is not raised to malicious.",
   "note": "",
   "effect": "Label kept · risk score raised",
   "version": "v3",
   "line": 587,
   "ecosystem": "both"
  },
  {
   "id": "SUSPICIOUS_RISK_BELOW_VERIFIED_MALICIOUS",
   "order": 33,
   "group": "adjust",
   "title": "Risk score cap for suspicious",
   "kind": "consistency",
   "evidence": [
    "verdict"
   ],
   "condition": "If there is no confirmed dangerous chain, the risk score of a suspicious verdict is capped at 0.89, which keeps it below the floor for confirmed malicious (0.9). The model's likelihood remains in the probability score.",
   "note": "",
   "effect": "Label kept · risk score capped",
   "version": "v35",
   "line": 605,
   "ecosystem": "both"
  }
 ]
};
