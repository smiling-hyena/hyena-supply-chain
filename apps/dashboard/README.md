# Dashboard

## First screen and report summaries

When the server refreshes the index, it prepares the public overview, the default report list, and the package list together.
Small snapshots of the overview and lists are stored next to the summary cache, and the last aggregation time is kept and shown even right after a restart.
The first HTML and gzip responses are built in advance when an aggregation is published and are reused. The HTML
contains the actual overview content and the initial data. The browser shows this content first and applies the latest response
in the background. Public queries and the login check start together, and review queries wait for the login check.
Saving a review result invalidates the prepared queries and the browser cache. Visitors without a session cookie
do not go through the authentication work queue. `Server-Timing` separates the app response from the session lookup wait and processing times.

The browser keeps up to six visited queries, within about 2MiB measured in serialized string size.
When you move from a list to a report, it shows the title and verdict already received first, and refreshes the related history separately.
`/api/reports/{id}/overview` returns the full verdict reason and the basic information. The static analysis, dynamic analysis and verdict tabs
and the file information window query `/api/reports/{id}/view/{sast|dast|decision|metadata}`.
SAST code excerpts and surrounding context are fetched with `/api/reports/{id}/signals/{signal_id}` when an item is opened.
DAST records keep everything used for observation classification. The review workspace uses the existing full-report API.

Display files are keyed by the verified original's path, size, modification time, and display-format version, and are generated
in the background only once. While one is being prepared, a retry notice is returned, and finished files are reused after a restart from the
`.report-views` directory next to the summary cache. At most 128 reports and 512MiB are kept,
a single response is limited to 24MiB, and the display files of one report to 96MiB in total. Only the display cache is eligible for cleanup.
Up to ten reports of 1MiB or less from the default list are prepared in advance. If the same report is in memory, the parsing is shared.
When the browser moves to another report, it cancels in-flight tab and code requests and discards responses from the previous version.

For fonts, the official Unicode-split files of Pretendard 1.3.9 are used as they are, and only the files needed for the characters shown are downloaded.
The split font binaries are not committed to Git. The Docker build downloads them from the pinned official version with `scripts/fetch_dashboard_fonts.py`
and checks each file's size and SHA-256. Run `python3 scripts/fetch_dashboard_fonts.py`
before a local preview too. To verify without downloading, use `--check`.
The wiki and code highlighting features are loaded when their screens are opened. The browser keeps the CSS and JavaScript that carry a content hash
for a long time, and a new address is used when the file content changes.

The CSS needed for the overview and the common frame is extracted automatically from `workspace.css` and inlined into the first HTML.
After editing styles, run `python3 scripts/build_dashboard_assets.py`. The full CSS and the font CSS are fetched
asynchronously, and when a report is accessed directly, the full-screen styles are awaited as well.

The `--relay-output`, `--upstream`, and `--previous` options of the same script create a Docker build context that serves
static files from the existing Caddy relay. It keeps the current and previous content hashes together, and unknown
hashes are forwarded to the origin server, so a file from a different version is never returned even if the deployment order differs.
The relay image has to be deployed separately to take effect. Merging the source alone does not change a running relay.

## Query requests and cache recovery

If a query with the same conditions is already in flight, auto-refresh and re-rendering wait for that request together.
Moving to another screen cancels the previous query, and a late response is not applied to the current screen.
Changing only the selected report in the review list does not re-query the list, and a selected item outside the list is fetched separately.
The report body and the review record are loaded independently. If the review record query is delayed or fails, the body is still shown.
When the login state changes, review responses from the previous session are discarded.

Filtering, statistics, and sorting results are reused separately from per-page responses. A next-page query and a report detail query
of the same scope share the aggregation computed from the list. Before a new index is published, the two most recently used
screens are computed with the new data. Separately, the default overview, report, and package lists are always prepared.
When moving from a list to a detail, the summary and context queries start together.
The overview queries only the packages needed for the registration list with `insights=registrations`.
Existing API requests without that parameter still return the full detection and lag statistics.

The server performs parsing and response pre-building only once for concurrent requests of the same file version.
The summary cache is serialized per entry, and when a save fails it keeps the existing cache file and still uses the new query snapshot.
There is a minimum interval of 10 minutes between save attempts. Even if a query result cannot be put into the in-memory cache, waiting requests are released,
and on an out-of-memory condition the already computed result is returned.
The detail cache estimates the size of parsed objects conservatively and also reserves space for the response dictionary.
If the size measurement exceeds the budget, that report is not kept. Temporary memory during a single parse is not
limited by this cache budget, and the process's separate memory limit is kept.
Files are read as bytes, and parsing of large models and building of response dictionaries are serialized.
The model from which the summary was extracted is released before the next file is read. If an out-of-memory condition occurs during a refresh,
the optional cache is cleared, and the failing stage and the input file size are logged without any report content.

On restart, the stored summary is shown first and new files are applied while keeping the real elapsed time.
Summaries of large and compressed files are read with a streaming JSON parser. For repeated dynamic analysis records,
only the representative records needed for the existing observation and review-priority rules are kept, and the total count is tallied separately.
Identifiers and execution references of omitted records are still checked, and the original JSON is not modified.
For the display detail query, a download notice is returned if the original exceeds 64MiB or the expanded-object budget of 256MiB.
`/api/reports/{id}/download` streams the file version verified in the index, and a compressed original is downloaded as `.json.gz`.
In an account-login environment, downloading the original requires login, and visitors who are not logged in see a login notice.

Regression checks: `uv run pytest tests/apps/test_dashboard_client_lifecycle.py tests/apps/test_dashboard_refresh_recovery.py tests/apps/test_dashboard_query_recovery.py tests/apps/test_dashboard_query_plans.py`

## Review workspace screen

By default, the review list queries reports whose automatic verdict is malicious and that are waiting for review, across the whole period.
Malicious/suspicious and waiting/in review/done switch separately, and automatic verdicts of undecidable are not put in this queue. No findings (verdict value `insufficient_evidence`, formerly displayed as "insufficient evidence") appears together in the suspicious tab only when there is evidence of an automatic-execution entry point; other no-findings reports are not included.
Classification uses the `analysis_verdict` filter, which is based on the automatic verdict. Reports completed as false positives can still be found again in the done list,
and the `verdict` filter of public reports reflects the human review result as before.

Suspicious verdicts are split into a **review queue** and a **low-priority list**. The review list (suspicious) has a "review queue / low-priority list N" switch.
A report enters the queue if it has at least one piece of evidence beyond ordinary functionality: observed outbound activity, an automatic-execution entry point over the context grade or with a public-IP request,
an exfiltration or high-confidence-grade finding, an obfuscation-grade finding, the grade of a finding the verdict cites, a sandbox observation beyond ordinary observations,
or a sandbox summary of high or above. Otherwise it is in the low-priority list.
A report whose cited graded findings are only credential-grade, with no other evidence, is also in the low-priority list. Low-priority reports can all still be found in the list,
and the verdict label does not change. A fixed 1% of the low-priority list (chosen by a hash of the report ID, so reports do not move in and out) is kept in the queue as a sample.
Within the queue, items are sorted by evidence score (`review_score`). The needs-review count in the overview is also based on the queue.
The criteria are in the review priority section of `modules/llm/README.md`.

On the left is the priority-ordered queue, and on the right are the verdict evidence, static analysis, dynamic analysis, and verdict details of the selected report.
The signal popup also opens inside the review screen, and internal notes are kept in memory until saved, even when you switch items and tabs.
After saving as in review, or choosing confirm as malicious / false positive / undecidable and saving, it moves to the next item.
It moves only when the save to the server succeeds, and on a version conflict it keeps what was written and asks you to check the latest record.

In an account-login environment, the menu is hidden from visitors who are not logged in, and a direct visit shows a login notice.
The public report query API is kept, and internal records and saves use the review API, which has the existing session and CSRF checks.
A local preview without account login can view the work batch read-only, and the save button is disabled.

Regression check: `uv run --with playwright python apps/dashboard/tests/review-workspace-browser.py`

## smiling hyena overview

The overview consists of the project name, a front-facing hyena outline mark, a one-sentence introduction, and a link to the reports.
The top-left mark, the main image, and the favicon use the same simple SVG symbol. It is drawn as a single-color line in light and dark themes, with a subtle background color behind the main image.
The project name and logo in the introduction area were enlarged and the left and right margins reduced. The npm and PyPI graphs are placed side by side at the same height
and show the number of malicious-verdict reports in the last 30 days.
Daily bars are drawn in red, the system's color for a malicious verdict, with the count written above each bar.
Both graphs show the full last 30 days at equal spacing, including days with 0. Date ticks are shown for the first and last day and
every 5 days, and the exact value for every date is available in a tooltip. On a narrow screen, the two graphs are
stacked vertically. Both graphs use the same vertical axis scale and aggregate by the creation date in Korea time.
Other verdicts such as suspicious, benign, and undecidable are excluded from the graphs, and human-completed malicious confirmations and false-positive review results are also reflected.
Days without records are shown as 0 and are distinguished from a query failure. Daily figures are provided in bar tooltips and in a table for screen readers.
Below the graphs, the recent analyses and the MAL ID registration list sit side by side, and on mobile they continue vertically.
For recent analyses, the server picks the latest report per ecosystem and package name and returns them ordered by analysis time.
Recent analyses grow to match the number of MAL registrations shown, and when there are few registrations or none could be retrieved, up to three are shown.
The two lists use the same default row height and title spacing.
Each row shows the version, verdict, and analysis time and links to the report. Re-analyses are not excluded from cumulative statistics.
The MAL ID registration list shows the ecosystem icon, package name, and MAL ID, and opens the external registration source in a new tab.
It prefers the source link in the OpenSSF repository, and if there is no valid source URL, it links to that MAL ID's OSV page.
The brand name on screen is unified as `smiling hyena`. Contributor names in public MAL documents are kept exactly as in the source.

The MAL list is read across the whole period and by ecosystem, and the same ID is shown only once. Joint discoveries are included, and
withdrawn records are excluded. The separate period filter, the first-detection case detail, and the post-release detection time graph were removed from the overview.
The MAL list also shows "OSSF registration checked <time> KST" (separated from the index time, which used to look like the registration check time). A registration query failure is not shown as 0, and the status is announced when partial records or a previous query value are shown.
The server's existing aggregation APIs are kept. The package and report screens use the existing search and filters.

The MAL query checks the project's FINDER credit in the official OpenSSF JSON and returns only the public metadata needed.
The default list holds only identifying information for a few confirmed registration records, and does not pin any figures. Record bodies, packages,
and analysis artifacts are not put in the source. The operator can add new registrations to the configuration file, or turn on the OSV query below to find them
automatically.

- `HYENA_DASHBOARD_MAL_SOURCES_FILE`: the path to an operator configuration file in the form
  `[{"id":"MAL-2026-12345","ecosystem":"npm","name":"example-package"}]`. The value above is a format example. It replaces the default list and reads up to 32 entries.
- `HYENA_DASHBOARD_MAL_DISCOVERY=osv`: for each package in a report a human confirmed as malicious, asks OSV (`api.osv.dev/v1/query`) for the
  MAL ID and adds the IDs it finds to the list above. Off by default. It asks only in the background refresh (outside the screen request path),
  and asks again for each package after 1 hour on success and 5 minutes on failure (it is checked when the dashboard refreshes, so nothing is asked if nobody opens it). At most 50 packages at a time, 4 concurrent requests, 5 seconds per request.
  From OSV only the ID and the package name written in the record are used (for PyPI the source path follows this name), and the record is read from the
  OpenSSF source as above, keeping only those where the project is the FINDER. IDs registered first by someone else are not shown. If OSV does not
  respond, that package's previous result and the operator list are used as they are. The confirmed list also contains packages not yet reported,
  and those names are looked up in OSV too (no analysis content is sent).
- `HYENA_DASHBOARD_MAL_DISCOVERED_FILE`: the path to a file that keeps the IDs found through OSV. When set, an ID found once stays in the list
  even after a restart and after the confirmed report has been cleaned up. Invalid rows in the file are not read.
- `HYENA_DASHBOARD_MAL_RECORDS_DIR`: a directory holding pinned official JSON as `<MAL-ID>.json`.
  When set, files are read with the same validation procedure and no external requests. Use it for previews and offline operation.
- Successful queries are cached for 1 hour and failures for 5 minutes (it used to be 24 hours, so a change to a record from an OpenSSF merge could show up a day late). When filled in from a previous value, it is shown that some records are previous query values.
  A query failure is not shown as 0 MAL records. An internal report opens only when it links to a currently retained report and package version.

The overview API adds the release time, verdict time, and collection path to the existing summary index. The index version is raised to regenerate old caches.
Aggregation results are reused for up to 64 combinations of index, review changes, registration records, date, and filters. There is no DB migration.

Browser regression: `uv run --with playwright python apps/dashboard/tests/analysis-overview-browser.py`
It checks registration duplicates, withdrawals, query failures, and the mobile layout with synthetic data.


## Pipeline wiki

Under "Review list" on the left, the "Pipeline wiki" lets you read the pipeline documentation.
It opens at `#/pipeline` and consists of nine top-level documents plus the static and dynamic analysis sub-documents for npm and PyPI.
Static analysis is shown as 4 (common), 4.1 (npm), 4.2 (PyPI), and dynamic analysis as 5 (common), 5.1 (npm), 5.2 (PyPI).
The left sub-list expands only while you read the corresponding top-level or sub-document. It collapses when you move to another chapter,
and it expands the current chapter automatically even on a direct address to a sub-document or on refresh. The expanded state is conveyed with aria-expanded.
Each document, section, subsection, and individual rule can be shared by address.
Visitors can read it too, and it is shown without waiting for the report API or administrator authentication.
While a document is being read, no report auto-refresh is requested.

The overall processing flow, system structure, SAST branching, static and dynamic processing for npm and PyPI, DAST execution conditions, the verdict process, and evidence references are provided as ten SVG diagrams.
Selecting a box in a diagram jumps to the related explanation, and it can also be operated by keyboard. On narrow screens,
it scrolls horizontally inside the diagram area. Each diagram has a separate text description. No external rendering service or CDN is used.

The text describes the current implementation, and the rule list is generated from the repository's source.
Features that are not integrated are not shown as if they were.


`#/pipeline/static-analysis` explains the common structure, the ecosystem comparison, signals, code context, and analysis limits.
`#/pipeline/static-analysis-npm` and `#/pipeline/static-analysis-pypi` each explain the analysis process and
interpretation first and then provide the rule list for that ecosystem. They are connected through the diagram and comparison links of the common page,
the document navigation menu at the top, and the left sub-table of contents. Each list is based on the rule IDs extracted from the current implementation.
Besides detection rules, it includes auxiliary signals that report release context and analysis scope, and excludes the aggregate `sast-summary`.
It supports search by Korean name and English ID, category filters, and page navigation in units of 25.
The ecosystem is fixed by the document and the scope is kept during search, reset, and page navigation. Common rules are included in both lists.
Categories are only a way to find documents and do not change the analyzer's tier or the final verdict policy.
Expanding an item shows the description, the severity declared in the implementation, and the implementation location.
You can link directly to an individual rule such as `?rule=py-download-and-execute`, and search conditions are also kept in the address.
The existing npm and PyPI section addresses and rule addresses of the common page lead to the corresponding sub-document. The old `rule_eco`
search condition is also converted to a document path. Old list addresses without an ecosystem default to npm,
and when an individual rule is specified, the ecosystem it actually supports takes priority. Navigation uses replaceState so no intermediate path is left behind.

`#/pipeline/dynamic-analysis` explains the common execution conditions and states and the differences between ecosystems.
`#/pipeline/dynamic-analysis-npm` covers install hook, module, function, and CLI checks and the results per area,
and `#/pipeline/dynamic-analysis-pypi` covers build, install, import, call, and console checks and report.json.
The PyPI document distinguishes the Linux path from the Windows path, which is off by default.

Documents are organized in this order: role and overall flow, detailed processing, interpreting results, and limits and notes.
The common SAST explanation and the per-ecosystem processing are split into separate pages, and each page explains the analysis structure and processing steps
first and then places the rule list. The rule list is also managed as an ordinary section, so the order and numbering of the table of contents and the body match.
Before diagrams and tables, the concepts needed to read them are introduced, and shared rule and search addresses jump straight to the list position.

Chapter and section titles and the table of contents are written as noun phrases that name the topic, like "Analysis target", "Execution status", and "Limits of observation".
Specific explanations go in the body sentences, and titles do not use questions or full sentences.
The body is written around input, processing, and output, and repeated guarantees and disclaimers are reduced. Conditions needed for interpretation, such as execution scope and missing data,
are gathered in the relevant section. The wiki does not repeat report-style cautions at the bottom.

The document body is in `assets/pipeline-guide-content.js`, the table of contents and screen layout in `assets/pipeline-guide.js`,
the diagrams in `assets/pipeline-diagrams.js`, and the rule list screen and supplementary explanations in `assets/sast-catalog.js`.
It reuses the Korean names from existing reports, and the metadata is generated into `assets/sast-catalog-data.js`.
The generator does not import the analyzer or execute packages; it reads the repository's Python AST.
It collects pattern declarations, signal creation, and conditional IDs and IDs from URL branches, and merges identical IDs into one.
If a new rule form that is created indirectly in code is introduced, the generator must be extended as well.

```bash
uv run python scripts/build_sast_catalog.py
uv run python scripts/build_sast_catalog.py --check
uv run pytest tests/scripts/test_build_sast_catalog.py
```

When rule sources change, regenerate the list. The check compares the source hash with the generated output, so a missed
update can be detected. The wiki describes the current source and does not replace a snapshot of the rules applied to past reports.
Static analysis results are not asserted as actual execution or successful exfiltration, and automatic verdicts are kept distinct from human review.

The browser check in `apps/dashboard/tests/pipeline-guide-browser.py` covers document navigation, search, filter and page navigation,
direct rule links, keyboard operation, mobile and dark mode, and reading documents during an API error.
Set `HYENA_PREVIEW_URL` to the address of a static server that serves `index.html` and `preview.html`.

## Report release information and detection code

Long signal IDs are not shown on rule cards and the citation list.
The list shows the Korean title, a short description, the severity, and the citation status. An install hook
reads as "Install script declaration" and an environment variable reference as "Environment variable access", and the English rule ID can be seen in the detail code.
The evidence rows are equalized in height, and clicking anywhere on a row opens the detail. The "View evidence" link on the right and the dividers between rows are omitted,
and items are separated by spacing and a background change on mouse hover.
As on a financial news site, the detailed evidence opens in a center popup while the list stays in place. On mobile it uses the full screen.
Closing with the close button, Esc, a click on the backdrop, or back restores the list position and focus. Previous and next evidence follow the current filter.
The main verdict guide is shown only in the left sidebar.
The screen labels the analysis methods "Static analysis" and "Dynamic analysis" and an individual detection item "Signal".
The area that shows the items cited in a verdict uses "Verdict evidence". API keys and existing links are kept.
Static analysis aggregates are excluded from the signal list, counts, and filters, and aggregate citations and existing direct links lead to the static analysis execution summary.
Citations are shown by signal name, and the signal ID is kept in internal links and the original JSON.

The top of a report shows the npm/PyPI link of the analyzed version. The overview shows the author declaration,
the current owners and maintainers, the publisher of the analyzed version, the package-wide downloads of the last 7 days, and the release history.
Release times are shown in KST, and the interval from the previous release is calculated alongside.

- For the npm publisher, the analyzed version is compared with **all** versions released before it. The states are distinguished: has an earlier release history,
  first observed on this package, first release so nothing to compare, and insufficient information.
  Deleted records are not restored, and account creation dates and ownership transfers are not inferred.
- The PyPI author is a declared value, and `ownership.roles` is the current owners and maintainers.
  If the public JSON has no per-version publisher history, it cannot be compared. A version's release date is the time of the first file upload.
- `/api/reports/{id}/package-context` is queried separately from the body. Registry information is the current query value,
  may differ from the time of analysis, and so shows the query time. It uses the official npm download API and PyPI Stats, and
  a failure means no information, not 0. PyPI Stats does not provide exact aggregation start and end dates.
- External responses are cached in-process for 24 hours on success and 5 minutes on failure. The limits are up to 128 entries and 32MiB of raw total,
  16MiB per response, and a request timeout of 5 seconds. The PyPI release list uses the current JSON API.
  If that field is deprecated, it must be switched to the Index API.

At the bottom of the screen, a notice is shown once that automatic analysis results are for reference before review and that a successful analysis does not guarantee package safety.
For the report and review lists, the period, ecosystem, and verdict are chosen directly with buttons, and the other conditions are gathered in "Detailed filters".
Selected conditions can be cleared from the displayed filter chips, and keyboard focus stays on the pressed button even after an asynchronous query.
The "Final verdict" quick filter of the report list shows "Suspicious" as two buttons, "Suspicious · review" and "Suspicious · low priority",
each with the count in the current period and ecosystem scope. The verdict value is still `suspicious` for both. Existing `verdict=suspicious` links
keep working, and only then is the "Suspicious" button shown as well.
Opening and closing the detailed filters keeps the order of the search box and verdict buttons and the current scroll position.
At the bottom of the list, instead of a duplicate-count notice, page navigation buttons are shown on the left.
The overview shows the final verdict card, then directly below it the package release information, details, and other reports.
The verdict card has only a "View verdict details" link. The overview does not show a label that guesses whether code was executed.
Cited evidence is checked in the verdict tab and the SAST/DAST popups.

The first screen of dynamic analysis summarizes the observations of processes, file changes, and network in sentences.
A notice is shown once that actions during installation and inspection preparation may be included, and plain counts are not presented as a risk level.
There are five top-level tabs: observation summary, processes, file changes, network, and additional observations.
Environment variables, code and modules, links between actions, and the full observation log are gathered under additional observations. Existing direct links are kept.
The actual entry point, the module inspection scope, and function returns and exceptions are shown in small tables under the summary, and the detailed results open in a popup.
TypeError is part of the exception count. The packet capture count can be checked in the run information.

Tables support search and page navigation in units of 50. Columns with no values at all are hidden, giving paths and commands more room.
Column selection is fixed based on the full data, so the column positions do not change when you search or turn pages.
The unrecorded state of individual blank cells is conveyed to screen readers. Execution stages, resource usage, environment checks and waits,
and the reference information at the time of analysis are checked in popups under the inspection scope.

For npm it reads the per-area JSON in `signals/` and `require-probe.json`, and for PyPI it reads `signals` and `analysis` of the native `report.json`.
It also shows call exceptions, changed paths, and DNS and TLS records that are not in `events.jsonl`.
Request records are not interpreted as normal execution or successful exfiltration. An empty list, an unrecorded state, and a partial save are distinguished.
When there are only PyPI module candidates, it is not shown as a successful import, and from npm changed paths alone it does not infer creation, modification,
or the actor of the change. Whether an individual observation record needs review follows `severity_policy.review_required`.
The raw JSON is kept in a separate popup or tab and is shown only when the user chooses.

`/api/reports/{id}/dast-context` returns the display snapshot stored in the report first.
For existing reports without a snapshot, it reads the retained result files. The default path is `dast-work`, a sibling of the report directory,
and it can be set with `HYENA_DASHBOARD_DAST_ROOT`. It cross-checks the artifact and the analysis round,
and for earlier PyPI results it confirms the link by the recorded analysis ID or by the raw event with the same timestamp.
If a match is uncertain or the files have already been deleted, it shows a state without detailed information.
It reads only fixed file names and rejects symbolic links, irregular files, and queries over the size limit.

New analyses store the additional results in `dast_details_snapshot` of `dast-summary`.
The common contract `DastDetailsSnapshot` applies the same format to npm and PyPI, so the report's detailed results can be checked even after the original working directory
is cleaned up. A snapshot is at most 1 MiB, and it stores the original list size per area together with the
omission position. Strings are kept up to 4,000 characters and lists up to 2,000 entries by default, and are
reduced further depending on the total size. An omitted list is not shown as the total count. This snapshot is excluded from LLM input and semantic tag
computation. It does not change the verdict policy or how packages are executed.
Verdict verification results first show a Korean title, the purpose of the rule, and its applied status. If the same verdict is kept,
a "kept" indicator is shown instead of a duplicate arrow. Each cited signal is shown separately and distinguished by file path and detection line.
If a verification rule cites the same signal list as the initial or final verdict, the list is not repeated and a reference phrase is shown.
Even with the same title, a separate list is kept if the cited signal IDs differ.
The English rule ID, version, and recorded reason are kept in the "Rule source" popup. Numeric adjustments are shown only when
they can be confirmed from the report's records, and the current policy's thresholds are not applied to past reports.
The overview shows the report's actual final verdict reason. It is not replaced with a signal name because of language or length.
A long reason is shown up to four lines on screen, and the full original can be read in the verdict details.
Individual signals can be checked in a popup from the citation links in the verdict tab.
Aggregate records of static and dynamic analysis are excluded from the signal count, and the citation links of the aggregate records themselves are kept.
Limitations with no content are hidden, and errors or unrecorded limitation information are shown under the verdict.
The overview shows the publisher, weekly downloads, release date of the analyzed version, and the interval from the previous release. The authors, maintainers, and
the query basis are shown in the release information popup. The report ID is checked in the file and report information, and the top shows the analysis time.
The other-reports list excludes the current report, and the area is hidden if there is no other history.

Selecting a SAST (static analysis) signal shows the **detection condition** and the **detected package code** in a popup.
The release information and history in the overview, and the file and report information, also open in the same kind of popup.
It supports close, Escape, a click outside, and browser back, and closing restores the focus and scroll of the original item.
It can be opened directly with a `detail=releases|metadata` address, and on mobile it uses the whole screen.
The analysis stage record and observation environment items are excluded from the overview. Existing direct links to the analysis stage record are kept.
The overview has no citation evidence list or evidence button. Cited evidence is checked in the verdict tab and the SAST/DAST popups.

File and observation environment information shown on other reports of the same package also leads to that report's information popup.
It shows the core check functions and constants linked to the signal and the detected package code.
The code window title uses the actual function, constant, or constructor name (`extract_install_scripts`, `Pattern`, and so on).
Comments and docstrings in rule code are hidden on screen, and a `#` inside strings and regular expressions is kept.
The original snapshot is preserved, and the line range above the code is based on the original source.
Code token colors follow the official palettes of highlight.js: [GitHub light](https://github.com/highlightjs/highlight.js/blob/main/src/styles/github.css) and [GitHub Dark](https://github.com/highlightjs/highlight.js/blob/main/src/styles/github-dark.css). The code background and highlighted lines keep the dashboard theme, and the light keyword and built-in colors were darkened slightly for reading contrast.
Syntax highlighting uses PrismJS 1.30.0, included locally. It supports Python, JavaScript, TypeScript, and JSON, and
unknown formats and large code are shown as plain text. Line numbers, detection highlights, and the original text of the code are kept, and the code is not executed.
The extra expandable area that listed other detection paths and the whole analysis function was removed.
The screen name was changed to "Detection condition". The code title, file information, and body are combined into one code window,
with 16–18px between the description and the code and 28–32px between the main evidence areas.
The detection line is highlighted in the code and no separate description text is shown. Notices for omitted code and missing context are kept.
If the surrounding code collected by the analyzer is already in the code window, the separate notice is omitted.
Only context outside the screen is shown as "Code to check together", and it is not asserted that those lines limit the risk.
The analyzer name and version are shown once at the top of the report. The internal check path display in the popup was removed,
and when common code is shown because the part of the check for that detection could not be identified, that limitation is noted.
The repeated type and location display at the top of the popup was removed, and the file and line are checked in the package code window.
Individual signal confidence is omitted from the screen. The figures in the original report are kept.
Lists and citation links omit the file and line, which are checked in the popup's code window. The citation status in the popup is shown once at the bottom.
A signal card shows a short title and a description sentence together. The title does not use a long dash to attach the description.
General descriptions of known rules are written out as sentences, and a separate detailed reason or description in the report takes priority.
For an unsupported rule with no description either, it is shown as unrecorded, and the original report is not changed.
When a filter shows all results, it shows `2` instead of `2 / 2`, and when results are reduced it shows the total count together.
The DAST popup shows whether it was executed, the collection count, and the analysis scope each in one place. If there is no evidence, the empty filter is omitted,
and missing records are distinguished from 0. If the reasons or citation lists of the initial and final verdicts are the same, they are shown once as common evidence,
and differing contents, verdicts, and scores are each kept. An unrecorded citation list and an explicit empty list are not merged either.
On mobile too, the file and line information is kept and long code scrolls inside the code window. Keyboard focus is shown, and
auto-refresh stops while a popup is open, while the code has focus, or while text is selected.
When npm and PyPI detections are created, the analyzer's internal creation location (`rule_origin`) is recorded.
For npm rules defined by patterns, the declaration location of the pattern actually used is preserved. The API compares this location with the snapshot
at the time of analysis to select the path. The `postinstall` and node-gyp checks that use the same rule ID are also linked separately.
Checks that decide the rule ID with a variable are also found by the recorded call location, and arguments, local variables, and absolute paths are not recorded.
For older reports, the evidence is revealed and linked only when `via`, the entry point, and the evidence location match a single path.
If the path is ambiguous or the recorded location does not match the snapshot, a notice that it is a common implementation is shown.
The snapshot body is compressed and stored only once per analyzer fingerprint (sha256) (original at most 4MB), and the report keeps only a reference to it (`rule_source_snapshot`).
Cases where the body is directly in the report (older reports, `hyena-sast run --include-rule-source-data`) are also read. Instead of the whole analyzer file, the API returns only that rule's
code. Only signals opened in a popup are queried, and the server reuses up to 8 results of the same snapshot, rule, and creation location.
It follows the static references of the selected implementation, so external libraries and dynamic calls that cannot be resolved are not linked automatically,
and it is shown when the reference limit of 100 is reached. If the report has the body, that is used; if it has only a reference, it looks in `<sha256>.json.gz` in `HYENA_RULE_SNAPSHOT_DIR`, then in the installed analyzer
(if the fingerprints match), in that order. If neither exists, it returns `unavailable` along with the notice "The check code that produced this report is not retained."
For older reports with neither a reference nor a body, it reads the current analyzer source and shows it distinguished as "current code".
At startup the dashboard leaves the current analyzer originals in that directory under fingerprint names, so that the check code of reports created then
can still be viewed after the image changes (when `HYENA_RULE_SNAPSHOT_DIR` is set). Past `rule_origin` line numbers are not applied to the current source.
A failed integrity check of a stored snapshot is not hidden by falling back to the current code.
The default source is the installed `hyena_sast` package, and the operator can specify a separate source directory with `HYENA_DASHBOARD_RULE_SOURCE_DIR`.
This variable only overrides "where the current analyzer's source is," and it is a different variable from
`HYENA_RULE_SNAPSHOT_DIR`, which sets the retention directory (the pod passes `<workspace>/rule-sources` by default).
Python files are read only as text and AST and are not executed.

For package code, the smallest function that contains the detection line is stored first from small Python and JavaScript files.
Function structure analysis is limited to the first 8 files of 128KB or less, and JavaScript syntax analysis runs in a separate process
within 1 second. If the parser exits or syntax analysis is impossible, 10 lines of original text before and after are used.
For large files, line positions are indexed and only the needed region is copied. Queries cover up to 64MB per file, 256MB per report, and
1 million lines per file, so detection locations near the start of a large file can also be checked.
Each context is limited to 160 lines and 16,000 characters, and the total context to 512,000 characters. A long single line is cut around the detected phrase and stored.
On screen, if the detection line exceeds 2,000 characters, the stored detection excerpt is shown directly. The wide context and the expand-original control are not
shown redundantly. Multi-line excerpts are also checked against the original.
External paths and binaries are not shown. The reason for a missing context is recorded in `code_context_unavailable`,
and a missing file, a query limit, and an original mismatch are shown distinctly. A code-missing notice is not attached to release history that has no code location.
Code excerpts are read in both formats. In the shared format, `code_contexts` is placed once in `sast-summary` and a signal's `context_ids` and
`context_highlights` point to it, while the old format attaches `code_contexts` to each signal.
Display attachments (`rule_source_snapshot`, `rule_origin`, `code_contexts`, `context_ids`, `context_highlights`,
`code_context_unavailable`) are excluded from LLM input and semantic tag computation.

Existing reports are not changed automatically by deployment alone. The tool below verifies the original hash and size in the quarantine store,
applies the existing preparation-stage path and extraction limits, and then uses the same code collection function.
It only fills in the display attachments (and also rewrites the shared format's `context_ids` and `context_highlights`) without executing packages, re-analyzing, or calling the model, and it does not overwrite the original report.

```bash
uv run python scripts/backfill_report_code_context.py \
  --report data/reports/REPORT_ID.json \
  --artifact-store data/quarantine \
  --output data/context-review/REPORT_ID.json
```

Replace the existing report path with the reviewed output file and the dashboard will refresh. `.json.gz` input and output are also supported.
If there is no verified original reference or the hash differs, restoration stops. For a report without an original, the stored excerpt is shown.

The local preview uses synthetic packages and release information and is marked with `dashboard_sample` metadata.
For screen review, the repeated preview banner and the synthetic-data notice are not shown.
The first tab is labeled "Overview". The states of model verdict not run and dynamic analysis skipped are kept as they are.
Detection rules are the real analyzer's code, and
no package execution, external collection, or model call happens. It generates examples of new and existing npm publishers and a PyPI not-comparable case.
Release information is also produced by feeding pinned registry responses into the real comparison and aggregation functions, and display states are not set directly.

```sh
uv run python scripts/preview_report_feedback.py
HYENA_DASHBOARD_ALLOW_ANONYMOUS=1 HYENA_REPORTS_DIR=data/report-feedback-preview \
  uv run hyena-dashboard-api --host 127.0.0.1 --port 8766
# Run in a separate terminal
uv run --with playwright python apps/dashboard/tests/report-feedback-browser.py
uv run --with playwright python apps/dashboard/tests/report-layout-browser.py
uv run --with playwright python apps/dashboard/tests/report-dialog-browser.py
uv run --with playwright python apps/dashboard/tests/report-information-browser.py
uv run --with playwright python apps/dashboard/tests/report-overview-dialog-browser.py
uv run --with playwright python apps/dashboard/tests/report-overview-content-browser.py
uv run --with playwright python apps/dashboard/tests/report-list-footer-browser.py
uv run --with playwright python apps/dashboard/tests/report-quick-filters-browser.py
uv run --with playwright python apps/dashboard/tests/report-decision-browser.py
uv run --with playwright python apps/dashboard/tests/report-dast-browser.py
uv run --with playwright python apps/dashboard/tests/report-dast-results-browser.py
```

Generated reports, package code, and screenshots are stored only in `data/`. Append the report path printed by the preview generator
to `http://127.0.0.1:8766`. Registry links of virtual packages are disabled.

Verification: `TEST_DATABASE_URL=postgresql+psycopg://hyena:hyena-dev-only@127.0.0.1:5432/hyena make check`.
The browser checks above cover new, existing, and not-comparable publishers, the separate release information query, registry links, code context,
popup state retention, reports without snapshots, direct popup links, back and forward navigation, focus restoration, filter retention, query retry,
common and differing verdict evidence, missing citation information, filter counts, and the DAST states not performed, 0 after execution, and missing records.
The layout is checked at 320, 390, 768, and 1440px in light and dark themes.

This is the review screen served by `hyena-dashboard-api`. It does not run analysis. With administrator login
(`HYENA_DASHBOARD_LOGIN=accounts`) turned on, anyone can read the whole dashboard (only the report JSON button is hidden). Administrators who sign in through the top-right
"Log in" popup handle review records and history, and create, edit, export to file, and record submission of report drafts. With login mode off (shared password or anonymous on this machine), it is view-only for all reports as before.

The analysis pod starts `hyena-dashboard-api` in the `dashboard` role (internal address port 8000), and public HTTPS can go through
a relay.

## Languages

The dashboard is written in English and can switch to Korean. The button next to the theme button stores the choice
in the browser (`localStorage` key `hyena-locale`) and reloads the page. `?lang=ko` or `?lang=en` in the address does the
same. Without a choice the dashboard shows English.

How it works:

- `assets/i18n.js` defines `$t(text)` and `$tf(text, field, ...)`. Every user-visible text in the scripts is wrapped in
  one of them. The first argument is the English text and also the catalog key; `{0}`, `{1}` mark the fields of a template.
- `assets/i18n/<code>.js` is the catalog of one language: an object `{ "English text": "translated text" }` registered with
  `HyenaI18n.register('<code>', {...})`. `index.html` loads only the catalog of the active language.
- Text without a catalog entry is shown in English, so a missing translation never leaves a blank.
- Text that comes from the server (rule titles, reasons, limits) goes through the escape helper in the scripts, which
  looks the text up as data: an exact catalog entry, or an entry with placeholders that matches it.
- Static markup in `index.html` is translated once after the page loads (text nodes and the `title`, `aria-label`,
  `placeholder` and `alt` attributes).
- A text that is compared or used as a lookup key is not wrapped, so logic never depends on the language.

To add a language:

1. Copy `assets/i18n/ko.js` and translate the values. Keep the keys exactly as they are.
2. Add the code to `SUPPORTED` in `assets/i18n.js` and to the language button in `assets/app.js`, and load the catalog in
   `index.html` for that code.
3. Add the new English text you write to the catalog of every language. A new text in the code needs a catalog entry
   only for the languages that should translate it.

Not translated: package and report data (names, versions, ids), the contents of reports written by the analysis, and the
detailed documents under `docs/`, which are English only.

## Authentication modes

| Mode | Setting | Behavior |
|---|---|---|
| Account login | `HYENA_DASHBOARD_LOGIN=accounts` | Visitors are read-only, administrators log in through a popup. The recommended mode |
| Shared Basic authentication | `HYENA_DASHBOARD_USER` + `HYENA_DASHBOARD_PASSWORD` or `HYENA_DASHBOARD_PASSWORD_FILE` | Every path is behind one password. View-only |
| Anonymous | `HYENA_DASHBOARD_ALLOW_ANONYMOUS=1` | For viewing only on the machine that produced the reports. The pod rejects this value |

Account login uses a session cookie and a CSRF token (`x-csrf-token`). After five wrong passwords the account is locked for 15 minutes, 30 minutes, then 1 hour
(DB), and each address can try at most 20 times in 10 minutes (memory). Behind the relay, `HYENA_DASHBOARD_TRUSTED_PROXIES`
(the number of trusted proxy hops) is used to read the real address from `X-Forwarded-For`. If `HYENA_DASHBOARD_ALERT_WEBHOOK_FILE` is given, login
alerts are sent to the configured alert channel. The reporter line of a report draft comes from `HYENA_SUBMISSION_REPORTER_NAME` and `HYENA_SUBMISSION_CONTACT`.

## Query performance improvements

The initial load that sent the whole report summary to the browser was changed to server-side aggregation and paged queries.
The existing Pod and PostgreSQL structure is kept, and there is no DB schema change.

| API | Range returned |
| --- | --- |
| `/api/dashboard/overview` | Statistics, 30-day trend, the 3 most recent analyses per package |
| `/api/dashboard/reports` | A summary page with filters and sorting applied, plus the total count and counts by review status (`verdict` accepts the values `suspicious_queue` and `suspicious_low`, and the stats (`stats`/`scope`) carry `suspiciousSplit`) |
| `/api/dashboard/packages` | A package page, the total history count, up to 10 latest analyses per package |
| `/api/dashboard/reports/{id}/context` | The round and latest status of the selected report, a page of related reports |

- Lists default to 10 items and at most 100. Analyses omitted from a package card can be viewed by going to the full history.
- `date_basis=created|collected` selects creation date or collection date. Existing links use the creation date.
  Both ends of the KST date are included. Items without a collection date are excluded from collection-date queries and the number of missing items is shown.
- The latest round is computed first within the full history among items with the same version, file, and DAST environment. Filters do not let an earlier round
  stand in for the latest. Ties and missing information are left as latest status unknown.
- The snapshot is prepared once at server start. After that, only when a request queries a list whose last check was at least `HYENA_DASHBOARD_REFRESH_MIN_SECONDS` (default 90 seconds) ago
  does a single background task refresh it. With no queries, even if new files appear,
  no periodic directory scan, index regeneration, or cache save happens. Concurrent requests are merged into one refresh.
- Only changed files are parsed, and the finished snapshot is swapped in at once. On failure, the last good aggregation is kept.
  During the first preparation it returns 503. If you connect after a long idle period, the previous result is shown first and is refreshed on the next query.
- The full summary JSON and gzip are generated only when the existing `/api/reports/summary` is actually requested.
  The new `/api/dashboard/*` queries and snapshot refreshes do not build this response. The JSON and gzip are each built
  when needed and reused for the same summary version. Concurrent requests are also generated only once, and a 304 does not trigger generation.
  `Accept-Encoding` and the per-representation ETag are kept separate. The gzip of individual large reports is also kept.
- While queries continue, the cost of directory checks and full regeneration of a changed index remains.
  The file cache for restarts is serialized and saved at most once every 10 minutes when there was a change during queries.
- Identical aggregation requests are reused up to 64 per snapshot. Filters, page, review status, and KST date are
  part of the key, so a stale aggregation is not returned after a review save or a date change.
- The screen refreshes the current query every 30 seconds for lists and 60 seconds for reports. It pauses refresh on a hidden tab, while typing, and in the review dialog.
- Saving a review re-reads only that report's record and refreshes the current screen. The full notes and drafts query was removed.
  The existing CSRF and permission checks and the concurrent-edit conflict (409) are kept.
- Query contention: the same computation runs once, and concurrent computing queries are limited to `DASHBOARD_QUERY_CONCURRENCY` (default 2). Beyond that, it does not wait and returns 503 with `Retry-After: 5`, and the browser asks again on the next refresh cycle. A list response with the same ETag ends with a 304 and no body.
- Incremental indexing: if changed packages are 5% or less of the total, only that group is recomputed, and if more, everything is rebuilt.

Verification commands:

```sh
TEST_DATABASE_URL=postgresql+psycopg://hyena:hyena-dev-only@127.0.0.1:5432/hyena make check
uv run python scripts/benchmark_dashboard_queries.py --counts 50000 100000
```

The performance script uses only synthetic summaries. Only on Linux does it limit execution to two CPUs and measure RSS.
In other environments such as Windows, the CPU limit is not applied and RSS is shown as `null`.
It prints the latency of the first computation and of five concurrent repeated queries, the response size, and the peak memory. Parsing of original files, the network, and
contention with analysis workers are not included in this measurement. It must be checked separately in a running deployment.
`index_refresh_ms`, `parsed_reports`, `summary_build_ms`, `gzip_build_ms`, `query_ms`, `response_bytes`, and
`snapshot_age_seconds` are logged to the API INFO log. Report bodies and credentials are not logged.

When the whole pod is replaced, the dashboard, analysis workers, and PostgreSQL restart together, and analysis pauses briefly.
What to check after a rollout: CPU usage when idle and under real queries, the time for new reports to appear, and analysis throughput.

## Administrator login and reporting

| Path | What |
|---|---|
| Login popup | `assets/admin.js`. There is no login page (`/login` redirects to `/#login` to open the popup). No sign-up. With a temporary password, the order is new password then reviewer name |
| `assets/admin.js`, `admin.css` | Visitor mode detection, the login button in the header or the reviewer name and logout, the review record panel, the review and report draft dialogs |
| `/api/auth/*`, `/api/me`, `/api/me/reviewer-name` | Login, password change, logout, session information, reviewer name |
| `/api/reviews` | The full review record for older clients. The new screen does not request it |
| `/api/reports/{id}/review` | Read and save the review record (version required), history |
| `/api/reports/{id}/drafts[...]` | Create, read, save, reset to the template, record in the outbox, follow-up drafts, and export to file for report drafts |

- **Review records are not written into the report file.** Export, compression, and notifications key on file size, time, and name.
  They are kept separately in the DB (`report_reviews` and others, `packages/pipeline`) and overlaid on screen.
- **There is one shared account.** Who did it is recorded by the reviewer name entered each session (a self-entered value, so not a guarantee;
  the session and address are also kept in the history).
- **Drafts are made without an LLM**: `hyena_reporter.submission` fills the template with report values and puts the public summary written by the reviewer
  at the very top. The package, version, registry, SHA-256, detections, and reporter line are locked, and each time it is saved the server
  checks for locked lines, secrets, and control characters (it rejects rather than removing them automatically). Once recorded in the outbox, the draft does not change (a PostgreSQL trigger blocks it too).
- **Nothing is sent to any reporting destination.** "Open report page" is only a link, and it is recorded after a person submits.
- **"Needs review" in the review list** means reports whose final verdict is malicious or suspicious and that are waiting for review or in review (`model.js` `needsReview`).
  Undecided ones are seen through the status tabs.

Accounts: `hyena-dashboard-admin create|reset-password|disable|enable <username>`, `hyena-dashboard-admin list`.
To record reviews of many reports at once, use `hyena-dashboard-admin review --reviewer <name> --outcome <outcome> [--note ...] <report-id>...`
which writes the same rows as the on-screen review record.

## Visitors

Without logging in, you can see the analysis overview, packages, reports, and review list in full. Review status and results are reflected in `/api/dashboard/*` responses
(without reviewer names, notes, or drafts). The review panel and the "Report JSON" button are shown only to logged-in administrators.
The server paths a visitor can reach are the `admin.visitor_may` allowlist. Web fonts are cached for 1 year (`immutable`), and the other scripts
remain `no-cache`.

## Automatic report draft writing

Pressing "Create report" immediately creates and opens a draft for that package's registry (npm or PyPI). The first sentence of the summary is
a fixed phrase chosen by `hyena_reporter.automatic_summary` from the signal kinds of the cited observations (no language model). The reviewer only
needs to edit it. The tabs above the draft window create the OpenSSF draft the same way.

| Path | What |
|---|---|
| `/` | The review screen The mock generator was removed and it is connected to the real API |
| `/legacy` | The previous viewer. Kept until the new screen settles in |
| `/assets/*` | Scripts, styles, and fonts of the new screen. They follow the same authentication rules as other paths (in account login mode, visitors can read them) |

Data flow of the new screen:

- `assets/api.js` receives only the statistics and the summaries of the current page from `/api/dashboard/*`. When a report is
  first opened, it receives the full `AnalysisReport` from `/api/reports/{id}`.
- The server reads the report directory (`HYENA_REPORTS_DIR`, `.json` and `.json.gz`), keeps the summary snapshot in memory, and writes it to the
  `HYENA_DASHBOARD_SUMMARY_CACHE` file for the next start (refresh rules are in "Query performance improvements" above). The old paths
  `/api/reports/summary` (one line per report, ETag) and `/api/reports` (`limit` and `offset` pages) also remain as they were.
- The two responses are converted to the shape that `model.js` and `presentation.js` used. Anything missing from a summary row is set to `null`
  so the screen shows "No information". If it looked like an empty list, it would be read as "nothing found".
- Scores are converted from the contract's 0..1 to 0..100.
- The verdict reason in the list is the summary row's `final_reason` (the verification-rule sentence, or the first sentence of the model evidence if none, 180 characters).
  The full evidence comes from the detail.
- The analysis round is not in the report, so reports of the same file (ecosystem, name, version, SHA-256) are counted in order of creation time.
  The "latest round" compares reports that are the same file and also have the same DAST analyzer (`dast_profile`, name and version).
- "Report JSON" downloads the original of `/api/reports/{id}`.
- The synthetic report generator in `model.js` was removed. The reference date for queries is today (KST).
- `/assets` is `Cache-Control: no-cache`. This is so that the browser does not keep using an old copy of a fixed script,
  and if nothing changed it ends with a 304.

Other screen behavior:

- The overview has only metrics, review shortcuts, the trend, the verdict distribution, and recent reports. The table of reports to review moved to the "Review list"
  menu (formerly "Human review"), and each list row shows the verdict reason from the summary row.
- The trend switches between by-ecosystem and by-verdict (`chart=verdict`). In the by-verdict bars, only malicious and suspicious use color,
  undetermined is hatched, and benign is gray. The sum of the verdict counts per day equals that day's total (`model.js` `trend`).
  The toggle buttons are fixed at two equal-width cells, so the place you press does not move when you change mode.
- Review status is shown only as recorded in the report. The redesign's "Change review status" demo (browser storage)
  was removed because there is no place on the server to record it. For reports whose review is complete, `human_review_outcome` (confirmed malicious, false positive,
  undecidable) is also shown as the "Review result".
- The "View only" indicator in the header was removed, and some explanatory phrases were reworded to sound less mechanical.

To view only cycle results locally, use anonymous mode.

```sh
HYENA_DASHBOARD_ALLOW_ANONYMOUS=1 HYENA_REPORTS_DIR=data/<cycle>/results \
  uv run hyena-dashboard-api --host 127.0.0.1 --port 8000
```

**Offline preview**: `preview.html` runs on
`assets/sample-data.js` (the old synthetic generator) instead of the API and fixes the query reference date with `window.HYENA_AS_OF='2026-09-11'`.
A "Check preview state" tool is attached to the sidebar, shown only when `HyenaData.preview` is
set. The server does not serve `preview.html` as a path, and the served `/` does not read `sample-data.js`.
`model.js` uses the `HYENA_AS_OF` date as the query reference date if it exists, and otherwise today (KST).
Browser tests written for node (`tests/*.cjs`) are not included because this repository's check environment has no node.

`package.json` is a leftover from the original repository and is unrelated to this screen.
