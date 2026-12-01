(function () {
  'use strict';
  const escape = value => HyenaI18n.td(String(value ?? '')).replace(/[&<>"']/g, char => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[char]));
  // Catalog prose describes what each rule looks for, not a finding in a particular package.
  const copy = {
    'declared-first-party': [$t('Service declared by the package itself'), $t('Collects the service addresses and settings the package declares for itself as context.')],
    'dependency-nonregistry-url': [$t('Dependency address outside the registry'), $t('Checks whether a dependency is specified by a separate URL or similar instead of a registry version.')],
    'dependency-only-delivery': [$t('Dependency-only package layout'), $t('Checks for a layout that delivers functionality through dependencies rather than the package\'s own code.')],
    'file-native-binary-mislabeled': [$t('Native executable with a mismatched extension'), $t('Finds files that are native binaries by content but not by name or extension.')],
    'implausible-version': [$t('Unusual version number'), $t('Checks whether the package version number matches the analyzer\'s abnormal-number conditions.')],
    'ip-dependency-spec': [$t('Dependency specified by IP address'), $t('Checks for dependency addresses that use an IP address directly.')],
    'manifest-bundles-npmrc': [$t('npm config bundled in the release'), $t('Checks whether the published files include an npm config file.')],
    'manifest-bundles-pm-config': [$t('Package manager config bundled in the release'), $t('Checks whether the published files include a package manager config file.')],
    'manifest-hook-runs-bundled-binary': [$t('Install hook runs a bundled binary'), $t('Finds setups where an install hook runs a binary inside the release.')],
    'manifest-missing-hook-target': [$t('Install hook target file missing'), $t('Records cases where the file an install hook points to cannot be found in the release.')],
    'manifest-shell-package': [$t('Package with little code of its own'), $t('Checks for traits of a thin package, such as its own file layout and install hooks.')],
    'manifest-version-outlier': [$t('Unusual manifest version'), $t('Checks whether the version recorded in the manifest matches the analyzer\'s unusual-version conditions.')],
    'py-build-command-execution': [$t('Command execution during build'), $t('Finds code that runs system commands or separate processes during a Python build.')],
    'py-cloudflare-workers-endpoint': [$t('Cloudflare Workers address reference'), $t('Checks whether Python code contains a Cloudflare Workers address.')],
    'py-conditional-decoded-file-execution': [$t('Conditional execution of a decoded file'), $t('Finds code flows that decode an encoded file and run it based on a condition.')],
    'py-discord-webhook': [$t('Discord webhook address reference'), $t('Checks whether Python code contains a Discord webhook address.')],
    'py-ephemeral-tunnel-endpoint': [$t('Ephemeral tunnel service address reference'), $t('Finds addresses of ephemeral tunnel services in Python code.')],
    'py-http-upload': [$t('HTTP data upload code'), $t('Finds Python code that sends data over an HTTP connection.')],
    'py-paste-service': [$t('Text and file sharing service address'), $t('Finds addresses of text or file sharing services in Python code.')],
    'py-process-execution': [$t('Python process execution'), $t('Finds statements in Python code that run a separate process.')],
    'py-remote-command': [$t('Command with external communication'), $t('Finds commands in Python code that call external addresses.')],
    'py-telegram-exfil': [$t('Telegram bot API address reference'), $t('Finds Telegram bot API addresses in Python code. An address alone does not confirm data exfiltration.')],
    'py-webhook-endpoint': [$t('Webhook and request-collector address reference'), $t('Finds addresses of webhook or request-collection services registered in the rules in Python code.')],
    'sast-archive-links-not-extracted': [$t('Links in archive not extracted'), $t('Reports that links in an archive were not extracted, which limits the analysis scope.')],
    'sast-nested-archive-unscanned': [$t('Nested archive not scanned'), $t('Records the scope that could not be analyzed inside archives contained in the package.')],
    'sast-scan-empty-scope': [$t('No static analysis target'), $t('Records that static analysis found no target files it could inspect.')],
    'sast-scan-time-budget-exceeded': [$t('Static analysis time budget reached'), $t('Records the scope that static analysis could not finish because the time budget was reached.')],
    'typosquat-name': [$t('Name similar to a popular package'), $t('Checks whether the package name is similar to a popular reference package. Similarity alone does not confirm impersonation.')],
  };
  const categories = {
    credentials: $t('Credentials and sensitive files'), network: $t('Communication and external transmission'), execution: $t('Code and command execution'),
    obfuscation: $t('Obfuscation and data recovery'), install: $t('Install and distribution configuration'), persistence: $t('Auto-execution and environment changes'),
    context: $t('Context and information gathering'), coverage: $t('Analysis scope'),
  };
  function category(id) {
    if (id.startsWith('sast-')) return 'coverage';
    if (/persistence|session-start|folderopen|config-injection/.test(id)) return 'persistence';
    if (/flows-to-network|exfil|webhook|endpoint|http|socket|dns|upload|paste|outbound|public-github|dest-via|remote-fetch|ip-discovery|network-response/.test(id)) return 'network';
    if (/^reads-|py-reads-|env-dump|secret-scanner/.test(id)) return 'credentials';
    if (/execution|execute|exec$|reverse-shell|spawn|curl-pipe|constructor|require|process-exec|remote-command|encoded-command|module.*load/.test(id)) return 'execution';
    if (/obfuscat|decode|decoding|base64|hex|charcode|numeric-array|opaque/.test(id)) return 'obfuscation';
    if (/install|manifest|dependency|version|typosquat|build-|bundled/.test(id)) return $t('install');
    return 'context';
  }
  function describe(rule) {
    if (copy[rule.id]) return copy[rule.id];
    const P = window.HyenaPresentation;
    const title = P.signalTitle(rule.id);
    let description = P.signalDescription(rule.id);
    // Rephrase report findings into a rule's purpose without duplicating the shared titles.
    return [title, description.replace(/\.$/, '') + '.'];
  }
  const rules = window.HyenaSastCatalogData.rules.map(rule => {
    const [title, description] = describe(rule);
    return {...rule, title, description, category: category(rule.id), search: [rule.id, title, description, ...rule.descriptions].join(' ').toLocaleLowerCase('ko')};
  });
  function sourceList(rule) {
    const files = new Map();
    for (const source of rule.sources) {
      if (!files.has(source.file)) files.set(source.file, []);
      files.get(source.file).push(source.line);
    }
    return [...files].map(([file, lines]) => $tf('<li><code>{0}</code><span>Lines: {1}</span></li>', escape(file), lines.sort((a, b) => a - b).join(', '))).join('');
  }
  const severity = {critical: $t('Critical'), high: $t('High'), medium: $t('Medium'), low: $t('Low'), info: $t('Info')};
  const select = (name, label, options) => $tf('<label><span>{0}</span><select id="{1}" name="{2}"><option value="all">All</option>{3}</select></label>', label, name, name, Object.entries(options).map(([key, value]) => `<option value="${key}">${value}</option>`).join(''));
  function render(number, ecosystem) {
    const count = rules.filter(rule => rule.ecosystems.includes(ecosystem)).length;
    const label = ecosystem === 'pypi' ? 'PyPI' : 'npm';
    return $tf('<section class="sast-catalog" data-ecosystem="{0}" aria-labelledby="wiki-rules"><h2 id="wiki-rules" tabindex="-1"><span class="wiki-section-number" aria-hidden="true">{1}.</span>{2} rule list <span>{3}</span></h2><p class="catalog-intro">These are the rules used in the analysis steps described above. You can search by rule name or rule ID. Expand an entry to see what it detects, its severity and where it is implemented.</p><form class="catalog-filters" role="search" aria-label="Search SAST rules"><label class="catalog-search"><span>Search rules</span><input id="rule-search" name="q" type="search" placeholder="{4}" autocomplete="off"></label>{5}<button type="button" class="button" data-catalog-reset>Reset</button></form><p class="catalog-scope">Rules by rule ID in the integrated repository. This includes signals that record the analysis scope.</p><div id="catalog-results"></div></section>', ecosystem, number, label, count, ecosystem === 'pypi' ? $t('e.g. build, environment variable, py-download') : $t('e.g. install hook, environment variable, reads-env'), select('rule-category', $t('Category'), categories));
  }
  function mount(chapter, params) {
    if (!['static-analysis-npm', 'static-analysis-pypi'].includes(chapter)) return;
    const host = document.querySelector('.sast-catalog');
    if (!host) return;
    const ecosystem = host.dataset.ecosystem;
    const scopedRules = rules.filter(rule => rule.ecosystems.includes(ecosystem));
    const search = host.querySelector('#rule-search'), kind = host.querySelector('#rule-category');
    let page = Math.max(1, Number.parseInt(params.rule_page, 10) || 1);
    search.value = params.rule_q || '';
    kind.value = Object.hasOwn(categories, params.rule_category) ? params.rule_category : 'all';
    const selected = scopedRules.find(rule => rule.id === params.rule);
    if (selected) { search.value = ''; kind.value = 'all'; page = Math.floor(scopedRules.indexOf(selected) / 25) + 1; }
    function syncUrl() {
      const query = new URLSearchParams();
      if (search.value) query.set('rule_q', search.value);
      if (kind.value !== 'all') query.set('rule_category', kind.value);
      if (page > 1) query.set('rule_page', page);
      history.replaceState(null, '', '#/pipeline/' + chapter + (query.size ? '?' + query : ''));
    }
    function results(openRule) {
      const words = search.value.trim().toLocaleLowerCase('ko').split(/\s+/).filter(Boolean);
      const matches = scopedRules.filter(rule => words.every(word => rule.search.includes(word)) && (kind.value === 'all' || rule.category === kind.value));
      const pages = Math.max(1, Math.ceil(matches.length / 25)); page = Math.min(page, pages);
      const start = (page - 1) * 25;
      host.querySelector('#catalog-results').innerHTML = $tf('<div class="catalog-result-head"><p role="status" aria-live="polite">Matches: <strong>{0}</strong>{1}</p><span>Showing {2}</span></div><div class="catalog-list">{3}</div><nav class="catalog-paging" aria-label="Rule list pages"><button class="button" type="button" data-rule-page="{4}" {5}>Previous</button><span>{6} / {7}</span><button class="button" type="button" data-rule-page="{8}" {9}>Next</button></nav>', matches.length, matches.length < scopedRules.length ? $tf(' / {0} total: {1}', ecosystem === 'pypi' ? 'PyPI' : 'npm', scopedRules.length) : '', matches.length ? `${start + 1}–${Math.min(start + 25, matches.length)}` : '0', matches.slice(start, start + 25).map(rule => $tf('<details class="catalog-rule" id="rule-{0}" {1}><summary><div class="catalog-rule-copy"><strong>{2}</strong><p>{3}</p></div><div class="catalog-rule-meta"><span>{4}</span><small>{5}</small></div><span class="catalog-expand" aria-hidden="true">+</span></summary><div class="catalog-rule-detail"><code>{6}</code><dl><div><dt>What it detects</dt><dd>{7}</dd></div><div><dt>Severity declared in the implementation</dt><dd>{8}<small>The report records the severity that reflects the code context.</small></dd></div><div><dt>Evidence check</dt><dd>{9}</dd></div><div><dt>Implementation location</dt><dd><ul>{10}</ul><small>Where the rule is declared or the signal is generated under modules/sast/src/hyena_sast/.</small></dd></div></dl><a class="text-link" href="#/pipeline/{11}?rule={12}">Permalink to this rule →</a></div></details>', escape(rule.id), rule.id === openRule ? 'open' : '', escape(rule.title), escape(rule.description), rule.ecosystems.map(value => value === 'pypi' ? 'PyPI' : 'npm').join(' · '), categories[rule.category], escape(rule.id), escape(rule.description), rule.severities.length ? rule.severities.map(value => escape(severity[value] || value)).join(' · ') : $t('Depends on the conditions and execution context'), rule.category === 'coverage' ? $t('Checks the analyzer\'s scope and the reasons it was not completed.') : $t('Checks the related code by file, line and execution entry point.'), sourceList(rule), chapter, encodeURIComponent(rule.id))).join('') || $t('<div class="catalog-empty"><strong>No rules match the conditions.</strong><p>Enter a different search term or reset the filters.</p></div>'), page - 1, page === 1 ? 'disabled' : '', page, pages, page + 1, page === pages ? 'disabled' : '');
    }
    function update() { page = 1; results(); syncUrl(); }
    search.addEventListener('input', event => { if (!event.isComposing) update(); });
    search.addEventListener('compositionend', update);
    kind.addEventListener('change', update);
    host.querySelector('form').addEventListener('submit', event => { event.preventDefault(); update(); });
    host.addEventListener('click', event => {
      if (event.target.closest('[data-catalog-reset]')) { search.value = ''; kind.value = 'all'; update(); search.focus(); }
      const button = event.target.closest('[data-rule-page]');
      if (button && !button.disabled) {
        const direction = Number(button.dataset.rulePage) > page ? 'next' : 'previous';
        page = Number(button.dataset.rulePage); results(); syncUrl();
        const buttons = host.querySelectorAll('[data-rule-page]');
        const focus = buttons[direction === 'next' ? 1 : 0];
        (focus.disabled ? buttons[direction === 'next' ? 0 : 1] : focus).focus({preventScroll: true});
        host.querySelector('.catalog-result-head').scrollIntoView({block: 'start'});
      }
    });
    results(selected?.id);
    if (params.rule && !selected) {
      const missing = document.createElement('p'); missing.className = 'wiki-note'; missing.setAttribute('role', 'status');
      missing.textContent = $t('The rule at this address is not in the current list. Search again by name or rule ID.');
      host.querySelector('#catalog-results').prepend(missing);
    }
    if (selected) {
      const target = document.getElementById('rule-' + selected.id);
      target.querySelector('summary').focus({preventScroll: true}); target.scrollIntoView({block: 'start'});
    } else if (params.rule || params.rule_q || params.rule_eco || params.rule_category || params.rule_page) {
      host.scrollIntoView({block: 'start'});
    }
  }
  window.HyenaSastCatalog = {render, mount};
})();
