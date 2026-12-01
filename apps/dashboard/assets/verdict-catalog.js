(function () {
  'use strict';
  const escape = value => HyenaI18n.td(String(value ?? '')).replace(/[&<>"']/g, char => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[char]));
  const data = window.HyenaVerdictCatalogData;
  const groups = {malicious: $t('Confirm malicious'), record: $t('Confirmation hold record'), downgrade: $t('Downgrade, benign confirmation, suspicious promotion'), adjust: $t('Risk consistency')};
  const evidenceLabels = {dynamic: $t('Dynamic observation'), static: $t('Static analysis'), verdict: $t('Model verdict and history')};
  const sorts = {order: $t('Evaluation order'), id: $t('Rule ID'), version: $t('Version')};
  const PAGE = 30;
  const versionNumber = rule => Number.parseInt(String(rule.version).replace(/\D/g, ''), 10) || 0;
  const rules = data.rules.map(rule => ({
    ...rule,
    kindLabel: data.kinds[rule.kind],
    search: [rule.id, rule.title, rule.condition, rule.note, rule.effect, data.kinds[rule.kind], groups[rule.group],
      ...rule.evidence.map(key => evidenceLabels[key]), data.ecosystems[rule.ecosystem], rule.version].filter(Boolean).join(' ').toLocaleLowerCase('ko'),
  }));
  const select = (name, label, options) => $tf('<label><span>{0}</span><select id="{1}" name="{2}"><option value="all">All</option>{3}</select></label>', label, name, name, Object.entries(options).map(([key, value]) => `<option value="${escape(key)}">${escape(value)}</option>`).join(''));
  const sortSelect = $tf('<label><span>Sort</span><select id="verdict-rule-sort" name="sort">{0}</select></label>', Object.entries(sorts).map(([key, value]) => `<option value="${key}">${value}</option>`).join(''));
  function render(number) {
    const malicious = rules.filter(rule => rule.group === 'malicious').length;
    const eco = key => rules.filter(rule => rule.ecosystem === key).length;
    return $tf('<section class="sast-catalog verdict-catalog" aria-labelledby="wiki-rules"><h2 id="wiki-rules" tabindex="-1"><span class="wiki-section-number" aria-hidden="true">{0}.</span>Verification rule list <span>{1}</span></h2>', number, rules.length)
      + $tf('<p class="catalog-intro">These are the verification rules in the current source (policy <code>{0}</code>). They split into {1} rules that confirm malicious, and {2} rules that lower the model\'s verdict, confirm benign, adjust risk, or hold a malicious confirmation. The rules do not add up signal counts; they look at which evidence connects in which context. By ecosystem, {3} are npm only, {4} are PyPI only, and {5} are shared. Dynamic observation rules look at different events in each ecosystem, so most are specific to one side.</p>', escape(data.policy), malicious, rules.length - malicious, eco('npm'), eco('pypi'), eco('both'))
      + $t(`<p class="catalog-intro">Numbers show evaluation order. Malicious-confirmation rules stop at the first match (1 to 22). If the matched rule fits the npm command-line tool condition, it does not confirm and only records (23). If none match, the downgrade and benign-confirmation conditions are checked from the top and only the first match applies (24 to 31). If the label stays suspicious, the risk consistency rules are applied next (32 to 33). When confirmed, risk is raised to 0.9 or higher and confidence to 0.85 or higher.</p>`)
      + $t(`<form class="catalog-filters verdict-filters" role="search" aria-label="Search verification rules"><label class="catalog-search"><span>Search rules</span><input id="verdict-rule-search" name="q" type="search" placeholder="e.g. shell, environment variable, install hook, npm, SELF_PROPAGATION" autocomplete="off"></label>`)
      + `${select('verdict-rule-group', $t('Category'), groups)}${select('verdict-rule-kind', $t('Type'), data.kinds)}${select('verdict-rule-eco', $t('Ecosystem'), data.ecosystems)}${select('verdict-rule-evidence', $t('Required evidence'), evidenceLabels)}${sortSelect}`
      + $t(`<button type="button" class="button" data-catalog-reset>Reset</button></form>`)
      + $tf('<p class="catalog-scope">The version under a rule name is the version in the policy changelog where the rule first appeared. Line numbers in the implementation location refer to the source at the time of writing ({0}).</p><div id="verdict-catalog-results"></div></section>', escape(data.basis));
  }
  function mount(chapter, params) {
    if (chapter !== 'verdict') return;
    const host = document.querySelector('.verdict-catalog');
    if (!host) return;
    const search = host.querySelector('#verdict-rule-search');
    const fields = {
      group: host.querySelector('#verdict-rule-group'), kind: host.querySelector('#verdict-rule-kind'),
      eco: host.querySelector('#verdict-rule-eco'), evidence: host.querySelector('#verdict-rule-evidence'), sort: host.querySelector('#verdict-rule-sort'),
    };
    const allowed = {group: groups, kind: data.kinds, eco: data.ecosystems, evidence: evidenceLabels, sort: sorts};
    let page = Math.max(1, Number.parseInt(params.rule_page, 10) || 1);
    search.value = params.rule_q || '';
    for (const [name, control] of Object.entries(fields)) {
      const value = params['rule_' + name];
      control.value = Object.hasOwn(allowed[name], value) ? value : (name === 'sort' ? 'order' : 'all');
    }
    const selected = rules.find(rule => rule.id === params.rule);
    if (selected) { search.value = ''; for (const [name, control] of Object.entries(fields)) control.value = name === 'sort' ? 'order' : 'all'; page = Math.floor(rules.findIndex(rule => rule.id === selected.id) / PAGE) + 1; }
    function syncUrl() {
      const query = new URLSearchParams();
      if (search.value) query.set('rule_q', search.value);
      for (const [name, control] of Object.entries(fields)) if (control.value !== (name === 'sort' ? 'order' : 'all')) query.set('rule_' + name, control.value);
      if (page > 1) query.set('rule_page', page);
      history.replaceState(null, '', '#/pipeline/verdict' + (query.size ? '?' + query : ''));
    }
    function matching() {
      const words = search.value.trim().toLocaleLowerCase('ko').split(/\s+/).filter(Boolean);
      const list = rules.filter(rule => words.every(word => rule.search.includes(word))
        && (fields.group.value === 'all' || rule.group === fields.group.value)
        && (fields.kind.value === 'all' || rule.kind === fields.kind.value)
        && (fields.eco.value === 'all' || rule.ecosystem === fields.eco.value)
        && (fields.evidence.value === 'all' || rule.evidence.includes(fields.evidence.value)));
      const by = {
        order: (a, b) => a.order - b.order,
        id: (a, b) => a.id.localeCompare(b.id),
        version: (a, b) => versionNumber(a) - versionNumber(b) || a.order - b.order,
      }[fields.sort.value];
      return list.sort(by);
    }
    function detail(rule) {
      const row = (label, html) => html ? `<div><dt>${label}</dt><dd>${html}</dd></div>` : '';
      return `<div class="catalog-rule-detail"><code>${escape(rule.id)}</code><dl>`
        + row($t('Evaluation order'), $tf('#{0} · {1}', rule.order, escape(groups[rule.group])))
        + row($t('Type'), escape(rule.kindLabel))
        + row($t('Ecosystem'), escape(data.ecosystems[rule.ecosystem]))
        + row($t('Required evidence'), rule.evidence.map(key => escape(evidenceLabels[key])).join(' + '))
        + row(rule.effect ? $t('Effect and condition') : $t('Condition'), (rule.effect ? `<strong>${escape(rule.effect)}</strong><br>` : '') + escape(rule.condition))
        + row($t('Exclusions and cautions'), escape(rule.note))
        + row($t('First mentioned'), escape(rule.version))
        + row($t('Implementation location'), $tf('<ul><li><code>{0}</code><span>near line {1}</span></li></ul>', escape(data.file), rule.line))
        + $tf('</dl><a class="text-link" href="#/pipeline/verdict?rule={0}">Permalink to this rule →</a></div>', encodeURIComponent(rule.id));
    }
    function results(openRule) {
      const matches = matching();
      const pages = Math.max(1, Math.ceil(matches.length / PAGE)); page = Math.min(page, pages);
      const start = (page - 1) * PAGE;
      const list = matches.slice(start, start + PAGE).map(rule => `<details class="catalog-rule" id="rule-${escape(rule.id)}" ${rule.id === openRule ? 'open' : ''}><summary><div class="catalog-rule-copy"><strong>${rule.order}. ${escape(rule.title)}</strong><p>${escape(rule.condition)}</p></div><div class="catalog-rule-meta"><span>${escape(groups[rule.group])}</span><small>${escape(rule.kindLabel)} · ${escape(data.ecosystems[rule.ecosystem])} · ${rule.version}</small></div><span class="catalog-expand" aria-hidden="true">+</span></summary>${detail(rule)}</details>`).join('')
        || $t('<div class="catalog-empty"><strong>No rules match the conditions.</strong><p>Enter a different search term or reset the filters.</p></div>');
      host.querySelector('#verdict-catalog-results').innerHTML = $tf('<div class="catalog-result-head"><p role="status" aria-live="polite">Matches: <strong>{0}</strong>{1}</p><span>Showing {2}</span></div><div class="catalog-list">{3}</div>', matches.length, matches.length < rules.length ? $tf(' / {0} total', rules.length) : '', matches.length ? `${start + 1}–${Math.min(start + PAGE, matches.length)}` : '0', list)
        + (pages > 1 ? $tf('<nav class="catalog-paging" aria-label="Rule list pages"><button class="button" type="button" data-rule-page="{0}" {1}>Previous</button><span>{2} / {3}</span><button class="button" type="button" data-rule-page="{4}" {5}>Next</button></nav>', page - 1, page === 1 ? 'disabled' : '', page, pages, page + 1, page === pages ? 'disabled' : '') : '');
    }
    function update() { page = 1; results(); syncUrl(); }
    search.addEventListener('input', event => { if (!event.isComposing) update(); });
    search.addEventListener('compositionend', update);
    for (const control of Object.values(fields)) control.addEventListener('change', update);
    host.querySelector('form').addEventListener('submit', event => { event.preventDefault(); update(); });
    host.addEventListener('click', event => {
      if (event.target.closest('[data-catalog-reset]')) {
        search.value = ''; for (const [name, control] of Object.entries(fields)) control.value = name === 'sort' ? 'order' : 'all';
        update(); search.focus();
      }
      const button = event.target.closest('[data-rule-page]');
      if (button && !button.disabled) { page = Number(button.dataset.rulePage); results(); syncUrl(); host.querySelector('.catalog-result-head').scrollIntoView({block: 'start'}); }
    });
    results(selected?.id);
    if (params.rule && !selected) {
      const missing = document.createElement('p'); missing.className = 'wiki-note'; missing.setAttribute('role', 'status');
      missing.textContent = $t('The rule at this address is not in the current list. Search again by name or rule ID.');
      host.querySelector('#verdict-catalog-results').prepend(missing);
    }
    if (selected) {
      const target = document.getElementById('rule-' + selected.id);
      target.querySelector('summary').focus({preventScroll: true}); target.scrollIntoView({block: 'start'});
    } else if (params.rule_q || params.rule_group || params.rule_kind || params.rule_eco || params.rule_evidence || params.rule_sort || params.rule_page) {
      host.scrollIntoView({block: 'start'});
    }
  }
  window.HyenaVerdictCatalog = {render, mount};
})();
