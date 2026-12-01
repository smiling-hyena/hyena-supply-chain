(function () {
  'use strict';
  const chapters = window.HyenaGuideContent;
  const link = (page, label) => `<a href="#/pipeline/${page}">${label}</a>`;
  let chapterNumber = 0, childNumber = 0;
  const numbers = new Map(chapters.map(chapter => [chapter.id, chapter.parent
    ? `${chapterNumber}.${++childNumber}` : (childNumber = 0, String(++chapterNumber))]));
  const sastFamily = ['static-analysis', 'static-analysis-npm', 'static-analysis-pypi'];
  function navigation(chapter) {
    const roots = chapters.filter(item => !item.parent);
    const itemLink = (item, expanded = null) => `<a class="${item.parent ? 'wiki-chapter-child' : 'wiki-chapter-root'} ${chapter?.parent === item.id ? 'has-current-child' : ''}" href="#/pipeline/${item.id}" ${item === chapter ? 'aria-current="page"' : ''} ${expanded === null ? '' : `aria-expanded="${expanded}" aria-controls="wiki-children-${item.id}"`}><span>${numbers.get(item.id)}</span>${item.short}${expanded === null ? '' : '<svg class="wiki-nav-caret" viewBox="0 0 16 16" aria-hidden="true"><path d="m6 3 5 5-5 5"/></svg>'}</a>`;
    return $tf('<nav class="wiki-chapters" aria-label="Pipeline docs"><span class="wiki-nav-label">Contents</span>{0}</nav>', roots.map((item, i) => {
      const children = chapters.filter(child => child.parent === item.id);
      const expanded = chapter?.id === item.id || chapter?.parent === item.id;
      return `${i === 0 || item.category !== roots[i - 1].category ? `<p>${item.category}</p>` : ''}${itemLink(item, children.length ? expanded : null)}${children.length ? `<div class="wiki-chapter-children" id="wiki-children-${item.id}" ${expanded ? '' : 'hidden'}>${children.map(child => itemLink(child)).join('')}</div>` : ''}`;
    }).join(''));
  }
  function subsections(section) {
    return [...(section.body || '').matchAll(/<h3>(.*?)<\/h3>/g)].map((match, i) => ({id: section.id + '-' + (i + 1), title: match[1]}));
  }
  function contents(chapter) {
    return chapter.sections.map((section, i) => `<a href="#/pipeline/${chapter.id}?section=${section.id}"><span>${i + 1}.</span>${section.title}</a>${subsections(section).map((sub, j) => `<a class="wiki-toc-sub" href="#/pipeline/${chapter.id}?section=${sub.id}"><span>${i + 1}.${j + 1}.</span>${sub.title}</a>`).join('')}`).join('');
  }
  function sections(chapter) {
    return chapter.sections.map((section, i) => {
      if (section.catalog === 'verdict') return window.HyenaVerdictCatalog.render(i + 1);
      if (section.catalog) return window.HyenaSastCatalog.render(i + 1, chapter.ecosystem);
      let sub = 0;
      const body = section.body.replace(/<h3>(.*?)<\/h3>/g, (_, title) => `<h3 id="wiki-${section.id}-${++sub}" tabindex="-1"><span>${i + 1}.${sub}.</span>${title}</h3>`);
      return `<section class="wiki-section" aria-labelledby="wiki-${section.id}"><h2 id="wiki-${section.id}" tabindex="-1"><span aria-hidden="true">${i + 1}.</span>${section.title}</h2>${body}</section>`;
    }).join('');
  }
  function render(id = 'overview') {
    const index = chapters.findIndex(chapter => chapter.id === id);
    const chapter = chapters[index];
    const nav = navigation(chapter);
    if (!chapter) return $tf('<div class="wiki-layout">{0}<article class="wiki-article"><h1>Document not found</h1><p>Check the document address or choose a document to read from the contents.</p>{1}</article></div>', nav, link('overview', $t('Back to the overall flow')));
    const previous = chapters[index - 1], next = chapters[index + 1];
    const parent = chapters.find(item => item.id === (chapter.parent || chapter.id));
    const children = chapters.filter(item => item.parent === parent.id);
    const related = children.length ? $tf('<nav class="wiki-family" aria-label="{0} docs">{1}</nav>', parent.short, [parent, ...children].map(item => `<a href="#/pipeline/${item.id}" ${id === item.id ? 'aria-current="page"' : ''}><span>${numbers.get(item.id)}</span>${item === parent ? $t('Common structure') : item.short}</a>`).join('')) : '';
    return $tf('<div class="wiki-masthead"><span>HYENA / WIKI</span><span>Pipeline guide <span class="wiki-draft">Draft</span></span></div><div class="wiki-layout">{0}<article class="wiki-article" aria-labelledby="wiki-title">\n      <header class="wiki-heading"><p class="wiki-eyebrow">{1}<span>Document {2}</span></p><h1 id="wiki-title">{3}</h1><p class="wiki-lead">{4}</p><p class="wiki-revision">Document as of <time datetime="2026-10-07">2026.10.07</time></p></header>\n      {5}\n      <nav class="wiki-toc" aria-label="Contents of this document"><strong>Contents</strong>{6}</nav>\n      {7}\n      <details class="wiki-sources"><summary>Related sources and documents <span aria-hidden="true">+</span></summary><ul>{8}</ul></details>\n      <nav class="wiki-pagination" aria-label="Previous and next documents">{9}{10}</nav>\n    </article></div>', nav, chapter.parent ? link(chapter.parent, parent.short) + ' / ' + chapter.short : chapter.category, numbers.get(id), chapter.title, chapter.lead, related, contents(chapter), sections(chapter), chapter.sources.map(path => `<li><code>${path}</code></li>`).join(''), previous ? $tf('<a href="#/pipeline/{0}"><small>← Previous page</small><strong>{1}</strong></a>', previous.id, previous.short) : '<span></span>', next ? $tf('<a href="#/pipeline/{0}"><small>Next page →</small><strong>{1}</strong></a>', next.id, next.short) : $t(`<a href="#/reports"><small>Go to the dashboard →</small><strong>View analysis reports</strong></a>`));
  }

  function section(id, anchor) {
    return chapters.find(chapter => chapter.id === (id || 'overview'))?.sections.some(item => item.id === anchor || subsections(item).some(sub => sub.id === anchor))
      ? document.getElementById('wiki-' + anchor) : null;
  }
  // Keep previously shared sections and rule URLs useful after splitting the chapter.
  function resolve(id, params) {
    if (!sastFamily.includes(id)) return null;
    const next = {...params};
    let target = id;
    const rule = window.HyenaSastCatalogData.rules.find(rule => rule.id === next.rule);
    const requestedEco = ['npm', 'pypi'].includes(next.rule_eco) ? next.rule_eco : null;
    if (id === 'static-analysis') {
      if (next.rule || next.section === 'rules' || Object.keys(next).some(key => key.startsWith('rule_'))) {
        const eco = requestedEco && (!rule || rule.ecosystems.includes(requestedEco))
          ? requestedEco : rule?.ecosystems[0] || 'npm';
        target = 'static-analysis-' + eco;
      } else if (['npm', 'npm-1', 'npm-2', 'patterns'].includes(next.section)) {
        target = 'static-analysis-npm';
      } else if (next.section === 'pypi') {
        target = 'static-analysis-pypi';
      } else if (next.section === 'upstream') next.section = 'ecosystems';
    } else if (requestedEco) target = 'static-analysis-' + requestedEco;
    if (rule && target !== 'static-analysis' && !rule.ecosystems.includes(target.replace('static-analysis-', ''))) {
      target = 'static-analysis-' + rule.ecosystems[0];
    }
    if (next.rule) delete next.section;
    delete next.rule_eco;
    return target !== id || JSON.stringify(next) !== JSON.stringify(params) ? {id: target, params: next} : null;
  }
  let lastAddress = '';
  function mount() {
    const params = new URLSearchParams(location.hash.split('?')[1] || '');
    const targeted = params.has('section') || params.has('rule') || [...params.keys()].some(key => key.startsWith('rule_'));
    if (!targeted && location.hash !== lastAddress) window.scrollTo({top: 0, behavior: 'instant'});
    lastAddress = location.hash;
    window.HyenaVerdictCatalog?.mount((location.hash.match(/^#\/pipeline\/([^?]+)/) || [])[1], Object.fromEntries(params));
    const nav = document.querySelector('.wiki-chapters'), current = nav?.querySelector('[aria-current="page"]');
    if (current && nav.scrollWidth > nav.clientWidth) nav.scrollLeft += current.getBoundingClientRect().left - nav.getBoundingClientRect().left - 8;
  }
  const title = id => chapters.find(chapter => chapter.id === (id || 'overview'))?.title || $t('Document guide');
  window.HyenaGuide = {render, section, resolve, mount, title};
})();
