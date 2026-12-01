(function(){
  'use strict';
  const M=window.HyenaModel,P=window.HyenaPresentation,app=document.getElementById('app'),dialog=document.getElementById('dialog'),preview=document.getElementById('quick-preview'),signalDialog=document.getElementById('signal-dialog');
  const icons={
    book:'<path d="M12 5v16M12 5C9 3 5 3 2 4v15c3-1 7-1 10 2 3-3 7-3 10-2V4c-3-1-7-1-10 1Z"/>',
    grid:'<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',
    box:'<path d="m12 3 9 5v9l-9 5-9-5V8zM3 8l9 5 9-5M12 13v9"/>',
    report:'<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 12h8M8 16h8"/>',
    search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',review:'<circle cx="9" cy="7" r="4"/><path d="M2 21v-2a4 4 0 0 1 4-4h6a4 4 0 0 1 4 4v2M17 9l2 2 3-4"/>',
    arrow:'<path d="M4 12h16m-6-6 6 6-6 6"/>',chevron:'<path d="m9 5 7 7-7 7"/>',down:'<path d="m6 9 6 6 6-6"/>',back:'<path d="M20 12H4m6-6-6 6 6 6"/>',
    clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',calendar:'<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 11h18"/>',
    code:'<path d="m8 6-6 6 6 6m8-12 6 6-6 6m-3-15-2 18"/>',pulse:'<path d="M2 12h5l3-8 4 16 3-8h5"/>',
    check:'<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',stop:'<path d="m8 3-5 5v8l5 5h8l5-5V8l-5-5Z"/><path d="m9 9 6 6m-6 0 6-6"/>',
    minus:'<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7h.01"/>',
    alert:'<path d="m12 3 10 18H2zM12 9v4m0 4h.01"/>',help:'<circle cx="12" cy="12" r="9"/><path d="M9 9a3 3 0 0 1 6 1c0 2-3 2-3 4m0 3h.01"/>',
    lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4M12 14v3"/>',
    sliders:'<path d="M4 3v7m0 4v7m8-18v3m0 4v11m8-18v11m0 4v3M1 10h6m2-4h6m2 8h6"/>',close:'<path d="m6 6 12 12M6 18 18 6"/>',
    copy:'<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V3H3v13h5"/>',download:'<path d="M12 3v12m-5-5 5 5 5-5M4 15v6h16v-6"/>',
    refresh:'<path d="M20 7a9 9 0 1 0 1 8M20 2v6h-6"/>',menu:'<path d="M3 6h18M3 12h18M3 18h18"/>',link:'<path d="m9 15 6-6m-7 3-2 2a4 4 0 1 0 6 6l2-2m-4-12 2-2a4 4 0 0 1 6 6l-2 2"/>'
  };
  const icon=k=>`<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${icons[k]||icons.info}</svg>`;
  const e=x=>HyenaI18n.td(String(x??'')).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const codeMarkup=(code,language)=>window.HyenaCode?.render(code??'',language)??e(code);
  const value=(x,suffix='')=>x===null||x===undefined||x===''?$t('No information'):suffix==='Run'?'Run '+e(x):e(x)+suffix;
  const num=x=>new Intl.NumberFormat('ko-KR',{maximumFractionDigits:2}).format(x);
  const verdict=(x,basis)=>`<span class="verdict ${e(x||$t('unknown'))}">${icon(({benign:'check',suspicious:'alert',malicious:'stop',insufficient_evidence:'minus',inconclusive:'help',false_positive:'minus'})[x]||'info')}${e(M.LABELS[x]||(x==='false_positive'?M.REVIEWED_FALSE_POSITIVE_LABEL:$t('No information')))}${x==='insufficient_evidence'&&M.BASIS[basis]?`<small class="verdict-basis">· ${e(M.BASIS[basis])}</small>`:''}</span>`;
  // What a reader should take the report to be: a completed review answers the analysis.
  // A false positive reads "Malicious → Benign (review complete)", a confirmation "Suspicious → Malicious (review complete)".
  // Only a signed-in reviewer is told that the benign verdict was a false positive.
  const isReviewer=()=>!!window.HyenaAdmin?.enabled;
  const shownVerdict=r=>{const from=M.reviewedFrom(r),shown=M.countedLabel(r);
    if(from===null)return verdict(r.final?.label??null,r.evidenceBasis);
    return $tf('<span class="review-transition"><span class="review-from">{0}</span><span aria-hidden="true">→</span>{1}</span><small class="review-verdict-note">Review done{2}</small>', e(M.LABELS[from]||$t('No information')), verdict(shown), isReviewer()&&M.reviewedFalsePositive(r)?$t(' · False positive'):'');};
  const outcome=x=>`<span class="outcome ${e(x||$t('unknown'))}">${icon(x==='succeeded'||x==='completed'?'check':x==='blocked'?'lock':x==='partial'?'clock':x==='failed'?'alert':'minus')}${e(M.OUTCOMES[x]||M.REVIEWS[x]||$t('No information'))}</span>`;
  const review=x=>`<span class="review ${e(x||$t('unknown'))}"><i aria-hidden="true"></i>${e(M.REVIEWS[x]||$t('No information'))}</span>`;
  const ecosystemAssets={npm:'assets/brands/npm.svg',pypi:'assets/brands/pypi.svg'};
  const ecoIcon=x=>ecosystemAssets[x]?`<span class="eco-icon ${e(x)}" role="img" aria-label="${x==='pypi'?'PyPI':'npm'}" title="${x==='pypi'?'PyPI':'npm'}"><img class="ecosystem-logo" src="${ecosystemAssets[x]}" alt="" width="28" height="28"></span>`:$t('<span class="eco-icon unknown">No information</span>');
  const risk=x=>`<span class="risk ${M.knownScore(x)?'':$t('unknown')}"${M.knownScore(x)?$tf(' aria-label="Risk score {0} out of 100"', x):''}>${M.knownScore(x)?num(x):$t('No information')}</span>`;
  function time(x,short=false){if(!x||!Number.isFinite(Date.parse(x)))return $t('No information');const date=M.dateKey(x).replaceAll('-','.');return (short?date.slice(5):date)+' '+new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Seoul',hour:'2-digit',minute:'2-digit',hour12:false}).format(new Date(x));}
  function options(obj,current,all=''){return (all?`<option value="all" ${!current||current==='all'?'selected':''}>${e(all)}</option>`:'')+Object.entries(obj).map(([key,label])=>`<option value="${e(key)}" ${current===key?'selected':''}>${e(label)}</option>`).join('');}
  let route={page:'overview',params:{}},mode='normal',booting=true,loadError='',mobileOpen=false,lastPage='',lastTab='',lastListHref='#/reports',searchTimer,loadTimer,toastTimer,composing=false;
  const advancedState=new Map(),listPositions=new Map(),listFocus=new Map(),disclosureState=new Map();
  let pendingQuickFilterFocus=null;
  let filterViewportHold=null;
  let previewIds=[],previewIndex=0,previewTrigger=null,returnFocus=true,shownAggregateLink='';
  let signalReturn=null,pendingSignalReturn=null;
  const reportInfoDialog=document.getElementById('report-info-dialog');
  const REPORT_INFO_TITLES={releases:$t('Release information and history'),metadata:$t('File and report information'),pipeline:$t('Analysis stage records')};
  let reportInfoReturn=null,pendingReportInfoReturn=null,reportInfoHtml='';
  const rawSource=()=>mode==='empty'?[]:mode==='exceptions'?M.exceptionReports():M.REPORTS;
  let normalized = new WeakMap();
  const source=()=>rawSource().map(r=>{if(!normalized.has(r))normalized.set(r,P.fromMock(r));return normalized.get(r);}).map(r=>window.HyenaAdmin?.overlay?window.HyenaAdmin.overlay(r):r);
  const remote=()=>window.HyenaData.current;
  const totalReports=()=>remote()?.total_reports??source().length;
  const recency=r=>r.recency?{state:r.recency,latest:source().find(x=>x.id===r.latestReportId)}:M.recencyOf(r,source());
  function href(page,params={}){const q=new URLSearchParams(Object.entries(params).filter(([,v])=>v!==undefined&&v!==null&&v!==''));return '#/'+page+(q.size?'?'+q:'');}
  const isListHref=x=>typeof x==='string'&&/^#\/(overview|reports|review)(\?|$)/.test(x);
  function readRoute(){
    if(location.hash==='#main')history.replaceState(null,'','#/overview');
    const [path,query='']=(location.hash.slice(1)||'/overview').split('?'),parts=path.split('/').filter(Boolean),p=Object.fromEntries(new URLSearchParams(query));
    // The false-positive set is a reviewer's view; a visitor's link to it lists every verdict.
    if(p.verdict==='false_positive'&&!isReviewer())delete p.verdict;
    if(!['7','30','all','custom'].includes(p.period))p.period='30';if(!['all','npm','pypi'].includes(p.eco))p.eco='all';
    if(!['reports','versions','packages'].includes(p.group))p.group='reports';
    // The review queue opens in review order; other lists by time.
    if(!['priority','newest','oldest','created_desc','risk_asc','risk_desc'].includes(p.sort))p.sort=parts[0]==='review'?'priority':'newest';
    if(isListHref(p.return))lastListHref=p.return;
    if(!parts[0]||parts[0]==='overview'){p.date_basis='created';p.period='all';p.eco='all';delete p.from;delete p.to;}
    if(parts[0]==='review'){if(!['malicious',$t('suspicious')].includes(p.verdict))p.verdict='malicious';if(p.queue!=='low')p.queue='main';if(!['pending','in_progress','completed'].includes(p.review))p.review='pending';p.sort='priority';if(!query.includes('period='))p.period='all';}
    route={page:parts[0]||'overview',id:parts[0]==='review'?p.selected:parts[1],params:p};return route;
  }
  function scope(){const p=route.params;return {period:p.period,eco:p.eco,date_basis:p.date_basis||'created',...(p.period==='custom'?{from:p.from||M.dayOffset(M.AS_OF,-29),to:p.to||M.AS_OF}:{})};}
  const scoped=(page,extra={})=>href(page,{...scope(),...extra});
  function reportHref(r,tab='summary',extra={}){if(route.page==='review')return href('review',{...route.params,selected:r.id,tab,signal:null,citation_group:null,citation_scope:null,...extra});return href('report/'+r.id,{...scope(),tab,return:route.page==='report'?lastListHref:(location.hash||'#/overview'),...extra});}
  function navigate(target,replace=false){if(replace){history.replaceState(null,'',target);render();}else if(location.hash===target)render();else location.hash=target;}
  function setFilter(key,val,replace=false){const p={...route.params,[key]:val,page:key==='page'?val:1};if(key==='dast_result_q')p.dast_result_page=1;if(route.page==='review'){if(['period','eco','review','verdict','page','from','to','date_basis','q'].includes(key)){delete p.selected;delete p.signal;}else p.page=route.params.page;}if(['type','sev','cited','dast_review','dast_q'].includes(key)){delete p.signal;delete p.citation_group;delete p.citation_scope;}if(key==='verdict'&&val!=='insufficient_evidence')delete p.basis;if(key==='period'&&val==='custom'){p.from||=M.dayOffset(M.AS_OF,-29);p.to||=M.AS_OF;}if(key==='period'&&val!=='custom'){delete p.from;delete p.to;}navigate(href(route.page==='report'?'report/'+route.id:route.page,p),replace);}
  function rangeError(){const {from,to}=M.rangeFor(scope());return (from&&!M.validDate(from))||(to&&!M.validDate(to))||(from&&to&&from>to);}
  function scopeControls(){const p=route.params,r=M.rangeFor(scope()),list=['reports','review'].includes(route.page),choice=(key,value,label,active)=>`<button type="button" class="quick-filter-choice" data-quick-filter="${key}" data-value="${value}" aria-pressed="${active}">${label}</button>`,controls=list?$tf('<div class="scope-controls"><div class="quick-filter-group" role="group" aria-label="Period"><span class="quick-filter-label">Period</span>{0}{1}{2}</div><div class="quick-filter-group" role="group" aria-label="Ecosystem">{3}{4}{5}</div></div>', choice('period','7',$t('Last 7 days'),(p.period||'30')==='7'), choice('period','30',$t('Last 30 days'),(p.period||'30')==='30'), choice('period','all',$t('All time'),(p.period||'30')==='all'), choice('eco','all',$t('All ecosystems'),!p.eco||p.eco==='all'), choice('eco','npm','npm',p.eco==='npm'), choice('eco','pypi','PyPI',p.eco==='pypi')):$tf('<div class="scope-controls"><label class="field-select"><span class="sr-only">Date basis</span><select data-filter="date_basis" id="date-basis-filter">{0}</select></label><label class="field-select">{1}<span class="sr-only">Time range</span><select id="period-filter" data-filter="period">{2}</select></label>{3}<label class="field-select">{4}<span class="sr-only">Ecosystem</span><select id="eco-filter" data-filter="eco">{5}</select></label></div>', options({created:$t('Report created date'),collected:$t('Collected date')},p.date_basis||'created'), icon('calendar'), options({'7':$t('Last 7 days'),'30':$t('Last 30 days'),all:$t('All time'),custom:$t('Custom range')},p.period), p.period==='custom'?$tf('<label class="date-field"><span class="sr-only">Start date</span><input id="date-from" data-filter="from" type="date" min="2026-01-01" max="{0}" value="{1}"></label><span>–</span><label class="date-field"><span class="sr-only">End date</span><input id="date-to" data-filter="to" type="date" min="2026-01-01" max="{2}" value="{3}"></label>', M.AS_OF, e(p.from||M.dayOffset(M.AS_OF,-29)), M.AS_OF, e(p.to||M.AS_OF)):'', icon('box'), options({npm:'npm',pypi:'PyPI'},p.eco,$t('All ecosystems')));return `<div class="scope-bar"><p class="scope-note"><span class="scope-dates">${r.from&&r.to?e(r.from.replaceAll('-','.'))+' ~ '+e(r.to.replaceAll('-','.')):$t('All time')}</span><span>${p.date_basis==='collected'?$t('Collected date'):$t('Report created date')} · KST</span></p>${controls}${rangeError()?$t('<p class="range-error" role="alert">Check the time range. Enter valid dates and set the start date before the end date.</p>'):''}</div>`;}
  function heading(title,sub='',actions=''){return `<div class="page-heading"><div><h1>${title}</h1>${sub?`<p>${sub}</p>`:''}</div>${actions?`<div class="heading-actions">${actions}</div>`:''}</div>`;}
  // Theme: index.html sets it before first paint; the header button saves an explicit choice.
  // Without a saved choice the page keeps following the OS preference, including live changes.
  const THEME_KEY='hyena-theme';
  const savedTheme=()=>{try{const t=localStorage.getItem(THEME_KEY);return t==='light'||t==='dark'?t:null;}catch{return null;}};
  const currentTheme=()=>document.documentElement.dataset.theme==='dark'?'dark':'light';
  const themeGlyph=t=>`<svg class="icon" viewBox="0 0 24 24" aria-hidden="true" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${t==='dark'?'<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.6 4.6l1.4 1.4M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4 6 18M18 6l1.4-1.4"/>':'<path d="M20 14.2A8 8 0 0 1 9.8 4 8 8 0 1 0 20 14.2z"/>'}</svg>`;
  const themeLabel=t=>t==='dark'?$t('Switch to light mode'):$t('Switch to dark mode');
  const themeButton=()=>{const t=currentTheme();return `<button class="icon-button theme-toggle" data-action="theme" aria-pressed="${t==='dark'}" aria-label="${themeLabel(t)}" title="${themeLabel(t)}">${themeGlyph(t)}</button>`+localeButton();};
  const localeButton=()=>{const next=HyenaI18n.locale==='ko'?'en':'ko';const label=$t('Switch language');return `<button class="icon-button locale-toggle" data-action="locale" lang="${next}" aria-label="${label}" title="${label}">${next==='ko'?'\uD55C\uAD6D\uC5B4':'English'}</button>`;};
  function applyTheme(t,persist){
    document.documentElement.dataset.theme=t;
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content',t==='dark'?'#17171c':'#ffffff');
    if(persist){try{localStorage.setItem(THEME_KEY,t);}catch{}}
    const b=document.querySelector('[data-action="theme"]');
    if(b){b.setAttribute('aria-pressed',String(t==='dark'));b.setAttribute('aria-label',themeLabel(t));b.title=themeLabel(t);b.innerHTML=themeGlyph(t);}
  }
  if(!document.documentElement.dataset.theme)applyTheme(savedTheme()||(window.matchMedia?.('(prefers-color-scheme: dark)').matches?'dark':'light'),false);
  try{matchMedia('(prefers-color-scheme: dark)').addEventListener('change',ev=>{if(!savedTheme())applyTheme(ev.matches?'dark':'light',false);});}catch{}
  const REVIEW_OUTCOMES={confirmed_malicious:$t('Confirm malicious'),false_positive:$t('False positive'),inconclusive:$t('Undecidable')};
  // With administrator login the review comes from the dashboard's review records (admin.js); otherwise as the report recorded it.
  // A visitor reads a false positive as what it now is, benign; the word "false positive" is a reviewer's.
  function reviewOutcome(r){const label=r.reviewOutcome==='false_positive'&&!isReviewer()?$t('Benign'):REVIEW_OUTCOMES[r.reviewOutcome]||r.reviewOutcome;return r.reviewOutcome?$tf('<div class="review-summary"><span>Review outcome</span><strong>{0}</strong></div>', e(label)):'';}
  function shell(content){
    const page=route.page,total=booting||['loading','error'].includes(mode)||(!window.HyenaData.preview&&!remote())?null:(remote()?.scope||M.summarize(M.select(source(),scope()))).required;
    const nav=(id,title,key,url,count='')=>`<a class="nav-item ${page===id||(page==='report'&&id==='reports')?'active':''}" href="${e(url)}" ${page===id||(page==='report'&&id==='reports')?'aria-current="page"':''}>${icon(key)}<span>${title}</span>${count}</a>`;
    return $tf('<div class="shell"><header class="topbar"><button class="icon-button mobile-menu" data-action="menu" aria-label="Open or close menu" aria-controls="side-navigation" aria-expanded="{0}">{1}</button><a class="brand" href="{2}" aria-label="smiling hyena analysis overview"><img class="brand-mark" src="assets/brands/smile-hyena-mark.svg" alt="" width="32" height="32"><span>smiling hyena</span></a><span class="product-name">Package security analysis</span><form class="top-search" id="global-search-form" role="search">{3}<label class="sr-only" for="global-search">Search all packages, versions, or reports</label><input id="global-search" name="q" type="search" placeholder="Search packages or reports" autocomplete="off"><kbd aria-hidden="true">/</kbd></form>{4}{5}</header>\n      <aside class="sidebar {6}" id="side-navigation" aria-label="Main menu"><div class="workspace"><b>Package security review</b></div><nav>{7}{8}{9}{10}</nav><button class="footer-button" data-action="guide">{11}Verdict guide</button><div class="sidebar-footer">{12}<p>As of {13}</p><span class="sidebar-version">smiling hyena</span></div></aside>\n      <main class="content" id="main" data-view="{14}" tabindex="-1">{15}{16}{17}</main></div>', mobileOpen, icon('menu'), e(scoped('overview')), icon('search'), window.HyenaAdmin?.headerHtml()||'', themeButton(), mobileOpen?'open':'', nav('overview',$t('Overview'),'grid',scoped('overview')), nav('reports',$t('Packages · Reports'),'box',scoped('reports')), visitor()?'':nav('review',$t('Review list'),'review',scoped('review',{verdict:'malicious',review:'pending'}),$tf('<span class="nav-count" title="Reports awaiting review or under review for the current period and ecosystem">{0}</span>', value(total))), nav('pipeline',$t('Pipeline wiki'),'book',href('pipeline')), icon('report'), window.HyenaData&&window.HyenaData.preview?$tf('<button class="footer-button" data-action="demo">{0}Check preview state</button>', icon('sliders')):'', M.AS_OF.replaceAll('-','.'), e(page), page!=='pipeline'&&scope().date_basis==='collected'&&remote()?.missing_collected?$tf('<p class="filter-help">Of all reports, {0} with no recorded collection date are excluded from collection-date queries</p>', remote().missing_collected):'', content, page==='pipeline'?'':$t('<footer class="page-footer"><span>Automated analysis results are for reference before review. A successful analysis does not guarantee a package is safe</span></footer>'));
  }
  // Before signing in (administrator login on the server) the dashboard is read-only: no
  // review panel (admin.js) and no report download.
  const visitor=()=>Boolean(window.HyenaAdmin&&window.HyenaAdmin.visitor);
  function partTooLarge(r){return $tf('<p role="alert">This section is too large to display. {0}</p>', visitor()?$t('Sign in to download the original JSON.'):$tf('<a class="text-link" href="api/reports/{0}/download" download>Download original JSON</a>', encodeURIComponent(r.id)));}
  function emptyState(kind,title,description,actions=''){return `<section class="empty-state ${e(kind)}" role="status"><div class="empty-symbol">${icon(kind==='error'?'alert':kind==='search'?'search':'report')}</div><h2>${title}</h2><p>${description}</p><div class="empty-actions">${actions}</div></section>`;}
  function packageName(r){const name=r.name||'';if(name.startsWith('@hyena-demo/'))return '<span class="package-namespace">@hyena-demo/</span>'+e(name.slice(12));if(name.startsWith('hyena-demo-'))return '<span class="package-namespace">hyena-demo-</span>'+e(name.slice(11));return e(name)||$t('No information');}
  function recencyLabel(r){const x=recency(r);return `<span class="recency ${x.state}">${x.state==='latest'?$t('Latest analysis'):x.state==='historical'?$t('Earlier analysis'):$t('Latest status unknown')}</span>`;}
  function reasonContent(text){
    if(typeof text!=='string'||text.length<=180)return `<p class="package-context">${value(text)}</p>`;
    return $tf('<details class="reason-details"><summary><span class="reason-excerpt">{0}…</span><span class="reason-toggle"><span class="when-closed">Show full verdict reason</span><span class="when-open">Collapse verdict reason</span>{1}</span></summary><p class="package-context">{2}</p></details>', e(Array.from(text).slice(0,120).join('')), icon('down'), e(text));
  }
  function hasArtifactVariants(r){
    if(r.artifactVariants!==null&&r.artifactVariants!==undefined)return r.artifactVariants;
    const peers=source().filter(x=>M.packageKey(x)===M.packageKey(r)&&x.version===r.version);
    return new Set(peers.map(M.targetKey)).size>1;
  }
  function artifactLabel(r){return hasArtifactVariants(r)?$tf(' · File {0} · {1}', r.sha256?r.sha256.slice(0,12)+'…':$t('No information'), r.dast.profile||$t('No environment information')):'';}
  function artifactContext(r){
    if(!hasArtifactVariants(r))return '';
    if(route.page==='report'&&(route.params.tab||'summary')==='summary')return `<a id="artifact-info-${e(r.id)}" class="text-link artifact-info-link" data-report-info-open="metadata" aria-haspopup="dialog" href="${e(reportHref(r,'summary',{detail:'metadata'}))}">${e(artifactLabel(r).replace(/^ · /,''))}${icon('chevron')}</a>`;
    return $tf('<details class="target-details"><summary>{0}{1}</summary><dl><div><dt>File name</dt><dd>{2}</dd></div><div><dt>SHA-256</dt><dd class="mono">{3}</dd></div><div><dt>Observation environment</dt><dd>{4}</dd></div></dl></details>', e(artifactLabel(r).replace(/^ · /,'')), icon('down'), value(r.filename), value(r.sha256), value(r.dast.profile));
  }
  function packageCell(r,{reason=false,id=true}={}){return `<div class="package-cell">${ecoIcon(r.ecosystem)}<div><a class="package-name" translate="no" href="${e(reportHref(r))}" title="${e(r.name)}">${packageName(r)}</a>${reason?reasonContent(r.final.reason):''}<div class="package-meta"><span>v${value(r.version)}</span><span>${value(r.run,$t('Run'))}</span>${id?`<span>${e(r.id)}</span>${recencyLabel(r)}`:review(r.review)}</div>${artifactContext(r)}</div></div>`;}
  function previewButton(r){return $tf('<button class="preview-button" data-preview="{0}" aria-haspopup="dialog" aria-label="Quick view of {1} {2}">Quick view{3}</button>', e(r.id), e(r.name), e(r.version), icon('chevron'));}
  function historyNotice(r){
    const x=recency(r),others=remote()?.other_malicious?remote().other_malicious.map(a=>source().find(p=>p.id===a.report_id)).filter(Boolean):M.latestPerVersion(source().filter(p=>M.packageKey(p)===M.packageKey(r))).filter(p=>p.version!==r.version&&p.final.label==='malicious');
    let html=x.state==='historical'&&x.latest?$tf('<aside class="history-notice"><div><strong>This report is an earlier analysis result</strong><p>Latest verdict for the same version, file, and observation environment: {0}</p></div><a class="text-link" href="{1}">View latest analysis {2}{3}</a></aside>', verdict(x.latest.final.label,x.latest.evidenceBasis), e(reportHref(x.latest)), e(x.latest.id), icon('chevron')):'';
    if(others.length&&r.final.label!=='malicious')html+=$tf('<aside class="history-notice"><div><strong>This verdict applies only to this file of v{0}</strong><p>A malicious verdict is recorded for another version of the same package</p></div><a class="text-link" href="{1}">View v{2} report{3}</a></aside>', value(r.version), e(reportHref(others[0])), value(others[0].version), icon('chevron'));
    return html;
  }
  function kpi(label,count,unit,note,dest,kind=''){return `<a class="kpi ${kind}" href="${e(dest)}"><div class="kpi-label">${label}${icon('chevron')}</div><div class="kpi-value">${num(count)}<small>${unit}</small></div><p>${note}</p></a>`;}
  // Secondary information is disclosed explicitly, never removed or reinterpreted.
  function reportInfoLink(r,kind,meta='',classes=''){
    return `<a id="report-info-open-${e(kind)}" class="report-info-open ${e(classes)}" data-report-info-open="${e(kind)}" aria-haspopup="dialog" href="${e(reportHref(r,'summary',{detail:kind}))}"><span><strong>${e(REPORT_INFO_TITLES[kind])}</strong>${meta?`<small>${e(meta)}</small>`:''}</span>${icon('chevron')}</a>`;
  }
  function reviewLimit(r){
    if(r.limitationsKnown&&!r.limitations.length)return $t('<div class="review-limit brief"><span>No additional limits · default observation scope</span></div>');
    const count=r.limitationsKnown?r.limitations.length+$t(' limit(s)'):$t('No limit recorded');
    return $tf('<details class="review-limit" data-disclosure="limit:{0}"><summary id="limit-{1}">{2}<span>{3}</span><span class="limit-outcome">Dynamic analysis: {4}</span>{5}</summary>{6}</details>', e(r.id), e(r.id), icon('info'), count, e(M.OUTCOMES[r.dast.outcome]||$t('No information')), icon('down'), r.limitationsKnown?`<ul class="limitation-list">${r.limitations.map(x=>`<li>${e(x)}</li>`).join('')}</ul>`:$t('<p>No analysis limitation information</p>'));
  }
  function coverageCard(b,key,label){
    const known=b[key+'Known'],items=b[key],incomplete=key==='incomplete';
    return `<section class="coverage-card ${incomplete?'incomplete':'acquired'}"><h3>${icon(incomplete?'minus':'check')}<span>${label}</span>${known?$tf('<span class="count-pill">{0}</span>', items.length):''}</h3>${!known?$t('<p>Not recorded in the report</p>'):items.length?`<ul class="coverage-items">${items.map(x=>`<li>${e(x)}</li>`).join('')}</ul>`:''}</section>`;
  }
  function profileDetails(r){
    return $tf('<details class="profile-details" data-disclosure="profile:{0}"><summary id="profile-{1}">{2}<span>Observation environment · {3}</span>{4}</summary><dl><div><dt>Target selection</dt><dd>{5}</dd></div></dl><p class="scope-limit">{6}</p></details>', e(r.id), e(r.id), icon('box'), value(r.dast.profile), icon('down'), value(r.dast.eligibility), value(r.scopeNote));
  }
  function malRecord(record){
    let registrationUrl='https://osv.dev/vulnerability/'+encodeURIComponent(record.id);
    try{const url=new URL(record.url);if(url.protocol==='https:'&&url.hostname==='github.com'&&!url.username&&!url.password&&url.pathname.startsWith('/ossf/malicious-packages/blob/'))registrationUrl=url.href;}catch{}
    const content=`${ecoIcon(record.ecosystem)}<span class="landing-mal-copy"><span class="landing-mal-name" translate="no">${e(record.name)}</span><span class="landing-mal-id" translate="no">${e(record.id)}</span></span>`;
    return $tf('<a class="landing-mal-record" href="{0}" target="_blank" rel="noopener noreferrer" aria-label="{1} {2} View MAL registration source in a new tab">{3}{4}</a>', e(registrationUrl), e(record.name), e(record.id), content, icon('link'));
  }
  function analysisTrend(){
    const points=remote()?.trend,ecosystems=[['npm','npm'],['pypi','PyPI']],labels=[['malicious',$t('Malicious')]];
    const head=$t('<header class="landing-section-head"><h2 id="landing-trend-title">Malicious verdict trend</h2><span class="landing-trend-period">Last 30 days</span></header>');
    const known=Array.isArray(points)&&points.length&&points.every(p=>ecosystems.every(([eco])=>labels.every(([label])=>Number.isFinite(p.ecosystems?.[eco]?.[label])&&p.ecosystems[eco][label]>=0)));
    if(!known)return $tf('<section class="landing-trend" aria-labelledby="landing-trend-title">{0}<p class="landing-status">Could not load the analysis trend</p></section>', head);
    const dates=points;
    const max=Math.max(1,...points.flatMap(p=>ecosystems.flatMap(([eco])=>labels.map(([label])=>p.ecosystems[eco][label]))));
    const tick=max>=100?10**Math.floor(Math.log10(max))/2:5,ceiling=max<=4?max:Math.ceil(max/tick)*tick;
    const width=560,start=42,end=550,step=(end-start)/dates.length;
    const charts=ecosystems.map(([eco,name])=>{
      const totals=Object.fromEntries(labels.map(([label])=>[label,points.reduce((n,p)=>n+p.ecosystems[eco][label],0)]));
      const bars=dates.map((p,i)=>{
        const v=p.ecosystems[eco],x=start+i*step,center=x+step/2;
        return $tf('<g class="landing-chart-day" data-date="{0}"><title>{1} {2} malicious: {3}</title><rect class="landing-chart-hit" x="{4}" y="4" width="{5}" height="168"/>{6}<line x1="{7}" x2="{8}" y1="140" y2="146" class="landing-chart-baseline"/>{9}</g>', e(p.date), e(p.date), name, num(v.malicious), x, step, labels.map(([label])=>{
          const h=v[label]/ceiling*104,cx=center;
          return `<rect class="landing-chart-bar ${label}" x="${cx-step*.25}" y="${140-h}" width="${step*.5}" height="${h}" rx="2"/>${v[label]>0?`<text class="landing-chart-value ${label}" x="${cx}" y="${132-h}" text-anchor="middle">${num(v[label])}</text>`:''}`;
        }).join(''), center, center, i===0||i===dates.length-1||(i+1)%5===0?`<text class="landing-chart-date" x="${i===0?start:i===dates.length-1?end:center}" y="166" text-anchor="${i===0?'start':i===dates.length-1?'end':'middle'}">${e(p.date.slice(5).replace('-','.'))}</text>`:'');
      }).join('');
      return $tf('<div class="landing-trend-series {0}"><div class="landing-trend-label"><h3>{1}</h3>{2}</div><div class="landing-chart-scroll" tabindex="0" role="group" aria-label="{3} verdict chart by date"><svg class="landing-trend-chart" viewBox="0 0 {4} 180" role="img" aria-label="{5} daily verdict report counts for the last 30 days, malicious: {6}"><line x1="{7}" y1="36" x2="{8}" y2="36" class="landing-chart-guide"/><line x1="{9}" y1="140" x2="{10}" y2="140" class="landing-chart-baseline"/><text x="{11}" y="40" text-anchor="end">{12}</text><text x="{13}" y="144" text-anchor="end">0</text>{14}</svg></div>{15}</div>', eco, name, labels.map(([label,title])=>$tf('<span class="landing-trend-total {0}">{1} <strong>{2}</strong><small>reports</small></span>', label, title, num(totals[label]))).join(''), name, width, name, num(totals.malicious), start, end, start, end, start-10, num(ceiling), start-10, bars, totals.malicious===0?$t('<span class="landing-chart-empty">No malicious verdicts recorded</span>'):'');
    }).join('');
    return $tf('<section class="landing-trend" aria-labelledby="landing-trend-title">{0}<p class="landing-trend-caption">Daily reports</p><div class="landing-trend-charts">{1}</div><div class="sr-only"><table><caption>Daily verdict report counts for the last 30 days (Korea time)</caption><thead><tr><th scope="col">Date</th>{2}</tr></thead><tbody>{3}</tbody></table></div></section>', head, charts, ecosystems.map(([,name])=>labels.map(([,label])=>`<th scope="col">${name} ${label}</th>`).join('')).join(''), points.map(p=>`<tr><th scope="row">${e(p.date)}</th>${ecosystems.map(([eco])=>labels.map(([label])=>`<td>${num(p.ecosystems[eco][label])}</td>`).join('')).join('')}</tr>`).join(''));
  }
  function overview(){
    const registry=remote()?.insights?.registrations,known=registry&&['available','partial'].includes(registry.status);
    // Reuse the same aggregate response as the landing registry.
    const records=known?[...new Map((registry.records||[]).filter(r=>!r.withdrawn&&/^MAL-\d{4}-\d+$/.test(r.id||'')).map(r=>[r.id,r])).values()]:[];
    const paint=`<svg class="landing-paint" viewBox="0 0 300 300" aria-hidden="true" focusable="false"><g fill="currentColor"><path transform="translate(145 160) rotate(-14) scale(1.02 .72) translate(-150 -150)" d="M71 59C102 39 149 43 185 52C218 59 257 81 261 115C265 139 245 156 249 177C251 197 224 218 198 226C169 236 146 244 118 235C87 225 75 208 62 193C43 175 42 146 49 120C51 101 48 80 71 59Z"/><path d="M260 43C255 47 254 55 257 58C261 60 265 54 265 48C265 43 263 41 260 43Z" opacity=".86"/><ellipse cx="273" cy="31" rx="1.7" ry="3.6" transform="rotate(32 273 31)" opacity=".43"/><path d="M264 73C261 73 260 77 262 79C264 82 267 78 267 76C267 74 266 73 264 73Z" opacity=".64"/><circle cx="281" cy="55" r="1.2" opacity=".32"/><ellipse cx="289" cy="68" rx="1.1" ry="2.1" transform="rotate(61 289 68)" opacity=".5"/><path d="M27 182C23 180 20 185 24 190C29 194 33 190 30 186Z" opacity=".72"/><ellipse cx="38" cy="168" rx="1.4" ry="1" transform="rotate(-17 38 168)" opacity=".3"/><path d="M179 261C176 263 177 267 180 269C183 270 185 266 183 264C182 262 181 261 179 261Z" opacity=".48"/></g></svg>`;
    const recent=source().slice(0,Math.max(3,records.length));
    const recentList=$tf('<section class="landing-recent" aria-labelledby="landing-recent-title"><header class="landing-section-head"><h2 id="landing-recent-title">Recent analyses</h2><a class="landing-all-link" href="{0}">View all{1}</a></header>{2}</section>', e(href('reports',{period:'all',eco:'all',sort:'newest'})), icon('chevron'), recent.length?`<div class="landing-recent-list">${recent.map(r=>$tf('<a class="landing-recent-record" href="{0}" aria-label="View analysis report for {1} {2}">{3}<span class="landing-recent-package"><strong translate="no">{4}</strong><small>{5}</small></span><span class="landing-recent-result"><span class="landing-recent-verdict">{6}</span><time {7} title="Analysis time (KST)">{8}</time></span></a>', e(reportHref(r)), e(r.name), e(r.version||''), ecoIcon(r.ecosystem), packageName(r), r.version?'v'+e(r.version):$t('No version information'), shownVerdict(r), r.analyzedAt?`datetime="${e(r.analyzedAt)}"`:'', time(r.analyzedAt))).join('')}</div>`:$t('<p class="landing-status">No packages analyzed yet</p>'));


    return $tf('<div class="team-landing"><section class="landing-hero" aria-labelledby="landing-title"><div class="landing-copy"><p class="landing-kicker">Open-source package security</p><h1 id="landing-title" class="landing-wordmark" translate="no"><span>smiling</span> <span>hyena</span></h1><p class="landing-intro">Finding and reporting malicious packages on npm and PyPI</p><a class="landing-report-link" href="{0}">View reports{1}</a></div><div class="landing-emblem" aria-hidden="true">{2}<img src="assets/brands/smile-hyena-mark.svg" alt="" aria-hidden="true" width="256" height="256"></div></section>{3}<div class="landing-activity">{4}<section class="landing-registrations" aria-labelledby="landing-mal-title"><header class="landing-section-head"><h2 id="landing-mal-title" tabindex="-1">MAL ID registrations</h2></header>{5}{6}{7}</section></div>{8}</div>', e(href('reports',{period:'30',eco:'all'})), icon('arrow'), paint, analysisTrend(), recentList, records.length?`<div class="landing-mal-list">${records.map(malRecord).join('')}</div>`:`<p class="landing-status" role="status">${known?$t('No registered cases yet'):$t('Could not load registration records')}</p>`, registry?.status==='partial'?`<p class="landing-status" role="status">${registry.stale?$t('Some entries are registration records checked earlier'):$t('Only some registration records were checked')}</p>`:'', registry?.checked_at?$tf('<p class="landing-updated">OSSF registration checked {0} KST</p>', time(registry.checked_at)):'', remote()?.snapshot_at?$tf('<p class="landing-updated">Aggregated at {0} KST{1}</p>', time(remote().snapshot_at), remote()?.refreshError?$t(' · Retrying the refresh'):''):'');
  }
  function modes(){const p=route.params;return $tf('<nav class="explorer-modes" aria-label="Browse by">{0}</nav>', [['reports',$t('Full analysis history')],['versions',$t('Latest analysis per version')],['packages',$t('Grouped by package')]].map(([key,label])=>`<a class="${p.group===key?'active':''}" href="${e(href('reports',{...p,group:key,page:1}))}" ${p.group===key?'aria-current="page"':''}>${label}</a>`).join(''));}
  function filterSelect(key,label,obj,all){return `<label class="filter-item"><span>${label}</span><select id="filter-${key}" data-filter="${key}">${options(obj,route.params[key],all||$t('All'))}</select></label>`;}
  function concernFilters(){
    const p=route.params;
    const verdictGroup=[['all',$t('All verdicts')],['verdict',$t('Benign, Suspicious, Malicious')],['uncertain',$t('Verdict undetermined')]].map(([key,label])=>`<a class="${(p.concern||'all')===key?'active':''}" href="${e(href('review',{...p,concern:key,page:1}))}" ${(p.concern||'all')===key?'aria-current="true"':''}>${label}</a>`).join('');
    const independent=[['missing_risk',$t('Risk not recorded only')],['limited',$t('Analysis limited')]].map(([key,label])=>`<a class="${p[key]==='yes'?'active':''}" href="${e(href('review',{...p,[key]:p[key]==='yes'?'all':'yes',page:1}))}" ${p[key]==='yes'?'aria-current="true"':''}>${label}</a>`).join('');
    return $tf('<nav class="concern-filters" aria-label="Review concern filters"><div class="verdict-filter-group" role="group" aria-label="Verdict status: choose one">{0}</div><div class="independent-filter-group" role="group" aria-label="Independent conditions: applied together"><span class="filter-group-label">Applied together</span>{1}</div></nav><p class="filter-help concern-help">No verdict yet: insufficient evidence, undecidable, or no verdict recorded. Analysis limits and missing risk are separate conditions and can overlap</p>', verdictGroup, independent);
  }
  function listFilters(isReview){
    const p=route.params,reviewCounts=isReview?(remote()?.facets||M.summarize(M.select(source(),{...p,...scope(),group:'reports',review:'all'}))):null;
    const maps={verdict:{...Object.fromEntries(Object.entries(M.LABELS).flatMap(([k,v])=>k==='suspicious'?[[k,v],...Object.entries(M.SUSPICIOUS_SPLIT)]:[[k,v]])),...(isReviewer()?{false_positive:M.REVIEWED_FALSE_POSITIVE_LABEL}:{}),unknown:$t('No information')},basis:{...M.BASIS},review:{required:$tf('Review needed{0}', reviewCounts?` · ${reviewCounts.required}`:''),...Object.fromEntries(Object.entries(M.REVIEWS).map(([k,v])=>[k,`${v}${reviewCounts?` · ${reviewCounts.reviews[k]}`:''}`]))},sast:{...M.OUTCOMES,unknown:$t('No information')},dast:{...M.OUTCOMES,unknown:$t('No information')},concern:{verdict:$t('Benign, Suspicious, Malicious'),uncertain:$t('Verdict undetermined')},missing_risk:{yes:$t('Not recorded')},risk_min:{...M.RISK_FLOORS,...(M.riskFloor(p)!==null&&!M.RISK_FLOORS[p.risk_min]?{[p.risk_min]:$tf('{0} or higher', M.riskFloor(p))}:{})},limited:{yes:$t('Yes')},changed:{yes:$t('Changed')}};
    const count=['review','sast','dast',...(isReview?['concern','missing_risk','limited']:[])].filter(k=>p[k]&&p[k]!=='all').length+['verdict','basis','risk_min','changed'].filter(k=>p[k]&&p[k]!=='all').length;
    const open=advancedState.has(route.page)?advancedState.get(route.page):count>0;
    const names={verdict:$t('Final verdict'),basis:$t('No-findings split'),review:$t('Review status'),sast:$t('Static analysis'),dast:$t('Dynamic analysis'),concern:$t('Verdict status'),missing_risk:$t('Risk level'),risk_min:$t('Risk'),limited:$t('Analysis limitations'),changed:$t('Verdict changed')};
    const keys=Object.keys(maps).filter(k=>p[k]&&p[k]!=='all'&&maps[k][p[k]]);
    // "suspicious" is shown split by the review queue; the plain value stays valid in links.
    const scopeStats=remote()?remote().scope:M.summarize(M.select(source(),{...scope(),group:'reports'})),splitCounts=scopeStats?.suspiciousSplit||{};
    const verdictChoices=[['all',$t('All verdicts')],...Object.entries(maps.verdict).filter(([k])=>k!=='suspicious'||p.verdict==='suspicious')];
    const verdictButtons=verdictChoices.map(([value,label])=>`<button type="button" class="quick-filter-choice" data-quick-filter="verdict" data-value="${e(value)}" aria-pressed="${(p.verdict||'all')===value}">${e(label)}${Number.isFinite(splitCounts[value])?` <span class="quick-filter-count">${num(splitCounts[value])}</span>`:''}</button>`).join('');
    const basis=p.verdict==='insufficient_evidence'?filterSelect('basis',$t('No-findings split'),maps.basis,$t('All')):'';
    const reviewControl=filterSelect('review',$t('Review status'),maps.review,$t('All review statuses'));
    return $tf('<section class="filter-panel {0}" aria-label="Search and filter reports"><div class="search-row"><div class="search-input-wrap"><label class="search-field">{1}<span class="sr-only">Search reports</span><input id="report-search" data-search="reports" type="search" name="q" placeholder="Package name, version, or report ID" value="{2}" autocomplete="off" spellcheck="false"></label>{3}</div></div><div class="quick-filter-row"><span class="quick-filter-label">Final verdict</span><div class="quick-filter-group" role="group" aria-label="Final verdict">{4}</div></div><details class="advanced-filters" {5}><summary>{6}Detailed filters{7}{8}</summary><div class="advanced-filter-content"><div class="advanced-scope-filters"><label class="filter-item"><span>Date basis</span><select id="date-basis-filter" data-filter="date_basis">{9}</select></label><button type="button" class="quick-filter-choice custom-period-choice" data-quick-filter="period" data-value="custom" aria-pressed="{10}">Custom period</button>{11}</div>{12}<div class="filter-row">{13}{14}{15}{16}{17}</div><p class="filter-help">Selected conditions apply together. Run outcome and final verdict are separate</p></div></details><div class="filter-bottom"><div class="filter-chips" aria-label="Applied filters">{18}</div><button class="filter-reset" data-action="reset-filters">{19}Reset</button></div></section>', p.q?'has-query':'', icon('search'), e(p.q||''), p.q?$tf('<button class="search-clear" data-action="clear-search" aria-label="Clear search">{0}</button>', icon('close')):'', verdictButtons, open?'open':'', icon('sliders'), count?$tf('<span class="count-pill">{0}</span>', count):'', icon('down'), options({created:$t('Report created date'),collected:$t('Collected date')},p.date_basis||'created'), p.period==='custom', p.period==='custom'?$tf('<label class="date-field"><span>Start date</span><input id="date-from" data-filter="from" type="date" min="2026-01-01" max="{0}" value="{1}"></label><label class="date-field"><span>End date</span><input id="date-to" data-filter="to" type="date" min="2026-01-01" max="{2}" value="{3}"></label>', M.AS_OF, e(p.from||M.dayOffset(M.AS_OF,-29)), M.AS_OF, e(p.to||M.AS_OF)):'', isReview?concernFilters():'', filterSelect('risk_min',$t('Risk'),maps.risk_min,$t('All risk levels')), basis, reviewControl, filterSelect('sast',$t('Static analysis outcome'),maps.sast,$t('All static analysis outcomes')), filterSelect('dast',$t('Dynamic analysis outcome'),maps.dast,$t('All dynamic analysis outcomes')), keys.length?keys.map(k=>$tf('<button class="filter-chip" data-clear-filter="{0}" aria-label="Clear filter {1} {2}">{3} · {4}{5}</button>', k, names[k], e(maps[k][p[k]]), names[k], e(maps[k][p[k]]), icon('close'))).join(''):'', icon('refresh'));
  }
  // Real queues run to hundreds of pages; every number on one line pushed the page far
  // past the screen. First, last and two either side of the current page, gaps elided.
  function pageWindow(count,page){const keep=new Set([1,count]);for(let i=page-2;i<=page+2;i++)if(i>=1&&i<=count)keep.add(i);const pages=[...keep].sort((a,b)=>a-b),out=[];pages.forEach((n,i)=>{if(i&&n-pages[i-1]>1)out.push(n-pages[i-1]===2?n-1:null);out.push(n);});return out;}
  function pager(total,page){const count=Math.max(1,Math.ceil(total/10));return $tf('<nav class="pagination" aria-label="Report list pages"><button data-page="{0}" {1} aria-label="Previous page">{2}</button>{3}<button data-page="{4}" {5} aria-label="Next page">{6}</button></nav>', page-1, page<=1?'disabled':'', icon('back'), pageWindow(count,page).map(i=>i===null?'<span class="pagination-gap" aria-hidden="true">…</span>':$tf('<button data-page="{0}" class="{1}" {2} aria-label="Page {3}">{4}</button>', i, i===page?'active':'', i===page?'aria-current="page"':'', i, i)).join(''), page+1, page>=count?'disabled':'', icon('arrow'));}
  function packageExplorer(head){
    const p=route.params,groups=remote()?.groups?.map(g=>({...g,key:JSON.stringify([g.ecosystem,g.name]),matching:{length:g.matching_count},history:{length:g.history_count},latest:g.latest.map(x=>source().find(r=>r.id===x.report_id))}))||M.packageGroups(source(),{...p,...scope()}),total=remote()?.total??groups.length,page=remote()?.page||Math.max(1,Math.min(Math.ceil(total/10)||1,parseInt(p.page,10)||1));
    return head+modes()+listFilters(false)+$tf('<div class="view-definition"><strong>Packages are not merged into a single verdict</strong> Packages matching the search are grouped, and each shows the latest analysis per version, file, and environment from its full history</div><div class="result-toolbar"><span class="result-summary">Packages: <strong>{0}</strong></span></div>', total)+
      (groups.length?`<div class="package-groups">${(remote()?groups:groups.slice((page-1)*10,page*10)).map(g=>$tf('<section class="package-group"><header><div class="package-cell">{0}<div><h2 translate="no">{1}</h2><p>Versions: {2} · Matching reports: {3} of {4} total</p></div></div><a class="text-link" href="{5}">Full history{6}</a></header><div class="package-version-list">{7}</div><p class="package-group-note">{8}This summary also shows other versions outside the period and verdict filters. It is not the latest version published to the registry</p></section>', ecoIcon(g.ecosystem), e(g.name), g.versions, g.matching.length, g.history.length, e(href('reports',{period:'all',eco:g.ecosystem,package:g.key,group:'reports'})), icon('chevron'), g.latest.map(r=>$tf('<a class="package-version" href="{0}"><strong>v{1}</strong>{2}<span>{3} · {4}</span><span>{5}</span>{6}<small>File {7} · {8} · {9}</small></a>', e(reportHref(r)), value(r.version), shownVerdict(r), value(r.run,$t('Run')), e(r.id), time(r.createdAt), icon('chevron'), r.sha256?e(r.sha256.slice(0,12))+'…':$t('No information'), value(r.dast.profile), recency(r).state==='unknown'?$t('Latest status unknown'):$t('Latest analysis for the same target'))).join(''), g.latest_count>g.latest.length?$tf('Showing {0} of {1} latest analyses. See the full history for the rest. ', g.latest.length, g.latest_count):'')).join('')}</div><div class="table-footer">${pager(total,page)}</div>`:emptyState('search',$t('No packages match the conditions'),$t('Change the search term or filters'),$t('<button class="button" data-action="reset-filters">Reset search and filters</button>')));
  }
  function explorer(isReview=false){
    const p=route.params,head=`<div class="overview-top list-top">${heading(isReview?$t('Review list'):$t('Packages · Reports'))}${scopeControls()}</div>`;
    if(rangeError())return head;
    if(!isReview&&p.group==='packages')return packageExplorer(head);
    const filtered=remote()?source():M.select(source(),{...p,...scope(),...(isReview?{group:'reports'}:{})}),s=remote()?.stats||M.summarize(filtered),total=remote()?.total??filtered.length,page=remote()?.page||Math.max(1,Math.min(Math.ceil(total/10)||1,parseInt(p.page,10)||1)),rows=remote()?filtered:filtered.slice((page-1)*10,page*10);
    const tabs=isReview?'':modes();
    return head+tabs+listFilters(isReview)+(p.group==='versions'&&!isReview?$t('<div class="view-definition"><strong>The latest analysis is selected first, then filters are applied</strong> This uses the most recently generated report for the same version, file, and observation environment. An older benign run does not replace the latest result</div>'):'')+
      (p.package?$tf('<div class="active-filter-note"><span>Viewing one package</span><a href="{0}">Clear package filter{1}</a></div>', e(href(isReview?'review':'reports',{...p,package:'',page:1})), icon('close')):'')+
      $tf('<div class="result-toolbar"><span class="result-summary" aria-live="polite">Reports: <strong>{0}</strong> <span>/ Packages: {1}</span></span><label class="field-select"><span class="sr-only">Sort reports</span><select id="sort-filter" data-filter="sort">{2}</select></label></div>', s.reports, s.packages, options({priority:$t('Review priority'),newest:$t('Newest analysis first'),oldest:$t('Oldest analysis first'),created_desc:$t('Newest report first'),risk_desc:$t('Highest risk first'),risk_asc:$t('Lowest risk first')},p.sort))+
      (rows.length?$tf('<div class="table-wrap"><table class="report-table {0}"><thead><tr><th scope="col">Package · version · run</th><th scope="col">Final verdict</th><th scope="col">Risk / 100</th><th scope="col">Analyzed at · KST</th><th scope="col">Run outcome</th><th scope="col">Review status</th><th scope="col"><span class="sr-only">View report</span></th></tr></thead><tbody>{1}</tbody></table></div><div class="table-footer">{2}{3}</div>', isReview?'review-table':'', rows.map(r=>$tf('<tr data-report="{0}"><td class="list-package">{1}{2}{3}{4}</td><td data-label="Final verdict">{5}{6}</td><td data-label="Risk / 100">{7}</td><td class="analysis-time" data-label="Analyzed at · KST">{8}</td><td data-label="Run outcome"><div class="run-outcomes"><span><small>Static analysis</small>{9}</span><span><small>Dynamic analysis</small>{10}</span></div></td><td data-label="Review status">{11}</td><td class="report-actions">{12}</td></tr>', e(r.id), packageCell(r,{reason:isReview}), isReview&&r.reviewPriority==='high'?$t('<span class="priority-badge" title="There is a signal on an auto-run path, an exfiltration-grade signal, or external behavior from the sandbox">Priority review</span>'):'', isReview&&r.reviewPriority==='low'?$tf('<span class="priority-badge low" title="Only ordinary feature signals (environment variable reads, HTTP requests, process execution, module loads, etc.), so it is outside the review queue{0}">{1}</span>', r.queueSampled?$t('. Kept in the queue as part of the fixed 1% sample'):'', r.queueSampled?$t('Sample'):$t('Lowest priority')):'', isReview?$tf('<p class="review-limit"><span>Analysis limitations</span>{0}</p>', r.limitationsKnown?(r.limitations.length?e(r.limitations.join(' · ')):$t('No additional limitations recorded · limited to the default observation scope')):$t('No information')):'', shownVerdict(r), M.changed(r)?$t('<span class="changed-note">Changed from the initial verdict</span>'):'', risk(r.final.risk), time(r.analyzedAt)==='No information'?$t('No information'):`<time datetime="${e(r.analyzedAt)}">${time(r.analyzedAt).replace(' ','<br>')}</time>`, outcome(r.sast.outcome), outcome(r.dast.outcome), review(r.review), previewButton(r))).join(''), pager(total,page), p.sort.startsWith('risk')?$t('<span class="table-footer-note">Reports without a recorded risk are sorted last</span>'):''):emptyState(totalReports()?'search':'empty',totalReports()?$t('No reports match the conditions'):$t('No reports have been generated yet'),p.q?'“'+e(p.q)+$t('” matched no reports. Check the search term and filters'):$t('Change or reset the selected conditions'),$t('<button class="button primary" data-action="reset-filters">Reset search and filters</button><button class="button" data-action="reset-all">View all reports</button>')))+
      '';
  }
  const reviewWorkRecords=new Map(),reviewWorkScroll=new Map();
  let reviewWorkSaving=false;
  function reviewWorkRecord(id){
    if(!reviewWorkRecords.has(id))reviewWorkRecords.set(id,{loaded:false,loading:false,dirty:false,note:'',outcome:'',version:null,error:'',conflict:false,record:null,events:[]});
    return reviewWorkRecords.get(id);
  }
  function loadReviewWork(id,reload=false){
    const state=reviewWorkRecord(id);
    if(!isReviewer()||state.loading||(state.loaded&&!reload))return;
    state.loading=true;state.error='';
    window.HyenaAdmin.reviewDetails(id).then(data=>{
      state.record=data.review;state.version=data.review?.version??null;state.events=data.events||[];state.loaded=true;state.conflict=false;
      if(!state.dirty){state.note=data.review?.note||'';state.outcome=data.review?.outcome||'';}
    }).catch(err=>{state.error=String(err.message||err);state.loaded=true;state.conflict=true;}).finally(()=>{state.loading=false;if(route.page==='review')render();});
  }
  function reviewWorkLink(changes={}){
    return href('review',{...route.params,selected:null,signal:null,citation_group:null,citation_scope:null,tab:null,page:1,...changes});
  }
  function reviewWorkForm(r){
    const state=reviewWorkRecord(r.id);if(state.loaded&&!state.loading&&Number.isInteger(r.reviewRecord?.version)&&r.reviewRecord.version>(state.version??0)){if(state.dirty){state.conflict=true;state.error=$t('The review record has changed. Check the latest record, then save again');}else state.loaded=false;}loadReviewWork(r.id);
    const disabled=!isReviewer()||!state.loaded||state.loading||reviewWorkSaving||state.conflict||r.detailError;
    const record=state.record;
    return $tf('<section class="review-work-record" aria-label="Review record"><header><h3>Review result</h3>{0}</header>{1}{2}{3}{4}<form data-review-work-form="{5}"><fieldset {6}><legend class="sr-only">Select review result</legend><div class="review-work-outcomes">{7}</div><label class="review-work-note-label" for="review-work-note">Internal note</label><textarea id="review-work-note" data-review-work-note="{8}" rows="3" maxlength="2000" placeholder="Describe your reasoning and what you checked">{9}</textarea><div class="review-work-save-actions"><button type="button" class="button" data-review-work-progress="{10}">Save as in review</button><button type="submit" class="button primary">{11}</button></div></fieldset></form>{12}{13}</section>', record?`<span>${review(record.status)} <span>${e(record.reviewer_name)} ${time(record.updated_at)}</span></span>`:'', record?.note?$tf('<p class="review-work-saved-note"><strong>Saved note</strong>{0}</p>', e(record.note)):'', !isReviewer()?$t('<p class="muted">Only signed-in reviewers can save review results</p>'):'', state.error?`<p class="review-work-error" role="alert">${e(state.error)}</p>`:'', state.conflict?$tf('<button class="button" data-review-work-reload="{0}">Load latest record</button>', e(r.id)):'', e(r.id), disabled?'disabled':'', [['confirmed_malicious',$t('Confirm malicious')],['false_positive',$t('False positive')],['inconclusive',$t('Undecidable')]].map(([key,label])=>`<label><input type="radio" name="review-work-outcome" value="${key}" data-review-work-outcome="${e(r.id)}" ${state.outcome===key?'checked':''} required><span>${label}</span></label>`).join(''), e(r.id), e(state.note), e(r.id), reviewWorkSaving?$t('Saving'):$t('Save and review next'), record?.outcome==='confirmed_malicious'?$tf('<button class="button" data-admin="new-draft" data-report="{0}">Create report</button>', e(r.id)):'', state.events.length?$tf('<div class="review-work-history"><h4>Recent review history</h4>{0}<button class="text-link" data-admin="review" data-report="{1}">View full history{2}</button></div>', state.events.slice(0,3).map(event=>`<p><time>${time(event.at)}</time><span>${e(event.reviewer_name)}</span><span>${e(M.REVIEWS[event.to_status]||event.action||$t('Record changed'))}${event.to_outcome?' / '+e({confirmed_malicious:$t('Confirm malicious'),false_positive:$t('False positive'),inconclusive:$t('Undecidable')}[event.to_outcome]||event.to_outcome):''}</span></p>`).join(''), e(r.id), icon('chevron')):'');
  }
  function reviewWorkEvidence(r){
    const tab=['sast','dast','metadata','decision'].includes(route.params.tab)?route.params.tab:'summary';
    const links=[['summary',$t('Verdict evidence')],['sast',$t('Static analysis')],['dast',$t('Dynamic analysis')],['metadata',$t('Metadata score table')],['decision',$t('Verdict details')]];
    let body;
    if(tab==='metadata'){
      if((r.detailLoaded&&!r.detailError)||r.partsLoaded?.priority)body=metadataScoreView(r);
      else if(r.partErrors?.priority)body=$tf('<p role="alert">Could not load the metadata score table. <button class="text-link" data-part-retry="priority" data-report-id="{0}">Reload</button></p>', e(r.id));
      else body=$t('<p class="loading-title" role="status">Loading the metadata score table</p>');
    }else if(!r.detailLoaded)body=$t('<p class="loading-title" role="status">Loading report evidence</p>');
    else if(r.detailError)body=$tf('<p class="review-work-error" role="alert">{0}</p><button class="button" data-review-work-detail-retry="{1}">Reload</button>', e(r.detailError), e(r.id));
    else if(tab==='summary')body=$tf('<section class="review-work-reason"><h3>Automatic verdict reason</h3><p>{0}</p>{1}</section>{2}', e(r.final.reason||$t('The report does not record a verdict reason')), refs(r,r.final.citations,{known:r.final.citationsKnown,readable:true,locations:true}), r.limitations?.length?$tf('<section class="review-work-limit"><h3>Limitations to check</h3><ul>{0}</ul></section>', r.limitations.map(x=>`<li>${e(x)}</li>`).join('')):'');
    else body=tab==='sast'?evidenceView(r,'sast'):tab==='dast'?dastResultsView(r):decisionView(r);
    return $tf('<nav class="review-work-tabs" aria-label="Review evidence sections">{0}</nav><div class="review-work-evidence">{1}</div>', links.map(([key,label])=>`<a href="${e(reportHref(r,key))}" class="${tab===key?'active':''}" ${tab===key?'aria-current="page"':''}>${label}</a>`).join(''), body);
  }
  function reviewWorkspace(){
    if(visitor()){reviewWorkRecords.clear();return heading($t('Review list'))+emptyState('empty',$t('Sign in to review'),$t('The review list is a working screen for internal reviewers'),$t('<button class="button primary" data-admin="login">Log in</button>'));}
    const p=route.params,all=source(),rows=remote()?remote().items.map(row=>all.find(r=>r.id===row.report_id)).filter(Boolean):M.select(all,{...scope(),review:p.review}).filter(r=>(r.final.label===p.verdict||(p.verdict==='suspicious'&&r.final.label==='insufficient_evidence'))&&M.inQueue(r)===(p.queue!=='low')),total=remote()?.total??rows.length,outside=remote()?remote().outside_queue:M.select(all,{...scope(),review:'all'}).filter(r=>M.needsReview(r)&&r.final.label==='suspicious'&&!M.inQueue(r)).length;
    let selected=p.selected||rows[0]?.id;
    if(selected&&!p.selected){p.selected=selected;route.id=selected;history.replaceState(history.state,'',href('review',p));}
    const r=all.find(row=>row.id===selected),tabHeader=$tf('<div class="review-work-heading">{0}<div class="review-work-controls"><nav class="review-work-verdicts" aria-label="Automatic verdict">{1}</nav>{2}</div></div>', heading($t('Review list')), [['malicious',$t('Malicious')],[$t('suspicious'),$t('Suspicious')]].map(([key,label])=>`<a href="${e(reviewWorkLink({verdict:key}))}" class="${key===p.verdict?'active':''}" ${key===p.verdict?'aria-current="page"':''}>${label}</a>`).join(''), scopeControls());
    let detail=emptyState('empty',$t('No reports to review'),$t('Select a different verdict or review status'));
    if(remote()?.selectionError)detail=emptyState('error',$t('Could not load the selected report'),e(remote().selectionError),$t('<button class="button" data-action="restore">Reload</button>'));
    if(r){
      if(p.tab==='metadata'){
        if(!(r.detailLoaded&&!r.detailError)&&!r.partsLoaded?.priority&&!r.partErrors?.priority)window.HyenaData.part(r.id,'priority');
      }else if(!r.detailLoaded)window.HyenaData.detail(r.id);
      const fullLink=href('report/'+r.id,{...scope(),tab:'summary',return:location.hash});
      detail=$tf('<header class="review-work-detail-head"><div>{0}<div><h2 translate="no">{1}</h2><p>v{2} <span>{3} KST</span></p></div></div><a class="text-link" href="{4}">View full report{5}</a></header><div class="review-work-verdict"><span>{6}</span>{7}<span>Risk level {8}</span>{9}</div>{10}{11}', ecoIcon(r.ecosystem), e(r.name), value(r.version), time(r.analyzedAt), e(fullLink), icon('chevron'), r.review==='completed'?$t('Review applied'):$t('Automatic verdict'), shownVerdict(r), risk(r.final.risk), review(r.review), reviewWorkEvidence(r), r.detailLoaded?reviewWorkForm(r):'');
    }
    return $tf('{0}<div class="review-workspace"><aside class="review-work-queue" aria-label="Review queue">{1}<nav class="review-work-status" aria-label="Review status">{2}</nav><div class="review-work-queue-head"><strong>{3} items</strong><span>By review priority</span></div><div class="review-work-list">{4}</div>{5}</aside><section class="review-work-detail" aria-label="Review of the selected report" aria-busy="{6}">{7}</section></div>', tabHeader, p.verdict==='suspicious'?$tf('<nav class="review-work-queues" aria-label="Queue groups"><a href="{0}" class="{1}" {2}>Review queue</a><a href="{3}" class="{4}" {5} title="Suspicious reports with only ordinary feature signals. The verdict is unchanged, and 1% stay in the review queue as a sample">Lowest priority list{6}</a></nav>', e(reviewWorkLink({queue:'main'})), p.queue!=='low'?'active':'', p.queue!=='low'?'aria-current="page"':'', e(reviewWorkLink({queue:'low'})), p.queue==='low'?'active':'', p.queue==='low'?'aria-current="page"':'', outside!=null?` <span>${num(outside)}</span>`:''):'', [['pending',$t('Pending')],['in_progress',$t('In review')],['completed',$t('Done')]].map(([key,label])=>`<a href="${e(reviewWorkLink({review:key}))}" class="${key===p.review?'active':''}" ${key===p.review?'aria-current="page"':''}>${label}</a>`).join(''), num(total), rows.map(row=>`<a class="review-work-item ${row.id===selected?'active':''}" href="${e(href('review',{...p,selected:row.id,signal:null,citation_group:null,citation_scope:null,tab:null}))}" ${row.id===selected?'aria-current="true"':''}><div><strong translate="no">${e(row.name)}</strong><span>v${value(row.version)}</span></div><div>${shownVerdict(row)}${row.reviewPriority==='high'?$t('<span class="review-work-priority">Priority review</span>'):''}${row.queueSampled?$t('<span class="review-work-priority" title="A report kept in the queue as part of the fixed 1% sample from the lowest priority list. These reviews measure how much the lowest-priority rule misses">Sample</span>'):''}</div><small>${time(row.analyzedAt)}</small></a>`).join('')||$t('<p class="review-work-queue-empty">No reports match the filters</p>'), total>10?pager(total,remote()?.page||Number(p.page)||1):'', r&&(p.tab==='metadata'?!(r.detailLoaded&&!r.detailError)&&!r.partsLoaded?.priority&&!r.partErrors?.priority:!r.detailLoaded)?'true':'false', detail);
  }
  async function saveReviewWork(id,complete){
    const state=reviewWorkRecord(id);
    if(reviewWorkSaving||!isReviewer()||!state.loaded||state.conflict)return;
    if(complete&&!state.outcome)return;
    const rows=remote()?.items||[],index=rows.findIndex(r=>r.report_id===id),next=rows[index+1]?.report_id;
    const version=state.version,note=state.note,result=state.outcome;
    reviewWorkSaving=true;state.error='';render();
    try{
      const response=await window.HyenaAdmin.saveWorkspaceReview(id,{status:complete?'completed':'in_progress',outcome:complete?result:null,note,version});
      if(response.status!==200){state.error=response.status===409?$t('Another reviewer changed the record. Check the latest record and save again'):response.data.message||$t('Could not save the review result');state.conflict=response.status===409;return;}
      reviewWorkRecords.delete(id);
      if(route.page==='review'&&route.params.selected===id){
        const params={...route.params,selected:complete?next:id,review:complete?route.params.review:'in_progress',signal:null,citation_group:null,citation_scope:null,tab:null};
        history.replaceState(null,'',href('review',params));readRoute();
        await window.HyenaData.load(route);
      }
      toast(complete?$t('Review result saved'):$t('Saved as in review'));
    }catch(err){state.error=String(err.message||err);}
    finally{reviewWorkSaving=false;render();}
  }
  function scoreBlock(label,x,confidence=false,note=true){return `<div class="score-block ${confidence?'confidence-score':'risk-score'}"><span class="score-label">${label}</span><strong class="score-number ${x===null?$t('unknown'):''}">${x===null?$t('No information'):num(x)+`<small>${confidence?'%':' / 100'}</small>`}</strong>${confidence&&note?$t('<p class="score-note">This is not the probability of being malicious</p>'):''}</div>`;}
  function refs(r,ids,{known=true,readable=false,grouped=false,locations=false,scope='final',limit=null,caption=$t('Citation evidence')}={}){
    if(!known)return $tf('<p class="no-citations">{0}: no information</p>', caption);
    if(!ids.length)return $tf('<p class="no-citations">{0}: no recorded signal citations</p>', caption);
    const selected=limit?ids.slice(0,limit):ids;
    const groups=grouped?P.citationGroups(r,selected):selected.map(id=>({id,signal:P.findSignal(r,id),ids:[id]}));
    const links=groups.map(group=>{
      const signal=group.signal;
      if(!signal)return $t('<span class="citation unavailable">No linked evidence</span>');
      if(P.isSummary(signal))return $tf('<button class="citation aggregate-citation" data-stage="{0}" data-stage-report="{1}" data-summary-signal="{2}"><span class="citation-source">Summary</span><span class="citation-name">{3}</span>{4}</button>', e(signal.source), e(r.id), e(signal.id), signal.source==='sast'?$t('Static analysis run summary'):$t('Dynamic analysis run summary'), icon('chevron'));
      const source=signal.source==='sast'?$t('Static analysis'):$t('Dynamic analysis');
      const evidence=locations?(signal.evidences||[]).find(x=>x.location):null;
      const position=evidence?.lineStart?$tf('line {0}{1}', evidence.lineStart, evidence.lineEnd&&evidence.lineEnd!==evidence.lineStart?'–'+evidence.lineEnd:''):'';
      const location=evidence?`<span class="citation-location">${e(evidence.location)}${position?` <span>${e(position)}</span>`:''}</span>`:'';
      const name=grouped||locations?`<span class="citation-content"><span class="citation-name">${e(signal.title)}</span> ${location}</span>`:`<span class="citation-name">${e(signal.title)}</span>`;
      const label=`<span class="citation-source">${e(source)}</span> ${name}`;
      const tab=route.page==='report'&&route.id===r.id?(route.params.tab||'summary'):signal.source;
      const count=group.ids.length>1?$tf('<span class="citation-count">{0} signals</span>', group.ids.length):'';
      return `<a class="citation" data-signal-open aria-haspopup="dialog" href="${e(reportHref(r,tab,{signal:group.id,citation_group:grouped&&group.ids.length>1?group.id:null,citation_scope:locations||(grouped&&group.ids.length>1)?scope:null}))}">${label}${count}${icon('chevron')}</a>`;
    }).join('');
    return `<div class="citation-row ${readable?'readable-citations':''} ${grouped?'grouped-citations':''} ${locations?'located-citations':''}">${grouped?'':$tf('<span class="caption">{0}: {1}</span>', caption, ids.length)}${links}</div>`;
  }
  function registryLink(r){
    if(r.registryAvailable===false)return '';
    if(r.mock||r.synthetic)return $tf('<button class="button registry-link" disabled title="No registry page to link to">View on {0} {1}</button>', r.ecosystem==='npm'?'npm':'PyPI', icon('link'));
    const name=encodeURIComponent(r.name||'').replace(/%2F/gi,'/'),version=encodeURIComponent(r.version||'');
    const url=r.ecosystem==='npm'?`https://www.npmjs.com/package/${name}${version?'/v/'+version:''}`:r.ecosystem==='pypi'?`https://pypi.org/project/${name}/${version?version+'/':''}`:null;
    return url?$tf('<a class="button registry-link" href="{0}" target="_blank" rel="noopener noreferrer">View on {1} {2}</a>', e(url), r.ecosystem==='npm'?'npm':'PyPI', icon('link')):'';
  }
  function publisherStatus(c){return {new:$t('First seen in this package'),existing:$t('Earlier release history exists'),unknown:$t('Not comparable'),first_release:$t('First release, so there is no history to compare')}[c.publisher_status]||$t('Cannot tell whether this is new');}
  function packageContext(r){
    const c=r.packageContext||{},d=c.downloads,releases=Array.isArray(c.releases)?c.releases:[],release=releases.find(x=>x.version===r.version);
    const count=typeof d?.count==='number'&&Number.isFinite(d.count)&&d.count>=0?new Intl.NumberFormat('ko-KR').format(d.count)+$t(' downloads'):$t('No information');
    const published=r.publishedAt||release?.published_at,day=M.dateKey(published);
    const shortDates=typeof d?.start==='string'&&typeof d?.end==='string'&&d.start.slice(0,4)===M.AS_OF.slice(0,4)&&d.end.slice(0,4)===M.AS_OF.slice(0,4);
    const period=d?.start&&d?.end?(shortDates?`${d.start.slice(5).replace('-','.')} ~ ${d.end.slice(5).replace('-','.')}`:`${d.start} ~ ${d.end}`):d?.period||$t('No aggregation period information');
    return $tf('<section class="package-context-panel" aria-label="Package release information"><div class="panel-head"><h2>Package release information</h2></div>\n      {0}</section>', c.status==='loading'?$t('<p role="status">Loading release history and download statistics…</p>'):$tf('<div class="package-facts"><div><span>Publisher of the analyzed version</span><strong>{0}</strong><small>{1}</small></div><div><span>Weekly downloads</span><strong>{2}</strong><small>Across all versions{3}</small></div><div><span>Release date of the analyzed version</span><strong>{4}</strong><small>Based on v{5}</small></div><div><span>Gap since previous release</span><strong>{6}</strong><small>Based on the release history available</small></div></div>\n      <div class="package-context-footer">{7}<span>Release history and download counts are as of the latest lookup</span></div>\n      {8}', value(c.publisher), e(publisherStatus(c)), count, d?'<br>'+e(period):'', day?e(day.replaceAll('-','.')):$t('No information'), value(r.version), release?.gap_days==null?$t('No information'):value(release.gap_days,$t(' days')), reportInfoLink(r,'releases',releases.length?releases.length+$t(' versions'):$t('No information'),'compact-info-link release-history'), c.status==='unavailable'?$t('<p class="filter-help">Could not load registry information</p><button class="button" data-context-retry="')+e(r.id)+$t('">Look up again</button>'):''));
  }
  function sourceCode(x,context,source='sast',unavailable){
    const location=x.location||$t('No location information'),match=x.lineStart?$tf('line {0}{1}', x.lineStart, x.lineEnd&&x.lineEnd!==x.lineStart?'–'+x.lineEnd:''):'';
    const recordedOnly=source==='sast'&&P.useRecordedExcerpt(x,context);
    let code,range=match?$tf('Detected: {0}', match):(source==='sast'?$t('Stored excerpt'):$t('Observation log')),caption='';
    if(!recordedOnly&&context&&String(context.excerpt||'').trim()){
      const lines=String(context.excerpt||'').split('\n'),start=Number.isInteger(context.line_start)?context.line_start:1,end=start+lines.length-1;
      const syntax=window.HyenaCode?.lines(context.excerpt,source==='sast'?location:'text')||lines.map(e);
      const fragment=context.partial_start===true||context.partial_end===true;
      range=start===end?$tf('line {0}{1}', start, fragment?$t(' (partial)'):''):$tf('{0}, lines {1}–{2}', context.scope==='function'?$t('Function'):$t('Nearby code'), start, end);
      caption=context.truncated?(fragment?$t('Only the area around the detected construct is shown'):$t('Some code is omitted because of the length limit')):'';
      let offset=0;
      const rendered=lines.map((line,i)=>{
        const from=Math.max(0,context.highlight_start-offset),to=Math.min(line.length,context.highlight_end-offset);
        const highlighted=Number.isInteger(from)&&Number.isInteger(to)&&to>from?(window.HyenaCode?window.HyenaCode.markHtml(syntax[i],from,to):`${e(line.slice(0,from))}<mark class="source-match">${e(line.slice(from,to))}</mark>${e(line.slice(to))}`):syntax[i];
        offset+=line.length+1;
        return `<span class="source-line ${start+i>=context.match_start&&start+i<=context.match_end?'matched-line':''}"><span class="line-number" aria-hidden="true">${start+i}</span><span class="source-text">${highlighted}</span></span>`;
      }).join('');
      code=$tf('<pre class="code-block numbered-code {0}" tabindex="0" role="region" aria-label="Package code, {1}" style="--line-digits:{2}"><code translate="no">{3}</code></pre>', fragment?'code-fragment':'', e(location), Math.max(2,String(end).length), rendered);
    }else{
      code=x.excerpt?`<pre class="code-block ${recordedOnly?'recorded-code':''}" tabindex="0" role="region" aria-label="${e(location)} ${source==='sast'?$t('Code excerpt'):$t('Observation log')}"><code translate="no">${codeMarkup(x.excerpt,source==='sast'?location:'text')}</code></pre>`:$t('<p class="code-empty">No excerpt was recorded in the report.</p>');
      if(!recordedOnly&&source==='sast'&&x.excerpt&&x.lineStart)caption=({
        missing_file:$t('The original file was not found, so only the stored excerpt is shown'),
        unavailable_file:$t('The original file could not be read, so only the stored excerpt is shown'),
        not_text:$t('The original could not be read as text, so only the stored excerpt is shown'),
        source_mismatch:$t('The detected construct was not found in the original, so only the stored excerpt is shown'),
        location_not_found:$t('The detection location was not found in the original, so only the stored excerpt is shown'),
        scan_limit:$t('The code lookup range was exceeded, so only the stored excerpt is shown'),
        context_limit:$t('The report\'s code display limit was exceeded, so only the stored excerpt is shown'),
      })[unavailable?.reason]||$t('Only the detected portions are stored in this report');
    }
    return `<figure class="code-frame evidence-snippet"><figcaption class="code-header"><strong class="code-title" translate="no">${e(location)}</strong><span class="code-location">${e(range)}</span></figcaption>${code}${caption?`<p class="code-caption">${e(caption)}</p>`:''}${!recordedOnly&&context?.truncated?$tf('<details class="excerpt-original"><summary>Detected construct, original text{0}</summary><pre class="code-block" tabindex="0" role="region" aria-label="Detected construct, original text"><code translate="no">{1}</code></pre></details>', icon('down'), x.excerpt?codeMarkup(x.excerpt,source==='sast'?location:'text'):value(x.excerpt)):''}</figure>`;
  }
  function metadata(r){return $tf('<section class="metadata-section"><h2>Package and report information</h2><dl class="metadata"><div><dt>Ecosystem</dt><dd>{0}</dd></div><div><dt>Version / analysis run</dt><dd>{1} / {2}</dd></div><div class="full"><dt>File name</dt><dd class="mono">{3}</dd></div><div class="full"><dt>SHA-256</dt><dd class="hash-row"><code>{4}</code><button class="icon-button" data-copy-hash="{5}" aria-label="Copy SHA-256" {6}>{7}</button></dd><p class="hash-caption">SHA-256 hash of the analyzed file. Use it to check that two files are the same</p></div><div><dt>Collected at (KST)</dt><dd>{8}</dd></div><div><dt>Analyzed at (KST)</dt><dd>{9}</dd></div><div><dt>Report created at (KST)</dt><dd>{10}</dd></div><div><dt>Report ID</dt><dd class="mono">{11}</dd></div></dl></section>', value(r.ecosystem==='pypi'?'PyPI':r.ecosystem), value(r.version), value(r.run,$t('Run')), value(r.filename), value(r.sha256), e(r.id), !r.sha256?'disabled':'', icon('copy'), time(r.collectedAt), time(r.analyzedAt), time(r.createdAt), value(r.id));}

  function reportInfoBody(r,kind){
    if(kind==='metadata')return metadata(r);
    if(kind==='pipeline')return $tf('<p class="filter-help">Per-stage results and processing times recorded in the report</p><ol class="stage-records">{0}</ol>', M.STAGES.map(([key,label],i)=>{const stage=r.stages.find(x=>x.key===key);return $tf('<li><header><span class="stage-number">{0}</span><h3>{1}</h3>{2}</header><dl><div><dt>Processing time</dt><dd>{3}</dd></div></dl><p>{4}</p></li>', String(i+1).padStart(2,'0'), e(label), outcome(stage?.outcome), value(stage?.duration,$t(' s')), value(stage?.detail,''));}).join(''));
    const context=r.packageContext||{},downloads=context.downloads,releases=Array.isArray(context.releases)?context.releases:[];
    if(context.status==='loading')return $t('<p role="status">Loading release information…</p>');
    const details=$tf('<section class="registry-details"><h3>Registry information</h3><dl class="metadata"><div><dt>Author recorded in the analyzed version</dt><dd>{0}</dd></div><div><dt>Current owner and maintainers</dt><dd>{1}</dd></div><div><dt>Publisher of the analyzed version</dt><dd>{2}</dd></div><div><dt>Comparison with previous publisher</dt><dd>{3}</dd></div><div class="full"><dt>Comparison basis</dt><dd>{4}</dd></div><div><dt>Weekly download source</dt><dd>{5}</dd></div><div><dt>Download aggregation period</dt><dd>{6}</dd></div><div><dt>Statistics fetched at (KST)</dt><dd>{7}</dd></div><div><dt>Registry fetched at (KST)</dt><dd>{8}</dd></div></dl><p class="filter-help">This is reference information from the current registry and may differ from what existed at analysis time</p></section>', value(context.author), value(Array.isArray(context.maintainers)?context.maintainers.join(', '):null), value(context.publisher), e(publisherStatus(context)), value(context.publisher_basis), value(downloads?.source), downloads?.start&&downloads?.end?e(downloads.start)+' ~ '+e(downloads.end):value(downloads?.period), time(downloads?.fetched_at), time(context.fetched_at));
    const history=releases.length?$tf('<div class="table-wrap" tabindex="0" role="region" aria-label="Release history by version"><table><thead><tr><th scope="col">Version</th><th scope="col">Released at (KST)</th><th scope="col">Gap since previous release</th><th scope="col">Publisher</th></tr></thead><tbody>{0}</tbody></table></div>', releases.map(x=>`<tr ${x.version===r.version?'class="current-release"':''}><td><strong>${value(x.version)}</strong>${x.version===r.version?$t(' <span class="small">analyzed version</span>'):''}</td><td>${time(x.published_at)}</td><td>${x.gap_days==null?$t('No information'):value(x.gap_days,$t(' days'))}</td><td>${value(x.publisher)}</td></tr>`).join('')):$tf('<p>No release history information</p>{0}', context.status==='unavailable'?$tf('<button class="button" data-context-retry="{0}">Look up again</button>', e(r.id)):'');
    return $tf('{0}<section class="release-history-content"><h3>Release history by version</h3>{1}</section>', details, history);
  }

  function openReportInfo(link){
    history.pushState({hyenaReportInfo:{hash:location.hash,y:scrollY,trigger:link.id}},'',link.getAttribute('href'));
    render();
  }
  function closeReportInfo(){
    if(history.state?.hyenaReportInfo){history.back();return;}
    navigate(href('report/'+route.id,{...route.params,detail:null}),true);
  }
  function showReportInfo(r,kind){
    const key=r.id+':'+kind,body=reportInfoBody(r,kind);
    if(reportInfoDialog.open&&reportInfoDialog.dataset.key===key){
      if(reportInfoHtml!==body){const holder=reportInfoDialog.querySelector('.report-info-body'),y=holder.scrollTop;holder.innerHTML=body;holder.scrollTop=y;reportInfoHtml=body;}
      return;
    }
    reportInfoReturn=history.state?.hyenaReportInfo||{hash:href('report/'+r.id,{...route.params,detail:null}),y:scrollY,trigger:'report-info-open-'+kind};
    reportInfoDialog.dataset.key=key;reportInfoHtml=body;
    reportInfoDialog.innerHTML=$tf('<header class="signal-dialog-head"><div class="signal-dialog-identity"><h2 id="report-info-title" tabindex="-1">{0}</h2><p class="signal-dialog-kicker">{1} <span translate="no">{2}</span></p></div><button class="icon-button" data-report-info-close aria-label="Close details">{3}</button></header><div class="signal-dialog-scroll report-info-body" tabindex="0" role="region" aria-label="{4}">{5}</div>', e(REPORT_INFO_TITLES[kind]), e(r.name), e(r.version), icon('close'), e(REPORT_INFO_TITLES[kind]), body);
    if(!reportInfoDialog.open)reportInfoDialog.showModal();
    document.body.classList.add('report-info-is-open');
    document.getElementById('report-info-title').focus({preventScroll:true});
  }
  function overviewLimitations(r){
    const items=[...new Set(r.limitations.filter(x=>typeof x==='string'&&x.trim()))];
    if(r.dast.cause&&!items.some(x=>x.includes(r.dast.cause)))items.push(r.dast.cause);
    if(r.limitationsKnown&&!items.length)return '';
    return $tf('<section class="overview-limitations" aria-label="Analysis limitations"><div class="panel-head"><h2>Analysis limitations</h2><a class="text-link" href="{0}">View analysis scope{1}</a></div>{2}{3}</section>', e(reportHref(r,'dast')), icon('chevron'), items.map(x=>`<p>${e(x)}</p>`).join(''), !r.limitationsKnown?$t('<p>No analysis limitation information was recorded</p>'):'');
  }
  function relatedReports(r){
    const peers=M.sortReports(source().filter(x=>x.id!==r.id&&M.packageKey(x)===M.packageKey(r)),'created_desc');
    const total=remote()?.total,more=Number.isFinite(total)&&total>peers.length+1;
    if(!peers.length&&!more)return '';
    const all=href('reports',{period:'all',eco:r.ecosystem,package:M.packageKey(r),group:'reports'});
    return $tf('<section class="related-section"><div class="panel-head"><h2>Other reports for the same package</h2>{0}</div>{1}</section>', more?$tf('<a class="text-link" href="{0}">View full history{1}</a>', e(all), icon('chevron')):$tf('<span>Reports: {0}</span>', peers.length), peers.length?$tf('<div class="table-wrap"><table class="related-table overview-related-table"><thead><tr><th scope="col">Version / run</th><th scope="col">Analyzed at (KST)</th><th scope="col">Final verdict</th><th scope="col"><span class="sr-only">Report</span></th></tr></thead><tbody>{0}</tbody></table></div>', peers.map(x=>$tf('<tr><td><strong>v{0}</strong><small>{1}</small></td><td>{2}</td><td>{3}</td><td><a class="text-link" href="{4}" aria-label="View report for v{5}, run {6}">View{7}</a></td></tr>{8}', value(x.version), value(x.run,$t('Run')), time(x.analyzedAt||x.createdAt), verdict(x.final.label,x.evidenceBasis), e(reportHref(x)), e(x.version), e(x.run), icon('chevron'), hasArtifactVariants(x)?`<tr class="related-artifact"><td colspan="4">${artifactContext(x)}</td></tr>`:'')).join('')):$t('<p class="muted">Other reports are available in the full history</p>'));
  }
  function metadataScoreView(r){
    const m=P.metadataPriority(r.collectorPriority,r.ecosystem);
    const pointText=row=>row.points!==null?(row.points>0?'+':'')+row.points+$t(' pts'):row.key==='trusted_publish_demoted'?$t('Deduction not recorded'):row.status==='error'?$t('Scoring failed'):$t('Score not recorded');
    const states={matched:$t('Applies'),adjustment:$t('Score adjusted'),error:$t('Scoring error'),unknown:$t('Other record')};
    const changeBody=row=>row.changes.length?`<div class="metadata-changes">${row.changes.map(change=>{
      const label=change.name==='publisher'?$t('Publisher'):change.name==='maintainers'?$t('Maintainer list'):change.name;
      if(['fact','version','name'].includes(change.comparison)){
        const labels=change.comparison==='name'?[$t('Analyzed package'),$t('Compared package')]:[$t('Previous version'),$t('Current version')];
        return `<div class="metadata-change"><strong>${e(label)}</strong><dl>${change.comparison==='fact'?`<div><dt>${row.key==='release_burst'?$t('Release time'):$t('Yank reason')}</dt><dd><code>${e(change.after||$t('none recorded'))}</code></dd></div>`:`<div><dt>${labels[0]}</dt><dd><code>${e(change.before||$t('none recorded'))}</code></dd></div><div><dt>${labels[1]}</dt><dd><code>${e(change.after||$t('none recorded'))}</code></dd></div>`}</dl>${change.truncated?$t('<p class="filter-help">Part of a long value was omitted from this record.</p>'):''}</div>`;
      }
      const baseline=change.comparison==='burst_baseline'?$t('Baseline before the release burst'):$t('Immediately previous version');
      const before=!change.previous_available?$t('No comparison record · baseline is an empty list'):change.before===null?$t('Not registered'):change.before||$t('Empty value');
      const after=change.after===null?$t('Not registered'):change.after||$t('Empty value');
      return $tf('<div class="metadata-change"><div class="metadata-change-heading"><strong>{0}</strong><span>{1}{2} → current v{3}</span></div><dl><div><dt>Previous</dt><dd><code>{4}</code></dd></div><div><dt>Current</dt><dd><code>{5}</code></dd></div></dl>{6}</div>', e(label), e(baseline), change.previous_version?' v'+e(change.previous_version):'', e(r.version||$t('No information')), e(before), e(after), change.truncated?$t('<p class="filter-help">Part of a long value was omitted from this record.</p>'):'');
    }).join('')}</div>`:row.changeExpected?$t('<p class="metadata-change-missing">The specific previous and current values were not saved in the report.</p>'):'';

    const table=m.rows.length?$tf('<div class="table-wrap"><table class="metadata-score-table"><caption class="sr-only">Metadata score items applied, as recorded in the report</caption><thead><tr><th scope="col">Category</th><th scope="col">Score item · description</th><th scope="col">Recorded adjustment</th></tr></thead><tbody>{0}</tbody></table></div>', m.rows.map(row=>`<tr><td>${e(states[row.status])}</td><td>${row.changeExpected?`<details class="metadata-rule"><summary>${e(row.title)}${icon('down')}</summary>${row.detail?`<p>${e(row.detail)}</p>`:''}${changeBody(row)}</details>`:`<span title="${e(row.description)}">${e(row.title)}</span>`}${row.changePreview?`<span class="metadata-change-preview">${e(row.changePreview)}</span>`:''}${row.changeExpected&&row.detail?`<span class="metadata-rule-detail">${e(row.detail)}</span>`:''}${row.status==='unknown'?`<code>${e(row.raw)}</code>`:''}</td><td class="metadata-points">${e(pointText(row))}</td></tr>`).join('')):`<p class="rule-empty">${e(m.emptyMessage)}</p>`;
    return $tf('<section class="metadata-score-view"><div class="analysis-heading"><div><h2>Metadata score table</h2><p>Items recorded when this report was collected.</p></div></div><div class="metadata-score-total"><span>Collection priority score</span><strong>{0}</strong></div><p class="view-definition">A higher score is processed earlier in the collection and analysis queue. <strong>It is not a malicious verdict score or a probability of being malicious.</strong> The priority bonus for waiting time is not included.</p><h3>Recorded applied items{1}</h3><p class="filter-help">Expand a change item to see the specifics at collection time.</p>{2}{3}{4}<details class="metadata-reference"><summary>Show the full scoring criteria · {5}{6}</summary><p class="filter-help">Criteria as of 2026-10-09. For past reports, the actual adjustments in the record above take precedence. Items not on the list are not assumed to be non-applicable.</p><div class="table-wrap"><table class="metadata-score-table"><thead><tr><th scope="col">Item</th><th scope="col">Base score</th><th scope="col">Description</th></tr></thead><tbody>{7}</tbody></table></div></details></section>', m.score===null?$t('No information'):e(m.score)+'<small> / 100</small>', m.rows.length?' · '+m.rows.length+'':'', table, m.detailsOmitted?$tf('<p class="filter-help">{0} change entries were omitted because of the storage size limit. The adjustments above are the full computed result.</p>', e(m.detailsOmitted)):'', m.rows.some(x=>x.key==='trusted_publish_demoted')?$t('<p class="filter-help">Some reports store only whether the trusted-publish deduction applied. Individual deduction amounts are not estimated, and the total above shows the value saved in the report.</p>'):'', r.ecosystem==='pypi'?'PyPI':e(r.ecosystem||$t('No ecosystem info')), icon('down'), P.metadataRules(r.ecosystem).map(rule=>`<tr><th scope="row">${e(rule.title)}</th><td>${e(rule.points)}</td><td>${e(rule.description)}</td></tr>`).join(''));
  }
  function metadataScoreLink(r){
    const m=P.metadataPriority(r.collectorPriority,r.ecosystem);
    return $tf('<a class="metadata-score-link" href="{0}"><span><strong>Metadata score table</strong><small>Collection priority · {1}{2}</small></span>{3}</a>', e(reportHref(r,'metadata')), m.score===null?$t('No information'):e(m.score)+$t(' pts'), m.rows.length?$t(' · Applied records ')+m.rows.length+'':'', icon('chevron'));
  }
  function reportSummary(r){
    return $tf('<section class="decision-panel {0}"><div><span class="decision-label">Final verdict</span><div class="decision-verdict">{1}<a class="decision-change" href="{2}">View verdict details{3}</a></div><p class="decision-reason">{4}</p></div><div class="score-grid">{5}{6}</div></section>\n      <div class="summary-run-line"><a class="text-link" href="{7}">Static analysis {8}</a><a class="text-link" href="{9}">Dynamic analysis {10}</a></div>\n      {11}{12}{13}{14}\n      <section class="overview-details" aria-label="Report details"><div class="overview-detail-links">{15}</div></section>\n      {16}{17}', e(M.countedLabel(r)??r.final.label), shownVerdict(r), e(reportHref(r,'decision')), icon('chevron'), e(P.overviewSummary(r)), scoreBlock($t('Risk level'),r.final.risk), scoreBlock($t('Verdict confidence'),r.final.confidence,true), e(reportHref(r,'sast')), outcome(r.sast.outcome), e(reportHref(r,'dast')), outcome(r.dast.outcome), r.overviewError?$tf('<p class="filter-help" role="status">Could not load the full verdict explanation, so the summary from the list is shown. <button class="text-link" data-overview-retry="{0}">Reload</button></p>', e(r.id)):'', overviewLimitations(r), metadataScoreLink(r), packageContext(r), reportInfoLink(r,'metadata',r.filename||$t('No file information'),'metadata-details'), window.HyenaAdmin?.enabled?$tf('<section class="overview-review"><h2>Review</h2>{0}</section>', remote()?.reviewLoading?$t('<p role="status">Loading review records…</p>'):remote()?.reviewError?$t('<p role="alert">Could not load review records</p><button class="button" data-action="restore">Reload</button>'):window.HyenaAdmin.panelHtml(r)):reviewOutcome(r), relatedReports(r));
  }
  // Nearby code is a lexical hint, not proof of a mitigating condition.
  // Show it separately only when the package code window does not already include it.
  function signalContext(s){
    const rows=[];
    if(s.guard&&!P.guardIsVisible(s))rows.push($tf('<p class="signal-context">{0}<span>Code to check together: <code>{1}</code></span></p>', icon('info'), e(s.guard)));
    return rows.join('');
  }
  const ruleSources=new Map();

  function readableRuleCode(code){
    const lines=String(code||'').split('\n'),indents=lines.filter(line=>line.trim()).map(line=>line.match(/^\s*/)[0].length),indent=indents.length?Math.min(...indents):0;
    return lines.map(line=>line.slice(indent)).join('\n');
  }
  function inlineRuleSource(data){
    if(data.status!=='available')return $tf('<header class="rule-heading"><h3>Detection condition</h3></header><p class="rule-unavailable">{0}</p>', value(data.reason));
    const primary=Array.isArray(data.primary_sections)?data.primary_sections:[];
    const block=section=>$tf('<figure class="rule-code-section code-frame"><figcaption class="code-header"><strong class="code-title" translate="no">{0}</strong><span class="code-location"><span translate="no">{1}</span><span>Source lines {2}–{3}</span></span></figcaption><pre class="code-block rule-code" tabindex="0" role="region" aria-label="{4} check code"><code translate="no">{5}</code></pre></figure>', e(section.display_title||(section.kind==='rule'?$t('Detection condition'):section.title)), e(section.file), section.start, section.end, e(section.display_title||section.title), codeMarkup(readableRuleCode(section.display_code??section.code),section.file||'python'));
    return $tf('<div class="rule-source-view"><header class="rule-heading"><h3>Detection condition</h3><code class="rule-identity" translate="no">{0}</code>{1}</header>\n      {2}<div class="rule-implementation-code">{3}</div></div>', e(data.rule_id), data.source_kind==='current'?$t('<span class="rule-source-basis" title="Based on the current analyzer source">Current code</span>'):'', primary.length&&data.path_identified===false?$t('<p class="rule-source-note">Could not identify which part of the check was used for this detection. The code below is the shared code of the rule.</p>'):'', primary.length?primary.map(block).join(''):$t('<p class="code-unavailable">The check code for this signal is not available.</p>'));
  }

  async function loadInlineRule(card){
    const holder=card.querySelector('[data-rule-panel]');
    if(!card.open||!holder||holder.dataset.loaded)return;
    holder.dataset.loaded='true';
    holder.setAttribute('aria-busy','true');
    const key=JSON.stringify([holder.dataset.ruleReport,holder.dataset.rulePanel]);
    if(!ruleSources.has(key)){
      const request=Promise.resolve().then(()=>window.HyenaData.ruleSource(holder.dataset.ruleReport,holder.dataset.rulePanel)).catch(()=>{
        ruleSources.delete(key);
        return {status:'unavailable',reason:$t('Could not load the check code'),retry:true};
      });
      ruleSources.set(key,request);
      if(ruleSources.size>8)ruleSources.delete(ruleSources.keys().next().value);
    }
    const data=await ruleSources.get(key);
    if(!holder.isConnected)return;
    holder.innerHTML=inlineRuleSource(data)+(data.retry?$t('<button class="button" data-rule-retry>Reload</button>'):'');
    holder.setAttribute('aria-busy','false');
    if(data.retry)delete holder.dataset.loaded;
  }
  function signalCard(r,s,index){
    const selected=route.params.signal===s.id;
    return `<article class="signal-card ${selected?'selected':''}" id="signal-${e(s.id||s.source+'-'+index)}"><a class="signal-open" data-signal-open aria-haspopup="dialog" href="${e(href(route.page==='review'?'review':'report/'+r.id,{...route.params,selected:route.page==='review'?r.id:undefined,tab:s.source,signal:s.id}))}"><span class="signal-summary"><strong class="signal-title">${e(s.title)}</strong><span class="signal-description">${e(s.reason&&s.reason!==s.title?s.reason:$t('No separate detail was recorded in the report'))}</span><span class="signal-row-meta">${signalStatus(r,s)}</span></span></a></article>`;
  }
  function signalStatus(r,s){
    return `<span class="signal-status">${signalSeverity(s)}<span class="citation-marker">${r.final.citationsKnown?(r.final.citations.includes(s.id)?$t('Cited in final verdict'):$t('Not cited in final verdict')):$t('No final verdict citation information')}</span></span>`;
  }
  function signalSeverity(s){
    return $tf('<span class="sev {0}">Severity {1}</span>', e(s.severity), e(M.SEVERITIES[s.severity]||$t('No information')));
  }
  const DAST_TYPES={process:$t('Process'),file:$t('File'),env:$t('environment variable'),dns:'DNS',network:$t('Network'),module:$t('Module'),code:$t('Code behavior'),wait:$t('Pending'),other:$t('Other')};
  function observationView(s){
    return s.observation||window.HyenaDast?.describe(s.observationRaw||{signal_type:s.rawType||s.ruleId||s.type,payload:s.payload||{},evidence:(s.evidences||[]).map(x=>({location:x.location,excerpt:x.excerpt}))})||{category:'other',title:s.title,summary:s.reason,fields:[]};
  }
  const observationClock=new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Seoul',hour:'2-digit',minute:'2-digit',second:'2-digit',fractionalSecondDigits:3,hourCycle:'h23'});
  function observationEpoch(stamp){return typeof stamp==='string'&&/(?:Z|[+-]\d{2}:\d{2})$/i.test(stamp)&&Number.isFinite(Date.parse(stamp))?Date.parse(stamp):null;}
  function observationTime(stamp,full=false){
    const epoch=observationEpoch(stamp);if(epoch===null)return null;
    const clock=observationClock.format(new Date(epoch));
    return full?M.dateKey(stamp).replaceAll('-','.')+' '+clock:clock;
  }
  function dastMatches(s,query){
    const q=typeof query==='string'?query.trim().toLowerCase():'';if(!q)return true;
    const view=observationView(s);
    return [view.title,view.target,...(view.fields||[]).map(f=>f.value)].some(value=>typeof value==='string'&&value.toLowerCase().includes(q));
  }
  function observationResult(view){
    const result=view.result||{label:$t('Result not recorded'),tone:'neutral'};
    return `<span class="observation-result ${e(result.tone)}">${e(result.label)}</span>`;
  }
  function dastEventRow(r,s,index){
    const view=observationView(s),at=observationTime(view.time),cited=r.final.citationsKnown&&r.final.citations.includes(s.id);
    return `<a class="dast-event-row ${route.params.signal===s.id?'selected':''}" id="signal-${e(s.id||'dast-'+index)}" data-signal-open aria-haspopup="dialog" href="${e(href(route.page==='review'?'review':'report/'+r.id,{...route.params,selected:route.page==='review'?r.id:undefined,tab:'dast',signal:s.id}))}"><span class="dast-event-time">${at?`<time datetime="${e(view.time)}">${e(at)}</time>`:$t('<span>Time not recorded</span>')}${view.phase?`<small>${e(view.phase)}</small>`:''}</span><span class="dast-event-main"><span class="dast-event-heading"><strong>${e(view.title||s.title)}</strong>${view.actor?`<span class="dast-event-actor">${e(view.actor)}</span>`:''}</span>${view.target?`<span class="dast-event-target" translate="no">${e(view.target)}</span>`:''}</span><span class="dast-event-result">${observationResult(view)}${s.suspicious===true?$t('<span class="dast-review-flag">Review needed</span>'):''}${cited?$t('<span class="citation-marker">Cited in final verdict</span>'):''}</span>${icon('chevron')}</a>`;
  }
  function dastObservationBody(r,s){
    const view=observationView(s),at=observationTime(view.time,true),base='dast-record-'+s.id;
    const fields=[...(at?[{label:$t('Observed at (KST)'),value:at,kind:'text'}]:[]),...(view.fields||[])];
    return $tf('<section class="dast-record" data-record-report="{0}" data-record-signal="{1}"><div class="dast-observation-summary">{2}<div class="dast-observation-status">{3}{4}{5}</div></div><div class="dast-record-tabs" role="tablist" aria-label="Observation record view"><button type="button" role="tab" id="{6}-details-tab" data-dast-record-tab="details" aria-controls="{7}-details" aria-selected="true">Observations</button><button type="button" role="tab" id="{8}-raw-tab" data-dast-record-tab="raw" aria-controls="{9}-raw" aria-selected="false" tabindex="-1">Raw JSON</button></div><div id="{10}-details" data-dast-panel="details" role="tabpanel" aria-labelledby="{11}-details-tab" tabindex="0">{12}</div><div id="{13}-raw" data-dast-panel="raw" role="tabpanel" aria-labelledby="{14}-raw-tab" hidden><pre class="code-block dast-original-json" tabindex="0" role="region" aria-label="Raw observation JSON"><code translate="no"></code></pre></div></section>', e(r.id), e(s.id), view.summary?`<p>${e(view.summary)}</p>`:'', observationResult(view), view.phase?`<span>${e(view.phase)}</span>`:'', view.actor?`<span class="dast-event-actor">${e(view.actor)}</span>`:'', e(base), e(base), e(base), e(base), e(base), e(base), fields.length?`<dl class="dast-observation-details">${fields.map(f=>`<div class="${f.kind==='code'?'dast-field-code':''}"><dt>${e(f.label)}</dt><dd ${f.kind==='code'?`translate="no" tabindex="0" role="region" aria-label="${e(f.label)}"`:''}>${e(f.value)}</dd></div>`).join('')}</dl>`:$t('<p class="dast-details-unavailable">This record can be viewed in the raw JSON</p>'), e(base), e(base));
  }
  function setDastRecordTab(button){
    const record=button.closest('.dast-record');if(!record)return;
    const tab=button.dataset.dastRecordTab;
    record.querySelectorAll('[data-dast-record-tab]').forEach(node=>{const active=node===button;node.setAttribute('aria-selected',String(active));node.tabIndex=active?0:-1;});
    record.querySelectorAll('[data-dast-panel]').forEach(node=>{node.hidden=node.dataset.dastPanel!==tab;});
    if(tab==='raw'){
      const code=record.querySelector('.dast-original-json code');
      if(!code.dataset.loaded){
        const r=source().find(x=>x.id===record.dataset.recordReport),s=r&&P.findSignal(r,record.dataset.recordSignal);
        code.textContent=JSON.stringify(s?.observationRaw||s||{},null,2);code.dataset.loaded='true';
      }
    }
  }
  function signalBody(r,s){
    const cited=M.citationsFor(r,s.id);
    const allCitationSourcesKnown=r.initial.citationsKnown&&r.final.citationsKnown;
    if(s.source==='dast')return `<div class="signal-body">${dastObservationBody(r,s)}<div class="citation-status">${cited.length?$tf('Citation: {0}<a class="text-link" href="{1}">View verdict details{2}</a>', e(cited.join(', ')), e(reportHref(r,'decision')), icon('chevron')):allCitationSourcesKnown?$t('This signal is not cited in the verdict'):$t('No verdict citation information')}</div></div>`;
    const snippets=s.evidences.map(x=>sourceCode(x,(s.contexts||[]).find(c=>c.location===x.location&&c.match_start===x.lineStart),s.source,(s.contextUnavailable||[]).find(c=>c.location===x.location&&c.match_start===x.lineStart))).join('');
    const evidenceTitle=s.source==='sast'?(s.evidences.some(x=>x.lineStart)?$t('Detected package code'):$t('Package evidence')):$t('Observation log'),notes=signalContext(s);
    return `<div class="signal-body">${s.source==='sast'&&!s.summary&&s.rawType!=='sast-scan-skipped'?$tf('<section class="rule-source-entry" aria-label="Detection condition"><div data-rule-panel="{0}" data-rule-report="{1}" aria-busy="true"><header class="rule-heading"><h3>Detection condition</h3></header><p class="rule-loading" role="status">Loading check code…</p></div></section>', e(s.id), e(r.id)):''}
      <section class="package-evidence-section" aria-label="${e(evidenceTitle)}"><header class="evidence-section-heading"><h3 class="package-evidence-heading">${e(evidenceTitle)}</h3>${s.reason&&s.reason!==s.title?`<p class="evidence-description">${e(s.reason)}</p>`:''}</header><div class="evidence-snippets">${snippets||$t('<p class="code-unavailable">No evidence excerpt was recorded in the report</p>')}</div></section>
      ${notes?`<div class="signal-notes">${notes}</div>`:''}<div class="citation-status">${cited.length?$tf('Citation: {0}{1}<a class="text-link" href="{2}">View verdict details{3}</a>', e(cited.join(', ')), allCitationSourcesKnown?'':$t(' (some verdict citation information is missing)'), e(reportHref(r,'decision')), icon('chevron')):allCitationSourcesKnown?$t('This signal is not cited in the verdict'):$t('No verdict citation information')}</div></div>`;
  }

  function citedGroup(r){
    if(!route.params.citation_group&&!route.params.citation_scope)return null;
    const scope=route.params.citation_scope||'final',index=/^rule-(\d+)$/.exec(scope);
    const ids=scope==='final'?r.final.citations:scope==='initial'?r.initial.citations:index?r.rules[Number(index[1])]?.citations:[];
    if(route.params.citation_group)return P.citationGroups(r,ids).find(g=>g.id===route.params.citation_group&&g.signals.length>1)||null;
    const selected=P.findSignal(r,route.params.signal);
    if(!selected||!ids?.includes(selected.id))return null;
    const signals=[...new Set(ids)].map(id=>P.findSignal(r,id)).filter(s=>s&&s.source===selected.source&&!P.isSummary(s));
    return signals.length?{signal:selected,signals}:null;
  }
  function evidenceSignals(r,kind){
    const p=route.params,group=citedGroup(r);
    if(group&&group.signal.source===kind)return group.signals;
    const selected=P.displaySignals(r[kind]).filter(s=>(p.cited!=='yes'||r.final.citations.includes(s.id))&&(p.dast_review!=='yes'||kind!=='dast'||s.suspicious===true)&&(kind!=='dast'||dastMatches(s,p.dast_q))&&(!p.type||p.type==='all'||(kind==='dast'?observationView(s).category:s.type)===p.type)&&(!p.sev||p.sev==='all'||s.severity===p.sev));
    if(kind==='dast')selected.sort((a,b)=>{const ta=observationView(a).time,tb=observationView(b).time;return ((observationEpoch(ta)??Infinity)-(observationEpoch(tb)??Infinity))||0;});
    return selected;
  }
  function openSignal(link){
    clearTimeout(searchTimer);
    const target=link.getAttribute('href');
    const linkIndex=[...app.querySelectorAll('[data-signal-open]')].filter(n=>n.getAttribute('href')===target).indexOf(link);
    const origin={hash:location.hash,y:scrollY,link:target,linkIndex};
    if(preview.open)closePreview(false);
    history.pushState({hyenaSignal:origin},'',target);
    render();
  }
  function closeSignal(){
    if(history.state?.hyenaSignal){history.back();return;}
    navigate(href(route.page==='review'?'review':'report/'+route.id,{...route.params,signal:null,citation_group:null,citation_scope:null}),true);
  }
  function showSignal(r,s){
    const key=r.id+':'+s.id,details=s.detailsLoaded===false?(s.detailsError?'error':'loading'):'ready';
    if(details==='loading')window.HyenaData.signalDetail?.(r.id,s.id);
    if(signalDialog.open&&signalDialog.dataset.key===key&&signalDialog.dataset.details===details&&signalDialog.dataset.citationGroup===(route.params.citation_group||'')&&signalDialog.dataset.citationScope===(route.params.citation_scope||''))return;
    signalReturn=history.state?.hyenaSignal||{hash:href(route.page==='review'?'review':'report/'+r.id,{...route.params,signal:null,citation_group:null,citation_scope:null}),y:scrollY,signal:s.id};
    const siblings=evidenceSignals(r,s.source),index=siblings.findIndex(x=>x.id===s.id);
    signalDialog.dataset.key=key;signalDialog.dataset.details=details;
    signalDialog.dataset.citationGroup=route.params.citation_group||'';
    signalDialog.dataset.citationScope=route.params.citation_scope||'';
    signalDialog.innerHTML=$tf('<header class="signal-dialog-head"><div class="signal-dialog-identity"><h2 id="signal-dialog-title" tabindex="-1">{0}</h2><p class="signal-dialog-kicker">{1} signal · {2} <span translate="no">{3}</span></p></div><button class="icon-button" data-signal-close aria-label="Close signal details">{4}</button></header><div class="signal-dialog-scroll"><div class="signal-dialog-overview">{5}</div>{6}</div><footer class="signal-dialog-footer"><span>{7}</span><nav aria-label="Move between signals"><button class="button" data-signal-step="-1" {8}>{9}Previous signal</button><button class="button" data-signal-step="1" {10}>Next signal{11}</button></nav></footer>', e(s.title), s.source==='sast'?$t('Static analysis'):$t('Dynamic analysis'), e(r.name), e(r.version), icon('close'), s.source==='dast'?(s.suspicious===true?$t('<span class="dast-review-flag">Review needed</span>'):''):signalSeverity(s), details==='loading'?$t('<p role="status">Loading the selected evidence…</p>'):details==='error'?$tf('<p role="alert">Could not load the evidence. <button class="text-link" data-signal-retry="{0}" data-report-id="{1}">Reload</button></p>', e(s.id), e(r.id)):signalBody(r,s), index>=0?`${citedGroup(r)?$t('Cited signal'):$t('Current list')} ${index+1} / ${siblings.length}`:$t('Linked signal'), index<=0?'disabled':'', icon('back'), index<0||index>=siblings.length-1?'disabled':'', icon('arrow'));
    if(!signalDialog.open)signalDialog.showModal();
    document.body.classList.add('signal-is-open');
    document.getElementById('signal-dialog-title').focus({preventScroll:true});
    requestAnimationFrame(()=>signalDialog.querySelectorAll('.numbered-code').forEach(frame=>{
      const match=frame.querySelector('.source-match')||frame.querySelector('.matched-line');
      if(!match)return;
      const box=frame.getBoundingClientRect(),anchor=match.getClientRects()[0];
      if(anchor&&(anchor.top<box.top||anchor.bottom>box.bottom))frame.scrollTop+=anchor.top-box.top-frame.clientHeight/2;
    }));
    loadInlineRule(signalDialog);
  }
  function stepSignal(step){
    const r=source().find(x=>x.id===route.id),s=r&&P.findSignal(r,route.params.signal);
    if(!s)return;
    const siblings=evidenceSignals(r,s.source),index=siblings.findIndex(x=>x.id===s.id),next=siblings[index+step];
    if(index<0||!next)return;
    history.replaceState(history.state,'',href(route.page==='review'?'review':'report/'+r.id,{...route.params,signal:next.id}));
    render();
  }

  function dastStageLabel(value){
    const names={netsim_start:$t('Start analysis network'),netsim_wait:$t('Analysis network ready'),dns_start:$t('Start DNS capture'),gvisor_trace_start:$t('Start system call tracing'),gvisor_trace_mark:$t('Record trace segment'),container_create:$t('Create analysis environment'),tcpdump_start:$t('Start packet capture'),install:$t('Package install'),require_probe:$t('Module and function call test'),package_files:$t('Check package files'),fs_diff:$t('Compare file changes'),package_json_snapshot:$t('Record package settings'),static_scan:$t('Additional static scan'),dns_collect:$t('Collect DNS records'),netsim_collect:$t('Collect network records'),container_stop:$t('Stop analysis environment'),container_remove:$t('Remove analysis environment'),gvisor_strace_collect:$t('Collect system call records'),gvisor_trace_stop:$t('Stop system call tracing'),build:$t('Package build'),import:$t('Module load test'),module_sweep:$t('Module load test'),import_sweep:$t('Module load test'),call_sweep:$t('Function call test'),bin_probe:$t('Command-line entry point test')};
    const match=String(value).match(/^(.+?)(?: \(([^()]+)\))?$/),key=match?.[1],status=match?.[2];
    return (Object.hasOwn(names,key)?names[key]:String(key||value))+(status?' ('+(M.OUTCOMES[status]||status)+')':'');
  }
  function showDastExecutionInfo(r){
    if(!r)return;const b=r.dast;
    const section=(key,label)=>`<section class="dast-stage-section"><h3>${label}</h3>${!b[key+'Known']?$t('<p>Not recorded in the report</p>'):b[key].length?`<ul>${b[key].map(x=>`<li>${e(dastStageLabel(x))}</li>`).join('')}</ul>`:$t('<p>None</p>')}</section>`;
    openDialog($t('Dynamic analysis run info'),$tf('<dl class="metadata"><div><dt>Analysis tool</dt><dd>{0}</dd></div><div><dt>Run result</dt><dd>{1}</dd></div>{2}</dl>{3}{4}{5}{6}', value(b.profile), e(M.OUTCOMES[b.outcome]||$t('No information')), typeof b.summary?.packet_observation?.captured==='number'?$tf('<div><dt>Packets captured</dt><dd>{0}</dd></div>', num(b.summary.packet_observation.captured)):'', section('completed',$t('Completed steps')), section('incomplete',$t('Steps not completed')), b.cause?`<p>${e(b.cause)}</p>`:'', b.causeRecorded&&b.causeRecorded!==b.cause?$tf('<p class="muted">Recorded original text: <code>{0}</code></p>', e(b.causeRecorded)):''));
  }
  const DAST_RESULT_TABS=[['overview',$t('Observation summary')],['process',$t('Process')],['filesystem',$t('File changes')],['network',$t('Network')],['more',$t('More observations')]];
  const DAST_MORE_TABS=[['env',$t('environment variable')],['code',$t('Code and modules')],['correlations',$t('Links between actions')],['events',$t('Full observation log')]];
  let dastDetailState=null;
  function dastResults(r){return window.HyenaDastResults.describe({execution:r.dast.execution,summary:r.dast.summary,context:r.dast.context});}
  function dastSelectedView(){
    const p=route.params;
    if(p.dast_view==='more')return 'env';
    if([...DAST_RESULT_TABS,...DAST_MORE_TABS].some(([id])=>id===p.dast_view))return p.dast_view;
    return p.signal||p.type||p.dast_q||p.dast_review==='yes'||p.cited==='yes'?'events':'overview';
  }
  function dastViewLink(r,view,extra={}){return reportHref(r,'dast',{dast_view:view,...extra});}
  function dastDataset(r,kind){
    const results=dastResults(r),c=results.coverage;
    const tables={modules:[$t('Module check results'),c.moduleColumns,c.moduleRows],calls:[$t('Function call results'),c.callColumns,c.callRows],entry:[$t('Entry point check log'),c.attemptColumns,c.attemptRows],stages:[$t('Execution stages'),c.stageColumns,c.stageRows]};
    if(Object.hasOwn(tables,kind)){const [title,columns,storedRows]=tables[kind],rows=kind==='stages'?storedRows.map(row=>({cells:[dastStageLabel(row.cells[0]),...row.cells.slice(1)]})):storedRows;return {id:kind,title,columns,rows,status:rows.length?'available':$t('unknown'),count:rows.length||null};}
    return results.sections.find(s=>s.id===kind)||{id:kind,title:$t('More results'),columns:[],rows:[],status:$t('unknown'),count:null};
  }
  function dastTable(r,data,{modal=false,query='',page=1,empty=$t('No entries are recorded in the stored result')}={}){
    const present=cell=>cell!==null&&cell!==undefined&&cell!==''&&cell!=='No information';
    // Decide columns from the whole dataset so filtering and paging keep them stable.
    const columns=data.columns.map((label,index)=>({label,index})).filter(({index})=>data.rows.some(row=>present(row.cells[index])));
    const q=query.trim().toLowerCase(),rows=data.rows.filter(row=>!q||columns.some(({index})=>String(row.cells[index]).toLowerCase().includes(q)));
    const pages=Math.max(1,Math.ceil(rows.length/50)),current=Math.max(1,Math.min(pages,Math.floor(Number(page))||1)),shown=rows.slice((current-1)*50,current*50);
    const partial=data.status==='partial'||data.truncated;
    const timeColumn=column=>[$t('Time'),$t('Start'),$t('End'),$t('Stage or time'),$t('Time or item')].includes(column);
    const shownCell=(cell,index)=>timeColumn(data.columns[index])?(observationTime(cell,true)||cell):cell;
    const title=data.title||$t('Analysis results'),control=modal?'data-dast-modal-page':'data-dast-results-page';
    const queryControl=modal?'data-dast-modal-search':'data-search="dast-results"';
    const searchId=modal?'dast-detail-search':'dast-results-search';
    const rowText=q?$tf('Search results: {0}', num(rows.length)):(partial?$tf('Stored items: {0}', num(data.rows.length)):$tf('Items: {0}', num(data.rows.length)));
    const widths={PID:1,'Parent PID':1,'Executable':3,'Arguments':4,'Type':1.5,'Path':4,'Permission or result':2,'Notes':3,'Function':2,'Module':4,'Result':1.5,'Error type':1.5,'Error details':4,'Target':4,'Record':3};
    const weight=label=>Object.hasOwn(widths,label)?widths[label]:2;
    const totalWidth=columns.reduce((sum,{label})=>sum+weight(label),0);
    return $tf('<div class="dast-table-toolbar"><span class="dast-table-count" role="status">{0}</span><label class="search-field dast-results-search"><span class="sr-only">Search {1}</span>{2}<input id="{3}" type="search" {4} value="{5}" placeholder="Search in table" autocomplete="off"></label></div>{6}{7}{8}', rowText, e(title), icon('search'), searchId, queryControl, e(query), partial?$t('<p class="dast-data-note">This result stores only some of the records</p>'):'', shown.length?`<div class="table-wrap dast-result-table-wrap" tabindex="0" role="region" aria-label="${e(title)}"><table class="dast-data-table ${columns.length<=2?'dast-table-compact':''}"><caption class="sr-only">${e(title)}</caption><colgroup>${columns.map(({label})=>`<col style="width:${weight(label)/totalWidth*100}%">`).join('')}</colgroup><thead><tr>${columns.map(({label})=>`<th scope="col">${e(label)}${timeColumn(label)?' (KST)':''}</th>`).join('')}</tr></thead><tbody>${shown.map(row=>`<tr>${columns.map(({label,index})=>`<td data-label="${e(label)}">${present(row.cells[index])?e(shownCell(row.cells[index],index)):$t('<span class="sr-only">Not recorded</span>')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`:`<p class="dast-data-empty">${q?$t('No items match the search'):e(empty)}</p>`, pages>1?$tf('<nav class="dast-table-pagination pagination" aria-label="{0} pages"><button {1}="{2}" {3} aria-label="Previous results page">{4}</button><span>Page {5} / {6}</span><button {7}="{8}" {9} aria-label="Next results page">{10}</button></nav>', e(title), control, current-1, current<=1?'disabled':'', icon('back'), current, pages, control, current+1, current>=pages?'disabled':'', icon('chevron')):'');
  }
  // The sandbox's own records (its tools, installs and network), closed by default under the table.
  function dastFolded(data){
    const folded=data.folded;if(!folded||!folded.rows.length)return '';
    const present=cell=>cell!==null&&cell!==undefined&&cell!==''&&cell!=='No information';
    const columns=data.columns.map((label,index)=>({label,index})).filter(({index})=>folded.rows.some(row=>present(row.cells[index])));
    const limit=200,shown=folded.rows.slice(0,limit);
    return $tf('<details class="dast-folded"><summary>{0} {1} items{2}</summary><div class="table-wrap dast-result-table-wrap" tabindex="0" role="region" aria-label="{3}"><table class="dast-data-table"><caption class="sr-only">{4}</caption><thead><tr>{5}</tr></thead><tbody>{6}</tbody></table></div>{7}</details>', e(folded.label), num(folded.rows.length), icon('down'), e(folded.label), e(folded.label), columns.map(({label})=>`<th scope="col">${e(label)}</th>`).join(''), shown.map(row=>`<tr>${columns.map(({label,index})=>`<td data-label="${e(label)}">${present(row.cells[index])?e(row.cells[index]):''}</td>`).join('')}</tr>`).join(''), folded.rows.length>limit?$tf('<p class="dast-data-note">Showing only the first {0} items. See the raw view for the full list</p>', limit):'');
  }
  function dastDetailButton(r,kind,label){return `<button class="text-link" data-dast-detail="${e(kind)}" data-dast-report="${e(r.id)}" aria-haspopup="dialog">${label}${icon('chevron')}</button>`;}
  function dastBehaviorFlow(r){
    const flow=r.dast.summary?.behavior_flow;
    if(!flow||!Array.isArray(flow.chains))return '';
    const labels={path:$t('Path'),pathname:$t('Path'),domain:$t('Domain'),host:$t('Host'),sni:$t('TLS name'),ip:'IP',url:$t('URL'),module:$t('Module'),specifier:$t('Module'),exe:$t('Executable'),name:$t('Target')};
    const chains=flow.chains.filter(chain=>chain&&typeof chain==='object'&&!Array.isArray(chain));
    const status=verified=>verified===true?$t('Link evidence confirmed'):verified===false?$t('Link not verified'):$t('Verification status not recorded');
    const proofLabel=value=>({time_order:$t('Time order'),actor_lineage:$t('Same actor')}[value]||value);
    const knownSignals=new Set((r.dast.signals||[]).map(signal=>signal.id));
    const edge=(label,verified)=>`<div class="dast-flow-edge ${verified===true?'verified':verified===false?'unverified':''}"><span>${e(label)}</span></div>`;
    const cards=chains.map((chain,index)=>{
      const steps=Array.isArray(chain.steps)?chain.steps.filter(step=>step&&typeof step==='object'&&!Array.isArray(step)):[];
      const signal=chain.signal&&typeof chain.signal==='object'&&!Array.isArray(chain.signal)?chain.signal:null;
      const decision=chain.decision&&typeof chain.decision==='object'&&!Array.isArray(chain.decision)?chain.decision:null;
      const confidence=typeof chain.confidence==='number'&&Number.isFinite(chain.confidence)&&chain.confidence>=0&&chain.confidence<=1?$tf(' · confidence {0}%', Math.round(chain.confidence*100)):'';
      const proofNames=Array.isArray(chain.verified_by)?chain.verified_by.map(proofLabel):[];
      const proof=proofNames.length?$tf('<p class="dast-flow-proof">Basis: {0}</p>', proofNames.map(e).join(' · ')):'';
      const reason=chain.verified===false&&chain.verification_reason?`<p class="dast-flow-proof">${e(chain.verification_reason)}</p>`:'';
      const nodes=[];
      steps.forEach((step,stepIndex)=>{
        const target=step.target&&typeof step.target==='object'?step.target:null;
        const detail=[step.source,step.action].filter(Boolean).map(e).join(' · ')||$t('Observation log');
        const context=[step.owner?$tf('Actor {0}', e(step.owner)):'',Number.isInteger(step.pid)?`PID ${step.pid}`:''].filter(Boolean).join(' · ');
        const title=target?`${labels[target.kind]||target.kind||$t('Target')}: ${target.value}`:[step.source,step.action].filter(Boolean).join(' · ')||$t('Observation log');
        nodes.push({
          edge:stepIndex?proofNames.join(' · ')||(chain.verified===false?$t('Close in time'):$t('Occurred after an earlier observation')):null,
          verified:chain.verified,
          html:$tf('<div class="dast-flow-node event" role="listitem"><span class="dast-flow-node-kind">Observation log {0}</span><strong>{1}</strong>{2}{3}<span class="dast-flow-node-meta">{4}{5}</span></div>', stepIndex+1, e(title), target?`<span>${detail}</span>`:'', context?`<span>${context}</span>`:'', e(step.stage?dastStageLabel(step.stage):$t('Stage not recorded')), step.time?` · ${e(time(step.time))}`:''),
        });
      });
      if(signal){
        const signalTitle=signal.title||signal.type||$t('Behavior flow signal');
        const signalDetail=[signal.type&&signal.title?signal.type:'',signal.severity?$tf('Severity {0}', M.SEVERITIES[signal.severity]||signal.severity):''].filter(Boolean).join(' · ');
        const title=signal.id&&knownSignals.has(signal.id)?`<a href="${e(dastViewLink(r,'events',{signal:signal.id}))}">${e(signalTitle)}</a>`:`<strong>${e(signalTitle)}</strong>`;
        nodes.push({edge:signal.relation||$t('Grouped observation logs into a signal'),verified:chain.verified,html:$tf('<div class="dast-flow-node signal" role="listitem"><span class="dast-flow-node-kind">Derived signal</span>{0}{1}{2}</div>', title, signalDetail?`<span>${e(signalDetail)}</span>`:'', signal.description?`<span class="dast-flow-node-meta">${e(signal.description)}</span>`:'')});
      }
      if(decision){
        const cited=decision.cited===true;
        const label=M.LABELS[decision.label]||decision.label||$t('Verdict review');
        nodes.push({edge:decision.relation||(cited?$t('Cited as verdict evidence'):$t('Not used as verdict evidence')),verified:cited,html:$tf('<div class="dast-flow-node decision {0}" role="listitem"><span class="dast-flow-node-kind">Final verdict</span><strong>{1}</strong>{2}</div>', cited?'cited':'not-cited', e(label), decision.reason?`<span>${e(decision.reason)}</span>`:'')});
      }
      const graph=nodes.map((node,nodeIndex)=>`${nodeIndex?edge(node.edge,node.verified):''}${node.html}`).join('');
      const omitted=Number.isInteger(chain.omitted_steps)&&chain.omitted_steps>0?$tf('<p class="dast-flow-omitted">{0} later steps omitted from the summary</p>', num(chain.omitted_steps)):'';
      return `<article class="dast-flow-card"><header><h4>${e(chain.title||$tf('Behavior flow {0}', index+1))}</h4><span class="dast-flow-status ${chain.verified===true?'verified':chain.verified===false?'unverified':''}">${status(chain.verified)}${confidence}</span></header>${proof}${reason}${graph?`<div class="dast-flow-graph" role="list" aria-label="${e(chain.title||$tf('Behavior flow {0}', index+1))}">${graph}</div>${omitted}`:$t('<p class="dast-data-empty">No step records</p>')}</article>`;
    }).join('');
    const omitted=Number.isInteger(flow.omitted_chains)&&flow.omitted_chains>0?$tf('<p class="dast-flow-proof">{0} flows were omitted because of the summary limit.</p>', num(flow.omitted_chains)):'';
    return $tf('<section class="dast-behavior-flow" aria-labelledby="dast-flow-title"><h3 id="dast-flow-title">From logs to verdict</h3><p class="dast-flow-intro">Shows how observation logs led to signals and the verdict. Being close in time does not by itself confirm a causal link.</p><div class="dast-flow-legend" aria-label="Link legend"><span class="verified">Confirmed link</span><span class="unverified">Inferred link</span></div>{0}{1}</section>', cards||$t('<p class="dast-data-empty">No linked behavior flow was recorded</p>'), omitted);
  }
  function dastOverviewView(r){
    if(r.dast.executed===false)return $t('<div class="empty-state"><h3>Dynamic analysis was not run</h3></div>');
    const loading=!r.dast.context||r.dast.context.status==='loading';
    const items=dastResults(r).overview||[];
    return $tf('<section class="dast-observation-overview" aria-label="Observation summary">{0}<p class="dast-observation-scope">Records collected in the analysis environment. They may include activity from install and inspection preparation</p></section>{1}{2}', loading?$t('<p class="dast-data-empty" role="status">Loading observations…</p>'):items.map(item=>`<a class="dast-observation-item" href="${e(dastViewLink(r,item.id))}"><span class="dast-observation-title">${e(item.title)}</span><span class="dast-observation-body"><strong>${e(item.summary)}</strong>${item.details.length?`<span class="dast-observation-details-line">${item.details.map(detail=>`<span>${e(detail)}</span>`).join('')}</span>`:''}</span><span class="dast-observation-arrow" aria-hidden="true">${icon('chevron')}</span></a>`).join(''), dastBehaviorFlow(r), dastCoverageView(r));
  }
  function dastCoverageView(r){
    if(!r.detailLoaded&&!r.partsLoaded?.dast)return $tf('<section class="dast-coverage" aria-labelledby="dast-coverage-title"><h3 id="dast-coverage-title">Inspection coverage</h3>{0}</section>', r.partTooLarge?.dast?partTooLarge(r):r.partErrors?.dast?$tf('<p role="alert">Could not load the inspection coverage. <button class="text-link" data-part-retry="dast" data-report-id="{0}">Reload</button></p>', e(r.id)):$t('<p class="dast-data-empty" role="status">Loading the inspection coverage…</p>'));
    const c=dastResults(r).coverage;
    const errors=[[$t('Exceptions'),c.calls.exceptions],[$t('Async errors'),c.calls.rejected],[$t('timed out'),c.calls.timeouts]].filter(([,count])=>count!==null&&count>0);
    // The probe ran and left nothing to read: older reports say so only in the error text.
    const noRecord=r.dast.reasonCode==='probe_result_missing'||!r.dast.reasonCode&&/npm_require_probe_failed_or_missing/.test(r.dast.causeRecorded||'')&&!c.attemptRows.length&&!c.moduleRows.length&&!c.callRows.length;
    const missing=$t('The inspection ran but no result was recorded');
    const modules=noRecord?missing:c.modules.loaded!==null?$tf('<strong>{0}</strong> loaded', num(c.modules.loaded)):$t('Loaded module count not recorded');
    const calls=noRecord?missing:c.calls.returned!==null?$tf('<strong>{0}</strong> returned', num(c.calls.returned)):$t('Returned call count not recorded');
    return $tf('<section class="dast-coverage" aria-labelledby="dast-coverage-title"><h3 id="dast-coverage-title">Check coverage</h3><div class="dast-coverage-list"><div class="dast-entry dast-coverage-row"><h4>Entry point checked</h4><div>{0}{1}<div class="dast-entry-status">{2}{3}</div></div>{4}</div><div class="coverage-modules dast-coverage-row"><h4>Module check</h4><p class="dast-coverage-value">{5}{6}</p>{7}</div><div class="coverage-calls dast-coverage-row"><h4>Function calls</h4><div><p class="dast-coverage-value">{8}{9}</p>{10}</div>{11}</div></div>{12}<div class="dast-extra-links">{13}{14}{15}{16}</div></section>', c.entry.path?`<code class="dast-entry-path">${e(c.entry.path)}</code>`:$t('<p class="muted">Entry point information not recorded</p>'), c.entry.fallback===true?$t('<p class="dast-fallback-note">The check ran against a fallback entry point</p>'):'', c.install!==null?`<span>${c.install?$t('Install completed'):$t('Install success not confirmed')}</span>`:'', c.import!==null?`<span>${c.import?$t('Module load confirmed'):$t('Module load success not confirmed')}</span>`:'', c.attemptRows.length?dastDetailButton(r,'entry',$t('Entry point log')):'', modules, !noRecord&&c.modules.total!==null?$tf('<span>Modules to check: {0}</span>', num(c.modules.total)):'', c.moduleRows.length?dastDetailButton(r,'modules',$t('Results by module')):'', calls, !noRecord&&c.calls.total!==null?$tf('<span>Calls to make: {0}</span>', num(c.calls.total)):'', errors.length?`<p class="dast-call-errors">${errors.map(([label,count])=>$tf('<span>{0}: {1}{2}</span>', label, num(count), label==='Exceptions'&&c.calls.typeErrors>0?$tf(' (including {0} TypeErrors)', num(c.calls.typeErrors)):'')).join('')}</p>`:'', c.callRows.length?dastDetailButton(r,'calls',$t('Call results')):'', c.notes.length?`<ul class="dast-coverage-notes">${c.notes.map(note=>`<li>${e(note)}</li>`).join('')}</ul>`:'', dastDetailButton(r,'stages',$t('Execution stages')), dastDetailButton(r,'timing',$t('Timing and resource log')), dastDetailButton(r,'evasion',$t('Environment checks and waits')), dastDetailButton(r,'reputation',$t('Reference information at analysis time')));
  }
  // Whether a rule decided on what the sandbox saw, and which records it cited. The static
  // evidence stays on the decision tab.
  function dastDecisionLine(r){
    // Rules arrive with the DAST or decision part; the summary's empty list says nothing yet.
    if(!Array.isArray(r.rules)||!(r.detailLoaded||r.partsLoaded?.dast||r.partsLoaded?.decision))return '';
    const rules=r.rules.filter(rule=>rule.state==='applied'&&/^DAST_/.test(rule.id||''));
    if(!rules.length)return $t('<p class="dast-decision-line">No rule set a verdict from dynamic analysis records</p>');
    const signals=new Map((r.dast.signals||[]).map(s=>[s.id,s]));
    return rules.map(rule=>{
      const name=(window.HyenaVerdictCatalogData?.rules||[]).find(x=>x.id===rule.id)?.title||$t('Dynamic analysis'),effect=rule.before&&rule.after&&rule.before!==rule.after?`${M.LABELS[rule.before]||rule.before} → ${M.LABELS[rule.after]||rule.after}`:null;
      const cited=rule.citations.map(id=>signals.get(id)).filter(s=>s&&s.rawType!=='dast-summary');
      const links=cited.map(s=>`<a href="${e(dastViewLink(r,'events',{signal:s.id}))}">${e(observationView(s).title||s.title)}</a>`).join(', ');
      return $tf('<p class="dast-decision-line">Rule <strong>{0}</strong> set the verdict from dynamic analysis records{1}{2}</p>', e(name), effect?` (${e(effect)})`:'', links?$tf('. Cited records: {0}', links):'');
    }).join('');
  }
  function dastUnavailableMessage(r,section){
    const reason=section?.reason||r.dast.context?.reason||'';
    if(/identity|mismatch|unsafe|symlink/.test(reason))return $t('No result matching this report\'s analysis run was found');
    if(/large|limit|size/.test(reason))return $t('The result file is larger than the lookup limit, so details could not be fetched');
    if(reason==='fetch_failed')return $t('Could not load additional results');
    return $t('Detailed results for this item were not stored or the archived file is missing');
  }
  function dastSectionView(r,kind){
    const data=dastDataset(r,kind),context=r.dast.context;
    if((!context&&window.HyenaData.dastContext)||context?.status==='loading')return $t('<p class="dast-data-empty" role="status">Loading additional analysis results…</p>');
    if(!['available','partial'].includes(data.status))return `<section class="dast-result-section"><h3>${e(data.title)}</h3><p class="dast-data-empty">${dastUnavailableMessage(r,data)}</p>${window.HyenaData.dastContext?$tf('<button class="text-link" data-dast-context-retry="{0}">Look up again{1}</button>', e(r.id), icon('refresh')):''}</section>`;
    const empty=data.folded?$tf('No package-side records. Only {0} records exist', data.folded.label):undefined;
    return $tf('<section class="dast-result-section"><header><div><h3>{0}</h3>{1}</div><div class="dast-section-actions">{2}<button class="text-link" data-dast-section-raw="{3}" data-dast-report="{4}" aria-haspopup="dialog">View raw{5}</button></div></header>{6}{7}</section>', e(data.title), data.note?`<p class="dast-data-note">${e(data.note)}</p>`:'', kind==='network'?dastDetailButton(r,'network_records',$t('View by record')):'', e(kind), e(r.id), icon('chevron'), !data.rows.length&&data.folded?`<p class="dast-data-empty">${e(empty)}</p>`:dastTable(r,data,{query:route.params.dast_result_q||'',page:route.params.dast_result_page||1,empty}), dastFolded(data));
  }
  function dastResultsView(r){
    const b=r.dast,selected=dastSelectedView(),citedOnly=selected==='events'&&route.params.cited==='yes',more=!citedOnly&&DAST_MORE_TABS.some(([id])=>id===selected);
    if(!b.context)window.HyenaData.dastContext?.(r.id);
    const heading=$tf('<div class="analysis-heading"><div><h2>Dynamic analysis results</h2></div><div class="analysis-status"><span>Outcome</span>{0}<button class="text-link dast-execution-info" data-dast-execution="{1}" aria-haspopup="dialog">Run info{2}</button></div></div>', outcome(b.outcome), e(r.id), icon('chevron'));
    const nav=$tf('<nav class="dast-result-tabs" aria-label="Dynamic analysis result areas">{0}<a data-dast-view="cited" class="{1}" href="{2}" {3}>Cited by verdict</a></nav>', DAST_RESULT_TABS.map(([id,label])=>{const active=id==='more'?more:id===selected;return `<a data-dast-view="${id}" class="${active?'active':''}" href="${e(dastViewLink(r,id==='more'?'env':id))}" ${active?'aria-current="page"':''}>${label}</a>`;}).join(''), citedOnly?'active':'', e(dastViewLink(r,'events',{cited:'yes'})), citedOnly?'aria-current="page"':'');
    const subnav=more?$tf('<nav class="dast-more-tabs" aria-label="Types of additional observations">{0}</nav>', DAST_MORE_TABS.map(([id,label])=>`<a data-dast-view="${id}" class="${selected===id?'active':''}" href="${e(dastViewLink(r,id))}" ${selected===id?'aria-current="page"':''}>${label}</a>`).join('')):'';
    if(b.executed===false)return $tf('<section class="dast-results">{0}<div class="empty-state"><h3>Dynamic analysis did not run</h3>{1}</div></section>', heading, b.cause?`<p>${e(b.cause)}</p>`:'');
    return `<section class="dast-results">${heading}${b.cause?`<aside class="info-banner ${b.outcome==='failed'?'error':''}"><p>${e(b.cause)}</p></aside>`:''}${dastDecisionLine(r)}${nav}${subnav}${selected==='overview'?dastOverviewView(r):selected==='events'?evidenceView(r,'dast',{embedded:true}):dastSectionView(r,selected)}</section>`;
  }
  function renderDastDetail(){
    const state=dastDetailState,r=state&&source().find(r=>r.id===state.reportId);if(!r)return;
    const data=dastDataset(r,state.kind),holder=dialog.querySelector('.dialog-body'),active=document.activeElement,selection=(active instanceof HTMLInputElement||active instanceof HTMLTextAreaElement)?[active.selectionStart,active.selectionEnd]:null;
    const unavailable=!['available','partial'].includes(data.status)&&!data.rows.length;
    holder.innerHTML=unavailable?`<p class="dast-data-empty">${dastUnavailableMessage(r,data)}</p>`:dastTable(r,data,{modal:true,query:state.query,page:state.page});
    if(active?.id==='dast-detail-search'){const input=document.getElementById('dast-detail-search');input?.focus({preventScroll:true});if(input&&selection)input.setSelectionRange(...selection);}
  }
  function openDastDetail(r,kind){
    if(!r)return;const data=dastDataset(r,kind);dastDetailState={reportId:r.id,kind,query:'',page:1};
    openDialog(data.title,'');dialog.classList.add('dast-results-dialog');renderDastDetail();
  }
  function dastObservationStats(b){
    const known=Boolean(b.signalsKnown),classified=b.signals.filter(s=>typeof s.suspicious==='boolean'),required=classified.filter(s=>s.suspicious).length,unknown=known?b.signals.length-classified.length:0;
    const count=!known?$t('No information'):b.executed===false?$t('Not applicable'):classified.length||!b.signals.length?$tf('{0}<small>{1}</small>', required, unknown?$t(' confirmed'):''):$t('No information');
    return $tf('<div class="observation-stats"><div><span>Observation log</span><strong>{0}</strong></div><div><span>Observations needing review</span><strong class="dast-review-count">{1}</strong>{2}</div><div><span>Package code executed</span><strong class="text-value">{3}</strong></div></div>', value(P.count(b),$t('<small></small>')), count, unknown?$tf('<small class="dast-review-unknown">{0} not recorded</small>', unknown):'', P.execution(b).label);
  }
  function evidenceView(r,kind,{embedded=false}={}){
    const p=route.params,b={...r[kind],signals:P.displaySignals(r[kind])},dast=kind==='dast',citedBase=b.signals.filter(s=>(p.cited!=='yes'||r.final.citations.includes(s.id))&&(!dast||p.dast_review!=='yes'||s.suspicious===true)&&(!dast||dastMatches(s,p.dast_q)));
    const visible=evidenceSignals(r,kind);
    const known=Boolean(b.signalsKnown),citationInfoMissing=p.cited==='yes'&&!r.final.citationsKnown,filteredKnown=known&&!citationInfoMissing;
    const susKnown=known&&b.signals.every(s=>typeof s.suspicious==='boolean'),suspicious=b.signals.filter(s=>s.suspicious===true).length;
    let intro=embedded?'':$tf('<div class="analysis-heading"><div><h2>{0}</h2>{1}</div><div class="analysis-status"><span>Outcome</span>{2}{3}</div></div>', dast?$t('Dynamic analysis signals'):$t('Static analysis signals'), dast?'':$t('<p>Severity is the level of an individual signal</p>'), outcome(b.outcome), dast?$tf('<button class="text-link dast-execution-info" data-dast-execution="{0}" aria-haspopup="dialog">Run info{1}</button>', e(r.id), icon('chevron')):'');
    if(b.cause&&!embedded)intro+=$tf('<aside class="info-banner {0}">{1}<div><strong>{2}: reason</strong><p>{3}</p></div></aside>', b.outcome==='failed'?'error':'', icon(b.outcome==='blocked'?'lock':'info'), e(M.OUTCOMES[b.outcome]||$t('No information')), e(b.cause));
    if(dast&&!embedded){
      intro+=`${dastObservationStats(b)}${b.executed===true&&b.outcome==='succeeded'&&susKnown&&suspicious===0?$t('<p class="execution-note">No recorded observation was classified as needing review. This alone does not guarantee that the package is safe</p>'):''}`;
    }
    const types=dast?Object.fromEntries(Object.entries(DAST_TYPES).filter(([key])=>b.signals.some(s=>observationView(s).category===key))):Object.fromEntries([...new Set(b.signals.map(s=>s.type))].map(k=>[k,M.TYPES[k]||k]));
    const toolbar=$tf('<div class="evidence-reading-controls"><label class="cited-toggle"><input id="cited-only" type="checkbox" data-filter="cited" {0}>Cited in final verdict only <span>{1}</span></label>{2}</div>', p.cited==='yes'?'checked':'', known&&r.final.citationsKnown?b.signals.filter(s=>r.final.citations.includes(s.id)).length:$t('No information'), dast?$tf('<label class="cited-toggle"><input id="dast-review-only" type="checkbox" data-filter="dast_review" {0}>Review needed only</label>', p.dast_review==='yes'?'checked':''):'')+
      (dast?$tf('<nav class="type-tabs dast-type-tabs" aria-label="Observation types">{0}</nav>', Object.entries({all:$t('All observations'),...types}).map(([key,label])=>`<a class="${(p.type||'all')===key?'active':''}" href="${e(reportHref(r,kind,{type:key,cited:p.cited,dast_review:p.dast_review,dast_q:p.dast_q}))}">${label}<small>${filteredKnown?(key==='all'?citedBase.length:citedBase.filter(s=>observationView(s).category===key).length):$t('No information')}</small></a>`).join('')):'')+
      `<div class="evidence-toolbar"><span class="result-summary">${dast?$t('Observation log'):$t('Signals')} <strong>${filteredKnown?visible.length:$t('No information')}</strong>${known?(filteredKnown&&visible.length===b.signals.length?'':' / '+b.signals.length+''):''}</span>${dast?$tf('<label class="search-field dast-search-field"><span class="sr-only">Search observation log</span>{0}<input id="dast-search" type="search" data-search="dast" value="{1}" placeholder="Search commands, paths, modules" autocomplete="off"></label>', icon('search'), e(p.dast_q||'')):''}${!dast?$tf('<div class="evidence-filters"><label>Severity<select id="severity-filter" data-filter="sev">{0}</select></label><label>Signal type<select id="signal-type-filter" data-filter="type">{1}</select></label></div>', options(M.SEVERITIES,p.sev,$t('All severities')), options(types,p.type,$t('All types'))):''}</div>`;
    let body;
    if(visible.length)body=dast?$tf('<div class="dast-event-table-head" aria-hidden="true"><span>Time (KST)</span><span>Observation</span><span>Outcome</span><span></span></div><div class="dast-event-list">{0}</div>', visible.map((s,i)=>dastEventRow(r,s,i)).join('')):`<div class="signal-list">${visible.map((s,i)=>signalCard(r,s,i)).join('')}</div>`;
    else if(!known)body=emptyState('empty',dast?$t('No observation signal info'):$t('No signal info'),$t('The report has no signal list, so whether signals were collected and how many cannot be determined. It is not shown as 0'));
    else if(citationInfoMissing)body=emptyState('empty',$t('No final verdict citation information'),$t('The report has no citation list for the final verdict, so the result for this condition cannot be determined. Recorded signals can be seen by clearing the citation filter'),$tf('<a class="button" href="{0}">Show all signals</a>', e(reportHref(r,kind))));
    else if(b.signals.length)body=emptyState('search',dast?$t('No observed signals match the filters'):$t('No signals match the filters'),dast?$t('Change the selected filters or reset them'):$t('Change the citation, type, or severity filters'),$tf('<a class="button" href="{0}">Reset signal filters</a>', e(reportHref(r,kind))));
    else body=emptyState('empty',dast?(b.executed===false?$t('Dynamic analysis was not run'):b.executed===null?$t('No execution info'):$t('No observation signals were recorded')):(b.outcome==='succeeded'?$t('No static analysis signals were recorded'):$t('Static analysis signals could not be obtained')),dast?(b.executed===false?$t('The package was not executed, so there are no observation records'):b.executed===null?$t('The report does not record whether the package code was executed'):$t('Check the execution result and the scope of observation')):b.outcome==='succeeded'?$t('Static analysis completed and recorded 0 signals. This alone does not guarantee the package is safe'):$t('Check the execution result and the input limits'));
    if(!known||!b.signals.length)return intro+(dast&&known&&!embedded?'':body);
    return intro+toolbar+body;
  }
  function compareCard(r,which,{sharedReason=false,sharedCitations=false}={}){
    const v=r[which];
    return `<section class="compare-card ${which}"><h3>${which==='initial'?$t('Initial LLM verdict'):$t('Final verdict after verification')}</h3>${verdict(v.label)}<div class="compare-scores">${scoreBlock($t('Risk level'),v.risk,false,false)}${scoreBlock($t('Verdict confidence'),v.confidence,true,false)}</div>${sharedReason?'':`<p class="compare-reason">${value(v.reason)}</p>`}${sharedCitations?'':refs(r,v.citations,{known:v.citationsKnown,readable:true,locations:true,scope:which})}</section>`;
  }
  function sameCitations(a,b){return JSON.stringify([...a].sort())===JSON.stringify([...b].sort());}
  function ruleCard(r,rule,index,sharedCitations=false){
    const copy=P.rulePresentation(rule),state={applied:$t('Applied'),not_applied:$t('Not applied'),failed:$t('Apply failed'),unknown:$t('No applied-state info')}[rule.state];
    const reference=rule.citationsKnown&&rule.citations.length?(r.final.citationsKnown&&sameCitations(rule.citations,r.final.citations)?(sharedCitations?$t('Shared evidence'):$t('Final verdict')):r.initial.citationsKnown&&sameCitations(rule.citations,r.initial.citations)?$t('Initial verdict'):null):null;
    const citations=reference?$tf('<p class="rule-citation-reference">Cited {0} signals from {1}</p>', rule.citations.length, reference):refs(r,rule.citations,{known:rule.citationsKnown,readable:true,locations:true,scope:'rule-'+index,caption:$t('Cited signal')});
    const transition=rule.state==='applied'&&rule.before&&rule.after?(rule.before===rule.after?$tf('Keep {0}', (M.LABELS[rule.after]||rule.after).toLowerCase()):`${M.LABELS[rule.before]||rule.before} → ${M.LABELS[rule.after]||rule.after}`):null;
    return $tf('<article class="rule-card" data-rule="{0}"><div class="rule-title"><h3>{1}</h3><span class="rule-state {2}">{3}</span></div>{4}{5}<div class="rule-outcome">{6}{7}</div>{8}<button class="text-link rule-original" data-rule-record="{9}" data-rule-report="{10}" aria-haspopup="dialog">Rule source{11}</button></article>', e(rule.id), e(copy.title), e(rule.state), e(state), copy.description&&copy.description!==rule.failureReason?`<p>${e(copy.description)}</p>`:'', rule.failureReason?`<p class="rule-failure">${e(rule.failureReason)}</p>`:'', transition?`<span class="rule-effect">${e(transition)}</span>`:'', copy.facts.length?`<dl class="rule-facts">${copy.facts.map(f=>`<div><dt>${e(f.label)}</dt><dd>${e(f.value)}</dd></div>`).join('')}</dl>`:'', citations, index, e(r.id), icon('chevron'));
  }
  function showRuleRecord(r,index){
    const rule=r?.rules[index];if(!rule)return;
    const state={applied:$t('Applied'),not_applied:$t('Not applied'),failed:$t('Apply failed'),unknown:$t('No information')}[rule.state];
    openDialog($t('Rule source'),$tf('<dl class="metadata rule-record"><div class="full"><dt>Rule ID</dt><dd>{0}</dd></div><div><dt>Rule version</dt><dd>{1}</dd></div><div><dt>Applied state</dt><dd>{2}</dd></div><div class="full"><dt>Recorded reason</dt><dd>{3}</dd></div>{4}<div><dt>Verdict before</dt><dd>{5}</dd></div><div><dt>Verdict after</dt><dd>{6}</dd></div></dl>', value(rule.id), value(rule.version), e(state), value(rule.reason), rule.failureReason&&rule.failureReason!==rule.reason?$tf('<div class="full"><dt>Failure reason</dt><dd>{0}</dd></div>', e(rule.failureReason)):'', value(M.LABELS[rule.before]||rule.before), value(M.LABELS[rule.after]||rule.after)));
  }
  function decisionView(r){
    const sharedReason=Boolean(r.initial.reason&&r.initial.reason===r.final.reason);
    const sharedCitations=r.initial.citationsKnown&&r.final.citationsKnown&&sameCitations(r.initial.citations,r.final.citations);
    const shared={sharedReason,sharedCitations};
    const common=sharedReason||sharedCitations?$tf('<section class="decision-shared"><h3>Evidence shared by both verdicts</h3>{0}{1}</section>', sharedReason?`<p class="compare-reason">${e(r.initial.reason)}</p>`:'', sharedCitations?refs(r,r.final.citations,{known:true,readable:true,locations:true}):''):'';
    const title=r.initial.label===null||r.final.label===null?$t('Verdicts are missing, so they cannot be compared'):M.changed(r)?`${M.LABELS[r.initial.label]} → ${M.LABELS[r.final.label]}`:$tf('{0} verdict kept', M.LABELS[r.final.label]);
    return $tf('<div class="analysis-heading"><div><h2>Verdict</h2><p>{0}</p></div></div><div class="comparison">{1}<div class="compare-arrow" aria-hidden="true">{2}</div>{3}</div>{4}<p class="view-definition">Verdict confidence is the level of trust in the judgment and <strong>is not the probability of being malicious</strong></p><section class="rules-section"><h2>Verdict verification results</h2>{5}</section><details class="model-details"><summary>Model and policy information{6}</summary><dl class="metadata"><div><dt>Model name</dt><dd>{7}</dd></div><div><dt>Model version</dt><dd>{8}</dd></div><div><dt>Prompt version</dt><dd>{9}</dd></div><div><dt>Policy version</dt><dd>{10}</dd></div></dl></details>', e(title), compareCard(r,'initial',shared), icon('arrow'), compareCard(r,'final',shared), common, !r.rulesKnown?$t('<p class="rule-empty">No verification rule info</p>'):!r.rules.length?$t('<p class="rule-empty">No verification rules recorded</p>'):r.rules.map((rule,index)=>ruleCard(r,rule,index,sharedCitations)).join(''), icon('down'), value(r.model?.name), value(r.model?.version), value(r.model?.prompt), value(r.policyVersion));
  }
  function reportPage(){
    const r=source().find(x=>x.id===route.id);
    const requestedTab=route.params.tab||'summary',needsDetail=requestedTab!=='summary'||Boolean(route.params.detail||route.params.signal);
    const part=route.params.detail?'metadata':requestedTab==='summary'?'decision':requestedTab==='metadata'?'priority':requestedTab;
    const partReady=r&&((r.detailLoaded&&(part!=='priority'||!r.detailError))||r.partsLoaded?.[part]);
    // The DAST tabs other than the full record list draw from the separate DAST context, so a
    // run with thousands of signals shows them before its signal list arrives.
    const earlyDast=part==='dast'&&!route.params.signal&&dastSelectedView()!=='events';
    if(r&&!partReady&&needsDetail){if(window.HyenaData.part)window.HyenaData.part(r.id,part);else window.HyenaData.detail(r.id);}
    else if(r&&requestedTab!=='metadata'&&!r.summaryLoaded&&!r.detailLoaded)window.HyenaData.overview?.(r.id);
    if(!r)return heading($t('Report details'))+emptyState('error',$t('Report not found'),$tf('No report matches report ID {0}', e(route.id)),$tf('<a class="button" href="{0}">Go to report list</a>', e(scoped('reports'))));
    if(r.detailTooLarge&&requestedTab!=='metadata')return heading($t('Report details'),e(r.name))+emptyState('error',$t('Check the original file'),visitor()?$t('The report is too large to show its details on screen. The original JSON can be downloaded after logging in.'):$t('The report is too large to show its details on screen. The original JSON can be downloaded.'),$tf('{0}<a class="button" href="{1}">Back to list</a>', visitor()?$t('<button class="button primary" data-admin="login">Log in</button>'):$tf('<a class="button primary" href="api/reports/{0}/download" download>Download original JSON</a>', encodeURIComponent(r.id)), e(lastListHref)));
    if(requestedTab!=='metadata'&&!r.packageContext&&window.HyenaData.context){if(r.summaryLoaded||r.detailLoaded)window.HyenaData.context(r.id);r.packageContext={status:'loading'};}
    const tab=['summary','sast','dast','metadata','decision'].includes(route.params.tab)?route.params.tab:'summary',peers=M.sortReports(source().filter(x=>M.packageKey(x)===M.packageKey(r)),'created_desc');
    return $tf('<a class="back-link" href="{0}">{1}Back to list</a><div class="detail-heading"><div class="detail-title">{2}<div><h1 translate="no">{3}</h1><div class="subtitle"><span>v{4}</span><span>{5}</span><span>{6} KST</span>{7}{8}</div>{9}</div></div><div class="heading-actions">{10}{11}{12}</div></div><div class="report-navigation"><div class="report-context" aria-hidden="true"><button class="context-name" translate="no" data-action="report-top" title="{13}" aria-label="Go to report identification: {14}">{15}</button><span>v{16} · {17} · {18}</span><span class="context-source">{19}</span></div><nav class="detail-tabs" aria-label="Report detail sections">{20}</nav></div>{21}{22}{23}', e(lastListHref), icon('back'), ecoIcon(r.ecosystem), e(r.name), value(r.version), value(r.run,$t('Run')), time(r.analyzedAt||r.createdAt), recencyLabel(r), review(r.review), r.sast.producer?.name?$tf('<p class="report-analysis-tool">Static analysis tool <span translate="no">{0}{1}</span></p>', e(r.sast.producer.name), r.sast.producer.version?' '+e(r.sast.producer.version):''):'', registryLink(r), peers.length>1?$tf('<label class="field-select"><span class="sr-only">Select version and analysis run</span><select id="report-switch" data-report-switch>{0}</select></label>', peers.map(x=>`<option value="${e(x.id)}" ${x.id===r.id?'selected':''}>v${value(x.version)} · ${value(x.run,$t('Run'))} · ${time(x.analyzedAt||x.createdAt)}${e(artifactLabel(x))}</option>`).join('')):'', visitor()?'':$tf('<button class="button" data-export="{0}">{1}Report JSON</button>', e(r.id), icon('download')), e(r.name), e(r.name), e(r.name), value(r.version), value(r.run,$t('Run')), time(r.analyzedAt||r.createdAt), tab==='metadata'?$t('Metadata score table'):tab==='sast'?$t('Static analysis'):tab==='dast'?$t('Dynamic analysis'):tab==='decision'?$t('Verdict'):$t('Overview'), [['summary',$t('Overview'),null],['sast',$t('Static analysis'),P.count(r.sast)],['dast',$t('Dynamic analysis'),P.count(r.dast)],['metadata',$t('Metadata score table'),null],['decision',$t('Verdict'),null]].map(([key,label,count])=>`<a class="detail-tab ${key===tab?'active':''}" href="${e(reportHref(r,key))}" ${key===tab?'aria-current="page"':''}>${label}${['sast','dast'].includes(key)?`<span class="tab-count">${value(count)}</span>`:''}</a>`).join(''), remote()?.total>10?$tf('<p class="filter-help">Related reports: {0} · page {1} <a href="{2}">Previous</a> · <a href="{3}">Next</a> · <a href="{4}">Full history</a></p>', remote().total, remote().page, e(href('report/'+r.id,{...route.params,related_page:Math.max(1,remote().page-1)})), e(href('report/'+r.id,{...route.params,related_page:remote().page+1})), e(href('reports',{period:'all',package:M.packageKey(r)}))):'', historyNotice(r), needsDetail&&!partReady&&!earlyDast?(r.partTooLarge?.[part]?partTooLarge(r):r.partErrors?.[part]?$tf('<p role="alert">Could not load the analysis evidence. <button class="text-link" data-part-retry="{0}" data-report-id="{1}">Reload</button></p>', e(part), e(r.id)):$t('<p class="loading-title" role="status">Loading analysis evidence</p>')):tab==='summary'?reportSummary(r):tab==='metadata'?metadataScoreView(r):tab==='decision'?decisionView(r):tab==='dast'?dastResultsView(r):evidenceView(r,tab));
  }
  function loadingView(){return heading($t('Loading the report'),$t('This screen reads generated report data. It does not run any analysis'))+`<div class="loading-title" role="status"><i class="spinner" aria-hidden="true"></i>${mode==='loading'?$t('Loading state selected in the preview tool'):$t('Loading report')}</div><div class="kpi-grid" aria-hidden="true">${'<div class="skeleton skeleton-kpi"></div>'.repeat(4)}</div><div aria-hidden="true">${'<div class="skeleton skeleton-row"></div>'.repeat(4)}</div>${mode==='loading'?$t('<button class="button" data-action="restore">Reload</button>'):''}`;}
  let reportObserver,headerResizeObserver;
  function attachReportContext(){
    reportObserver?.disconnect();headerResizeObserver?.disconnect();
    const heading=app.querySelector('.detail-heading'),navigation=app.querySelector('.report-navigation');
    if(!heading||!navigation)return;
    const context=navigation.querySelector('.report-context'),header=app.querySelector('.topbar');
    const observeHeading=()=>{
      reportObserver?.disconnect();
      // Use rendered pixels; the rem header grows with the reader's text size.
      const offset=header.getBoundingClientRect().height;
      // Restore the compact header before scroll restoration; a late height change
      // would make browser scroll anchoring move the report after a dialog closes.
      const targetY=pendingReportInfoReturn?.y??pendingSignalReturn?.y??scrollY;
      const compact=heading.getBoundingClientRect().bottom+scrollY-targetY<=offset;
      navigation.classList.toggle('with-context',compact);context.setAttribute('aria-hidden',String(!compact));
      reportObserver=new IntersectionObserver(([entry])=>{
        const compact=!entry.isIntersecting && entry.boundingClientRect.bottom<=offset;
        navigation.classList.toggle('with-context',compact);context.setAttribute('aria-hidden',String(!compact));
      },{rootMargin:`-${offset}px 0px 0px 0px`});
      reportObserver.observe(heading);
    };
    observeHeading();headerResizeObserver=new ResizeObserver(observeHeading);headerResizeObserver.observe(header);
  }
  function rememberControl(node){
    if(!(node instanceof Element)||!app.contains(node))return null;
    if(node.id)return {id:node.id};
    if(node.matches('[data-signal-open]'))return {signalLink:node.getAttribute('href'),index:[...app.querySelectorAll('[data-signal-open]')].filter(n=>n.getAttribute('href')===node.getAttribute('href')).indexOf(node)};
    const nav=node.closest('nav[aria-label]');
    if(nav)return {nav:nav.getAttribute('aria-label'),index:[...nav.querySelectorAll('a,button')].indexOf(node)};
    if(node.matches('.advanced-filters>summary'))return {selector:'.advanced-filters>summary'};
    if(node.matches('[data-clear-filter]'))return {filter:node.dataset.clearFilter};
    if(node.matches('[data-action]'))return {action:node.dataset.action};
    return null;
  }
  function isAvailableControl(node){
    return node instanceof HTMLElement&&!node.disabled&&node.getClientRects().length>0&&getComputedStyle(node).visibility!=='hidden';
  }
  function findControl(ref){
    if(!ref)return null;
    if(ref.id)return document.getElementById(ref.id);
    if(ref.signalLink)return [...app.querySelectorAll('[data-signal-open]')].filter(n=>n.getAttribute('href')===ref.signalLink)[ref.index];
    if(ref.nav){
      const nav=[...app.querySelectorAll('nav[aria-label]')].find(n=>n.getAttribute('aria-label')===ref.nav),candidate=nav?.querySelectorAll('a,button')[ref.index];
      // At either pagination boundary the initiating arrow becomes disabled.
      return isAvailableControl(candidate)?candidate:nav?.querySelector('[aria-current]:not(:disabled)');
    }
    if(ref.selector)return app.querySelector(ref.selector);
    if(ref.filter)return [...app.querySelectorAll('[data-clear-filter]')].find(n=>n.dataset.clearFilter===ref.filter)||app.querySelector('#report-search');
    if(ref.action){
      const candidate=[...app.querySelectorAll('[data-action]')].find(n=>n.dataset.action===ref.action);
      if(isAvailableControl(candidate))return candidate;
      // Reset can remove its own row; return to the still-visible search field.
      if(['reset-filters','reset-all'].includes(ref.action))return app.querySelector('#report-search')||app.querySelector('#main');
    }
    return null;
  }
  const assetLoads=new Set(),assetErrors=new Map();
  function prepareAssets(group){
    if(!window.HyenaAssets||window.HyenaAssets.ready(group)||assetLoads.has(group)||assetErrors.has(group))return;
    assetLoads.add(group);window.HyenaAssets.load(group).then(()=>{if(group==='code'&&signalDialog.open)signalDialog.dataset.citationGroup='__assets_ready__';render();}).catch(err=>{assetErrors.set(group,err.message);render();}).finally(()=>assetLoads.delete(group));
  }
  function render(){
    if(route.page==='review'){
      const pane=app.querySelector('.review-work-evidence'),queue=app.querySelector('.review-work-queue');
      if(pane)reviewWorkScroll.set('pane:'+route.params.selected+':'+(route.params.tab||'summary'),pane.scrollTop);
      if(queue)reviewWorkScroll.set('queue:'+route.params.verdict+':'+route.params.review,queue.scrollTop);
    }
    if(visitor())reviewWorkRecords.clear();
    if(filterViewportHold&&filterViewportHold.hash!==location.hash)clearFilterViewport();
    normalized = new WeakMap();
    const active=document.activeElement,focusRef=rememberControl(active),selection=active instanceof HTMLInputElement?[active.selectionStart,active.selectionEnd]:null;
    app.querySelectorAll('details[data-disclosure]').forEach(n=>disclosureState.set(n.dataset.disclosure,n.open));
    readRoute();
    if(route.page==='pipeline')prepareAssets('guide');
    if(route.params.signal||(['report','review'].includes(route.page)&&['sast','dast'].includes(route.params.tab)))prepareAssets('code');
    if(route.page==='report'&&route.params.tab==='dast')prepareAssets('verdicts');
    if(route.page==='pipeline'&&window.HyenaGuide){
      const originalParams=Object.fromEntries(new URLSearchParams(location.hash.split('?')[1]||''));
      const destination=window.HyenaGuide.resolve(route.id,originalParams);
      if(destination){history.replaceState(null,'',href('pipeline/'+destination.id,destination.params));readRoute();}
    }
    const key=route.page+'/'+(route.id||''),tab=route.params.tab||'summary';let content;
    const infoKind=route.page==='report'&&tab==='summary'&&!route.params.signal&&Object.hasOwn(REPORT_INFO_TITLES,route.params.detail)?route.params.detail:null;
    if(pendingReportInfoReturn?.hash!==location.hash)pendingReportInfoReturn=null;
    if(reportInfoDialog.open&&(!infoKind||reportInfoDialog.dataset.key!==route.id+':'+infoKind)){
      pendingReportInfoReturn=reportInfoReturn?.hash===location.hash?reportInfoReturn:null;
      reportInfoDialog.close();document.body.classList.remove('report-info-is-open');reportInfoReturn=null;reportInfoHtml='';
    }
    if(pendingSignalReturn?.hash!==location.hash)pendingSignalReturn=null;
    if(signalDialog.open&&(!['report','review'].includes(route.page)||signalDialog.dataset.key!==route.id+':'+route.params.signal)&&!route.params.signal){
      pendingSignalReturn=signalReturn?.hash===location.hash?signalReturn:null;
      signalDialog.close();document.body.classList.remove('signal-is-open');signalReturn=null;
    }else if(signalDialog.open&&(!['report','review'].includes(route.page)||!signalDialog.dataset.key.startsWith(route.id+':'))){
      signalDialog.close();document.body.classList.remove('signal-is-open');signalReturn=null;
    }
    const waiting=route.page!=='pipeline'&&(booting||mode==='loading'||(window.HyenaData.ensure&&!window.HyenaData.ensure(route)));
    if(pendingQuickFilterFocus){const selected={period:route.params.period||'30',eco:route.params.eco||'all',verdict:route.params.verdict||'all'}[pendingQuickFilterFocus.key];if(route.page!==pendingQuickFilterFocus.page||selected!==pendingQuickFilterFocus.value)pendingQuickFilterFocus=null;}
    try{
      if(route.page==='pipeline')content=window.HyenaGuide?window.HyenaGuide.render(route.id):assetErrors.has('guide')?emptyState('error',$t('Could not load the pipeline guide'),e(assetErrors.get('guide')),$t('<button class="button" data-lazy-retry="guide">Reload</button>')):$t('<p class="loading-title" role="status">Loading the pipeline guide</p>');
      else if(waiting)content=loadingView();
      else if(remote()?.error)content=heading($t('Could not load the report'))+emptyState('error',$t('Query error'),e(remote().error),$t('<button class="button" data-action="restore">Reload</button>'));
      else if(mode==='error')content=heading($t('Could not load the report'))+emptyState('error',$t('An error occurred while querying reports'),(loadError||$t('No response from the report API'))+$t(' · The previous totals are not replaced with 0 or with success'),$t('<button class="button primary" data-action="restore">Reload</button>'));
      else content=route.page==='overview'?overview():route.page==='reports'?explorer():route.page==='review'?reviewWorkspace():route.page==='report'?reportPage():emptyState('error',$t('Page not found'),$t('Check the URL'),$tf('<a class="button" href="{0}">Analysis overview</a>', e(href('overview'))));
      app.innerHTML=shell(content);
      if(route.page==='review'){
        const pane=app.querySelector('.review-work-evidence'),queue=app.querySelector('.review-work-queue');
        if(pane)pane.scrollTop=reviewWorkScroll.get('pane:'+route.params.selected+':'+(route.params.tab||'summary'))||0;
        if(queue)queue.scrollTop=reviewWorkScroll.get('queue:'+route.params.verdict+':'+route.params.review)||0;
      }

      app.querySelectorAll('.review-table tr[data-report]').forEach(row=>{const r=source().find(x=>x.id===row.dataset.report),old=row.querySelector('.review-limit');if(r&&old)old.outerHTML=reviewLimit(r);});
      const current=route.page==='report'?source().find(x=>x.id===route.id):null;
      const metadataNode=app.querySelector('.metadata-section');
      if(current&&metadataNode){
        metadataNode.outerHTML=reportInfoLink(current,'metadata',current.filename||$t('No file information'),'metadata-details');
      }
      if(current){const grid=app.querySelector('.coverage-grid');if(grid)grid.innerHTML=coverageCard(current.dast,'completed',$t('Observed scope'))+coverageCard(current.dast,'incomplete',$t('Scope not completed'));const profile=app.querySelector('.profile-note,.limitations-section>.scope-limit');if(profile)profile.outerHTML=profileDetails(current);}
      app.querySelectorAll('table').forEach(table=>{table.setAttribute('role','table');table.querySelectorAll('thead,tbody').forEach(x=>x.setAttribute('role','rowgroup'));table.querySelectorAll('tr').forEach(x=>x.setAttribute('role','row'));table.querySelectorAll('th').forEach(x=>x.setAttribute('role','columnheader'));table.querySelectorAll('td').forEach(x=>x.setAttribute('role','cell'));});
    }catch(err){console.error(err);app.innerHTML=shell(emptyState('error',$t('Could not display the screen'),$t('The report data cannot be verified. Missing values are not treated as benign'),$t('<button class="button" data-action="restore">Reload</button>')));}
    document.title='smiling hyena · '+({overview:$t('Overview'),reports:$t('Packages · Reports'),review:$t('Review list'),report:$t('Report details'),pipeline:window.HyenaGuide?.title(route.id)||$t('Pipeline wiki')}[route.page]||$t('Page guide'));
    app.querySelectorAll('details[data-disclosure]').forEach(n=>{if(disclosureState.has(n.dataset.disclosure))n.open=disclosureState.get(n.dataset.disclosure);});
    if(pendingQuickFilterFocus&&!waiting){const ref=pendingQuickFilterFocus;const control=[...app.querySelectorAll('[data-quick-filter]')].find(n=>n.dataset.quickFilter===ref.key&&n.dataset.value===ref.value);if(isAvailableControl(control))control.focus({preventScroll:true});pendingQuickFilterFocus=null;}
    const focus=findControl(focusRef);
    if(isAvailableControl(focus)&&key===lastPage){focus.focus({preventScroll:true});if(selection&&selection[0]!==null&&(focus instanceof HTMLInputElement||focus instanceof HTMLTextAreaElement)){try{focus.setSelectionRange(...selection);}catch{}}}
    if(key!==lastPage||tab!==lastTab){
      const returning=lastPage.startsWith('report/')&&isListHref(location.hash),y=returning?(listPositions.get(location.hash)||0):0;
      document.getElementById('main')?.focus({preventScroll:true});
      if(returning){const ref=listFocus.get(location.hash),row=ref?.id?[...app.querySelectorAll('[data-report]')].find(n=>n.dataset.report===ref.id):null;const target=row?.querySelector(ref.preview?'[data-preview]':'.package-name')||(ref?.href?[...app.querySelectorAll('a[href]')].find(n=>n.getAttribute('href')===ref.href):null);target?.focus({preventScroll:true});}
      window.scrollTo({top:y,behavior:'instant'});
    }
    if(route.page==='pipeline'&&window.HyenaGuide){
      window.HyenaGuide.mount();
      window.HyenaSastCatalog?.mount(route.id,route.params);
      const anchor=window.HyenaGuide.section(route.id,route.params.section);
      if(anchor){anchor.focus({preventScroll:true});anchor.scrollIntoView({block:'start'});}
    }
    attachReportContext();
    if(!waiting){lastPage=key;lastTab=tab;}
    if(['report','review'].includes(route.page)&&route.params.signal&&!booting){
      const current=source().find(x=>x.id===route.id),selected=current?P.findSignal(current,route.params.signal):null;
      if(!waiting&&signalDialog.open&&(!selected||P.isSummary(selected))){signalDialog.close();document.body.classList.remove('signal-is-open');signalReturn=null;}
      if(P.isSummary(selected)){
        const link=route.id+':'+route.params.signal;
        if(shownAggregateLink!==link){shownAggregateLink=link;showStage(current,selected.source,selected);}
      }else if(selected)showSignal(current,selected);
    }else shownAggregateLink='';
    if(pendingSignalReturn&&!waiting){
      const restoreSignal=pendingSignalReturn;
      const trigger=restoreSignal.link?[...app.querySelectorAll('[data-signal-open]')].filter(n=>n.getAttribute('href')===restoreSignal.link)[Math.max(0,restoreSignal.linkIndex||0)]:(()=>{const row=document.getElementById('signal-'+restoreSignal.signal);return row?.matches('[data-signal-open]')?row:row?.querySelector('.signal-open');})();
      (trigger||document.getElementById('main'))?.focus({preventScroll:true});
      window.scrollTo({top:restoreSignal.y,behavior:'instant'});
      pendingSignalReturn=null;
    }
    const reportReady=!waiting&&app.querySelector('.detail-heading')!==null;
    if(infoKind&&reportReady){const current=source().find(x=>x.id===route.id);if(current&&(current.detailLoaded||current.partsLoaded?.metadata))showReportInfo(current,infoKind);}
    if(pendingReportInfoReturn&&reportReady){
      const origin=pendingReportInfoReturn;
      (document.getElementById(origin.trigger)||document.getElementById('main'))?.focus({preventScroll:true});
      window.scrollTo({top:origin.y,behavior:'instant'});pendingReportInfoReturn=null;
    }
    releaseFilterViewportSpace();
  }
  function clearFilterViewport(){
    const hold=filterViewportHold;if(!hold)return;
    filterViewportHold=null;app.style.minHeight=hold.minimum;app.style.overflowAnchor=hold.anchor;
  }
  function releaseFilterViewportSpace(){
    const hold=filterViewportHold;if(!hold?.settled)return;
    const natural=Math.max(app.firstElementChild?.getBoundingClientRect().height||0,innerHeight),needed=scrollY+innerHeight;
    if(natural>=needed-1){clearFilterViewport();return;}
    app.style.minHeight=Math.max(needed,parseFloat(hold.minimum)||0)+'px';
  }
  function holdFilterViewport(summary){
    const previous=filterViewportHold;
    const hold={hash:location.hash,top:summary.getBoundingClientRect().top,settled:false,minimum:previous?.minimum??app.style.minHeight,anchor:previous?.anchor??app.style.overflowAnchor};
    filterViewportHold=hold;
    app.style.overflowAnchor=$t('none');
    // Keep enough room to avoid clamping the viewport when a short page collapses.
    // Any temporary space is below the content, and is released as the user scrolls up.
    app.style.minHeight=Math.max(scrollY+innerHeight,parseFloat(hold.minimum)||0)+'px';
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(filterViewportHold!==hold)return;
      if(hold.hash!==location.hash||!summary.isConnected){clearFilterViewport();return;}
      const target=Math.max(0,scrollY+summary.getBoundingClientRect().top-hold.top);
      app.style.minHeight=Math.max(target+innerHeight,parseFloat(hold.minimum)||0)+'px';
      window.scrollTo({top:target,behavior:'instant'});
      hold.settled=true;app.style.overflowAnchor=hold.anchor;
      releaseFilterViewportSpace();
    }));
  }
  function toast(text){clearTimeout(toastTimer);const t=document.getElementById('toast');t.textContent=text;t.classList.add('visible');toastTimer=setTimeout(()=>t.classList.remove('visible'),2800);}
  function openDialog(title,body){dialog.classList.remove('dast-results-dialog');dialog.innerHTML=$tf('<div class="dialog-head"><h2 id="dialog-title">{0}</h2><button class="icon-button" data-action="close-dialog" aria-label="Close dialog">{1}</button></div><div class="dialog-body">{2}</div>', e(title), icon('close'), body);if(!dialog.open)dialog.showModal();}
  function stageRecordBody(r,key,aggregate=null){
    const stage=r?.stages.find(x=>x.key===key);
    return $tf('<dl class="metadata"><div><dt>Execution result / review status</dt><dd>{0}</dd></div><div><dt>Recorded processing time</dt><dd>{1}</dd></div><div class="full"><dt>Reason recorded in the report</dt><dd>{2}</dd></div>{3}</dl><p class="view-definition">Missing stage results and progress are not inferred from other stages</p>', outcome(stage?.outcome), value(stage?.duration,$t(' s')), value(stage?.detail), aggregate?.reason?$tf('<div class="full"><dt>Analysis totals</dt><dd>{0}</dd></div>', e(aggregate.reason)):'');
  }
  function showStage(r,key,aggregate=null){
    const label=M.STAGES.find(([id])=>id===key)?.[1]||$t('Stage');
    openDialog(aggregate?(key==='sast'?$t('Static analysis run summary'):$t('Dynamic analysis run summary')):label+$t(' · Record details'),stageRecordBody(r,key,aggregate));
  }
  function guide(){openDialog($t('Verdict guide'),[
    [$t('Final verdict and execution result'),'Benign, Suspicious, Malicious, Insufficient evidence, and Undecidable are the final verdict of the package analysis. Success, Partial, Failed, Skipped, Unsupported, and Execution blocked describe how the analysis ran. A successful run does not mean the package is benign'],
    [$t('Insufficient evidence and undecidable'),$t('Insufficient evidence (verdict value insufficient_evidence) means no evidence was found to support malicious or suspicious. In operation it is treated as close to benign and is not added to the review queue, but it is not confirmed benign. Undecidable means no conclusion could be reached, for example because of an analysis error')],
    [$t('Insufficient evidence: nothing observed and judgment withheld'),$t('No observations means static analysis completed with no signals found, and dynamic analysis either was not applicable or observed no package behavior beyond the sandbox\'s own activity. Undecided means there are weak signals or the analysis scope was limited. A malicious package may show no behavior in its first release, so the absence of observations alone cannot show that a package is benign')],
    [$t('Latest analysis per version and full history'),$t('The most recently created report for the same version, SHA-256, and observation environment is chosen first, then the conditions are applied. This does not indicate the safety of the latest released version or of the package as a whole. Package groups show the verdicts of different versions together')],
    [$t('Whether dynamic analysis ran'),$t('Not run and no suspicious behavior observed after running are different. If the execution status is missing, it shows as no information. Execution blocked is a limit on running inside the isolated environment, not a block on distributing the package')],
    [$t('Risk, confidence, and severity'),$t('Risk is a value from 0 to 100 that expresses the risk level, and verdict confidence is the level of trust in the judgment. Confidence is not the probability of being malicious. Signal severity applies only to individual signals')],
    [$t('Totals and review scope'),$t('Packages are deduplicated by ecosystem and name, and reports include the version and run. The current period and ecosystem apply equally to the sidebar counts and the navigation targets. When logged in as an admin, review status and review results are recorded on this screen, and they are stored in the review records, not in the report file. A screen that is not logged in shows what is recorded in the report')],
    [$t('Verdict status and analysis limits'),'Separates Benign, Suspicious, and Malicious verdicts from Insufficient evidence, Undecidable, and Verdict not recorded. Analysis limits is an independent condition that finds partial, failed, skipped, unsupported, execution blocked, and stated limits. Missing risk score is also a separate condition. Counts for each condition can overlap, so they are not summed'],
    [$t('No information versus 0'),$t('If the signal list is actually empty, it shows 0. If there is no list, it shows no information. Risk, execution status, rule outcomes, and stage times are not inferred either')]].map(([h,p])=>`<section class="guide-item"><h3>${h}</h3><p>${p}</p></section>`).join(''));}
  function demoTools(){openDialog($t('Preview tools'),$t('<p>Only the screen state changes. Analysis results do not change</p><div class="demo-options">')+[['normal',$t('Default sample'),$t('24 packages · 36 reports')],['loading',$t('Loading'),$t('Querying reports')],['empty',$t('Empty data'),$t('No reports generated')],['noresults',$t('No search results'),$t('No match for the filters')],['error',$t('Query error'),$t('Error and recovery')],['exceptions',$t('Missing information · rule exceptions'),$t('Two separate sample reports')]].map(([key,title,sub])=>`<button class="demo-option" data-demo="${key}">${title}<small>${sub}</small></button>`).join('')+'</div>');}
  function restore(){mode='normal';booting=true;loadError='';render();load().then(()=>toast($t('Reports reloaded')));}
  function load(){if(route.page==='pipeline'){booting=false;render();return Promise.resolve();}return window.HyenaData.load(route).then(()=>{booting=false;mode='normal';render();}).catch(err=>{booting=false;if(remote()&&!remote().error){mode='normal';render();return;}mode='error';loadError=String(err&&err.message||err);render();});}
  function closePreview(focus=true){returnFocus=focus;if(preview.open)preview.close();document.body.classList.remove('preview-is-open');}
  function openPreview(trigger){const table=trigger.closest('table');if(!table||booting||['error','loading'].includes(mode))return;clearTimeout(searchTimer);previewIds=[...new Set([...table.querySelectorAll('tbody tr[data-report]')].map(x=>x.dataset.report))];previewIndex=previewIds.indexOf(trigger.dataset.preview);if(previewIndex<0)return;previewTrigger=trigger;returnFocus=true;updatePreview();preview.showModal();document.body.classList.add('preview-is-open');document.getElementById('preview-title').focus({preventScroll:true});}
  function updatePreview(step=0){
    const next=previewIndex+step;if(next<0||next>=previewIds.length)return;const r=source().find(x=>x.id===previewIds[next]);if(!r)return;previewIndex=next;preview.dataset.report=r.id;const previous=document.activeElement?.id;
    const limits=[...new Set([r.dast.cause,...r.limitations].filter(Boolean))];
    preview.innerHTML=$tf('<header class="preview-head"><span>Report quick view</span><div class="preview-paging"><span aria-live="polite">Current list {0} / {1}</span><button id="preview-prev" class="icon-button" data-preview-step="-1" {2} aria-label="Previous report">{3}</button><button id="preview-next" class="icon-button" data-preview-step="1" {4} aria-label="Next report">{5}</button><button class="icon-button" data-action="close-preview" aria-label="Close quick view">{6}</button></div></header><div class="preview-scroll"><div class="preview-identity"><span class="preview-kicker">{7} · {8}</span><h2 id="preview-title" tabindex="-1">{9}</h2><div class="preview-meta"><span>v{10} · {11}</span>{12}</div>{13}</div><section class="preview-decision"><span class="decision-label">Final verdict after verification</span>{14}<p class="preview-reason">{15}</p>{16}</section><div class="preview-metrics">{17}{18}</div><section class="preview-section"><h3>Analysis limits</h3><p class="preview-execution">Dynamic analysis {19} · Execution {20}</p>{21}{22}{23}</section><section class="preview-section"><h3>Cited evidence shortcuts</h3>{24}{25}</section><p class="preview-caption">Report created {26} KST</p></div><footer class="preview-footer"><a class="button primary" data-preview-full href="{27}">View full report and evidence{28}</a></footer>', next+1, previewIds.length, next===0?'disabled':'', icon('back'), next===previewIds.length-1?'disabled':'', icon('arrow'), icon('close'), value(r.ecosystem==='pypi'?'PyPI':r.ecosystem), e(r.id), e(r.name), value(r.version), value(r.run,$t('Run')), review(r.review), recencyLabel(r), shownVerdict(r), value(r.final.reason), M.changed(r)?$tf('<a class="preview-change" href="{0}">Initial {1} → final {2} · Reason for change{3}</a>', e(reportHref(r,'decision')), e(M.LABELS[r.initial.label]), e(M.LABELS[r.final.label]), icon('chevron')):'', scoreBlock($t('Risk level'),r.final.risk), scoreBlock($t('Verdict confidence'),r.final.confidence,true), outcome(r.dast.outcome), P.execution(r.dast).label, !r.limitationsKnown?$t('<p>No information on additional limitations</p>'):limits.length?limits.slice(0,2).map(x=>`<p>${e(x)}</p>`).join(''):$t('<p>No additional limitations recorded · Limited to the default observation scope</p>'), limits.length>2?$tf('<p class="filter-help">More items: {0}. See the full report for them</p>', limits.length-2):'', r.dast.outcome==='partial'?$tf('<details class="preview-coverage"><summary>Show completed and incomplete scope{0}</summary><h4>Scope obtained</h4>{1}<h4>Scope not completed</h4>{2}<a class="text-link" href="{3}">Check dynamic analysis and observation scope{4}</a></details>', icon('down'), !r.dast.completedKnown?$t('<p>No information</p>'):r.dast.completed.length?r.dast.completed.map(x=>`<p>${e(x)}</p>`).join(''):$t('<p>No scope recorded</p>'), !r.dast.incompleteKnown?$t('<p>No information</p>'):r.dast.incomplete.length?r.dast.incomplete.map(x=>`<p>${e(x)}</p>`).join(''):$t('<p>No incomplete items recorded</p>'), e(reportHref(r,'dast')), icon('chevron')):'', refs(r,r.final.citations,{known:r.final.citationsKnown,readable:true,limit:2,caption:$t('Cited in final verdict')}), r.final.citations.length>2?$tf('<a class="text-link" href="{0}">View all cited evidence ({1}){2}</a>', e(reportHref(r)), r.final.citations.length, icon('chevron')):'', time(r.createdAt), e(reportHref(r)), icon('arrow'));
    preview.querySelector('.preview-scroll').scrollTop=0;
    if(preview.open){const f=previous?document.getElementById(previous):null;(f&&!f.disabled?f:document.getElementById('preview-title')).focus({preventScroll:true});}
  }
  preview.addEventListener('cancel',ev=>{ev.preventDefault();closePreview();});
  preview.addEventListener('close',()=>{document.body.classList.remove('preview-is-open');if(returnFocus&&previewTrigger?.isConnected)previewTrigger.focus({preventScroll:true});});
  preview.addEventListener('click',ev=>{if(ev.target!==preview)return;const r=preview.getBoundingClientRect();if(ev.clientX<r.left||ev.clientX>r.right||ev.clientY<r.top||ev.clientY>r.bottom)closePreview();});
  signalDialog.addEventListener('cancel',ev=>{ev.preventDefault();closeSignal();});
  let signalBackdropDown=false;
  const outsideSignal=ev=>{const r=signalDialog.getBoundingClientRect();return ev.target===signalDialog&&(ev.clientX<r.left||ev.clientX>r.right||ev.clientY<r.top||ev.clientY>r.bottom);};
  signalDialog.addEventListener('pointerdown',ev=>{signalBackdropDown=outsideSignal(ev);});
  signalDialog.addEventListener('click',ev=>{if(signalBackdropDown&&outsideSignal(ev))closeSignal();signalBackdropDown=false;});
  reportInfoDialog.addEventListener('cancel',ev=>{ev.preventDefault();closeReportInfo();});
  let reportInfoBackdropDown=false;
  const outsideReportInfo=ev=>{const r=reportInfoDialog.getBoundingClientRect();return ev.target===reportInfoDialog&&(ev.clientX<r.left||ev.clientX>r.right||ev.clientY<r.top||ev.clientY>r.bottom);};
  reportInfoDialog.addEventListener('pointerdown',ev=>{reportInfoBackdropDown=outsideReportInfo(ev);});
  reportInfoDialog.addEventListener('click',ev=>{if(reportInfoBackdropDown&&outsideReportInfo(ev))closeReportInfo();reportInfoBackdropDown=false;});
  async function copyHash(id){const r=source().find(x=>x.id===id);if(!r?.sha256)return toast($t('No hash information'));try{if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(r.sha256);else{const t=document.createElement('textarea');t.value=r.sha256;t.style.cssText='position:fixed;left:-9999px';(document.activeElement?.closest('dialog[open]')||document.body).append(t);t.select();const ok=document.execCommand('copy');t.remove();if(!ok)throw Error('clipboard');}toast($t('SHA-256 copied'));}catch{toast($t('Copying was not allowed. Select the displayed hash and copy it'));}}
  // The report exactly as the analysis wrote it, not the screen's reshaped copy.
  function exportReport(id){const a=document.createElement('a');a.href='api/reports/'+encodeURIComponent(id)+'/download';a.download='';document.body.append(a);a.click();a.remove();toast($t('Starting the original JSON download'));}
  document.addEventListener('click',ev=>{
    if(!(ev.target instanceof Element))return;const t=ev.target;
    if(t.closest('.skip-link')){ev.preventDefault();document.getElementById('main')?.focus();return;}
    const pb=t.closest('[data-preview]');if(pb){openPreview(pb);return;}
    const ps=t.closest('[data-preview-step]');if(ps&&!ps.disabled){updatePreview(Number(ps.dataset.previewStep));return;}
    const infoLink=t.closest('[data-report-info-open]');if(infoLink&&!ev.ctrlKey&&!ev.metaKey&&!ev.shiftKey&&!ev.altKey&&ev.button===0){ev.preventDefault();openReportInfo(infoLink);return;}
    if(t.closest('[data-report-info-close]')){closeReportInfo();return;}
    const signalLink=t.closest('[data-signal-open]');if(signalLink&&!ev.ctrlKey&&!ev.metaKey&&!ev.shiftKey&&!ev.altKey&&ev.button===0){ev.preventDefault();openSignal(signalLink);return;}
    if(t.closest('[data-signal-close]')){closeSignal();return;}
    const signalStep=t.closest('[data-signal-step]');if(signalStep&&!signalStep.disabled){stepSignal(Number(signalStep.dataset.signalStep));return;}
    if(t.closest('[data-rule-retry]')){loadInlineRule(signalDialog);return;}
    const recordTab=t.closest('[data-dast-record-tab]');if(recordTab){setDastRecordTab(recordTab);return;}
    const executionInfo=t.closest('[data-dast-execution]');if(executionInfo){showDastExecutionInfo(source().find(r=>r.id===executionInfo.dataset.dastExecution));return;}
    const resultDetail=t.closest('[data-dast-detail]');if(resultDetail){openDastDetail(source().find(r=>r.id===resultDetail.dataset.dastReport),resultDetail.dataset.dastDetail);return;}
    const resultRaw=t.closest('[data-dast-section-raw]');if(resultRaw){const r=source().find(r=>r.id===resultRaw.dataset.dastReport),data=r?.dast.context?.snapshot?.sections?.[resultRaw.dataset.dastSectionRaw];openDialog($t('Raw analysis result'),$tf('<pre class="code-block dast-original-json" tabindex="0" role="region" aria-label="Additional analysis result JSON"><code>{0}</code></pre>', e(JSON.stringify(data||{},null,2))));return;}
    const resultPage=t.closest('[data-dast-results-page]');if(resultPage&&!resultPage.disabled){setFilter('dast_result_page',resultPage.dataset.dastResultsPage,true);app.querySelector('.dast-result-section')?.scrollIntoView({block:'start',behavior:'instant'});return;}
    const modalPage=t.closest('[data-dast-modal-page]');if(modalPage&&!modalPage.disabled&&dastDetailState){dastDetailState.page=Number(modalPage.dataset.dastModalPage);renderDastDetail();dialog.querySelector('.dialog-body').scrollTop=0;return;}
    const retryDast=t.closest('[data-dast-context-retry]');if(retryDast){window.HyenaData.dastContext?.(retryDast.dataset.dastContextRetry,true);render();return;}

    const ruleRecord=t.closest('[data-rule-record]');if(ruleRecord){showRuleRecord(source().find(r=>r.id===ruleRecord.dataset.ruleReport),Number(ruleRecord.dataset.ruleRecord));return;}
    const quickFilter=t.closest('[data-quick-filter]');if(quickFilter){pendingQuickFilterFocus={key:quickFilter.dataset.quickFilter,value:quickFilter.dataset.value,page:route.page};setFilter(quickFilter.dataset.quickFilter,quickFilter.dataset.value);return;}
    const action=t.closest('[data-action]')?.dataset.action;
    if(action==='theme'){applyTheme(currentTheme()==='dark'?'light':'dark',true);return;}if(action==='locale'){HyenaI18n.setLocale(HyenaI18n.locale==='ko'?'en':'ko');return;}if(action==='guide'){guide();return;}if(action==='demo'){demoTools();return;}if(action==='close-dialog'){dialog.close();return;}if(action==='close-preview'){closePreview();return;}if(action==='restore'){restore();return;}
    if(action==='report-top'){const title=document.querySelector('.detail-title h1');if(title){title.tabIndex=-1;title.focus({preventScroll:true});window.scrollTo({top:0,behavior:'instant'});}return;}
    if(action==='menu'){mobileOpen=!mobileOpen;document.querySelector('.sidebar').classList.toggle('open',mobileOpen);t.closest('button').setAttribute('aria-expanded',String(mobileOpen));return;}
    if(action==='clear-search'){composing=false;clearTimeout(searchTimer);setFilter('q','',true);document.getElementById('report-search')?.focus();return;}
    if(action==='reset-filters'){clearTimeout(searchTimer);advancedState.set(route.page,false);navigate(scoped(route.page==='review'?'review':'reports',{group:route.params.group}));return;}
    if(action==='reset-all'){clearTimeout(searchTimer);navigate(href(route.page==='review'?'review':'reports',{period:'all',eco:'all',group:route.params.group}));return;}
    const demo=t.closest('[data-demo]');if(demo){clearTimeout(loadTimer);clearTimeout(searchTimer);dialog.close();booting=false;composing=false;const state=demo.dataset.demo;if(state==='normal'){mode='normal';navigate(href('overview'));restore();}else if(state==='noresults'){mode='normal';navigate(href('reports',{q:$t('nonexistent-virtual-package'),period:'all'}));}else{mode=state;if(state==='empty')navigate(href('overview'));else if(state==='exceptions')navigate(href('report/DEMO-MISSING',{period:'all'}));else render();}return;}
    const stage=t.closest('[data-stage]');if(stage){const r=source().find(x=>x.id===stage.dataset.stageReport);showStage(r,stage.dataset.stage,stage.dataset.summarySignal&&r?P.findSignal(r,stage.dataset.summarySignal):null);return;}
    const copy=t.closest('[data-copy-hash]');if(copy){copyHash(copy.dataset.copyHash);return;}
    const exp=t.closest('[data-export]');if(exp){exportReport(exp.dataset.export);return;}
    const page=t.closest('[data-page]');if(page&&!page.disabled){setFilter('page',page.dataset.page);return;}
    const clear=t.closest('[data-clear-filter]');if(clear){setFilter(clear.dataset.clearFilter,'all');return;}
    const a=t.closest('a[href^="#/"]');if(a){const dest=a.getAttribute('href');clearTimeout(searchTimer);if(dest.startsWith('#/report/')&&route.page!=='report'){lastListHref=location.hash||'#/overview';listPositions.set(lastListHref,scrollY);const origin=preview.open?previewTrigger:a;listFocus.set(lastListHref,{id:origin?.dataset.preview||origin?.closest('[data-report]')?.dataset.report,preview:!!origin?.dataset.preview,href:origin?.getAttribute('href')});}if(preview.open)closePreview(false);if(mobileOpen){mobileOpen=false;document.querySelector('.sidebar')?.classList.remove('open');}return;}
    if(mobileOpen&&!t.closest('.sidebar')){mobileOpen=false;document.querySelector('.sidebar')?.classList.remove('open');document.querySelector('.mobile-menu')?.setAttribute('aria-expanded','false');}
  });
  document.addEventListener('click',ev=>{const retry=ev.target.closest?.('[data-context-retry]');if(retry){window.HyenaData.context(retry.dataset.contextRetry,true);render();}});
  document.addEventListener('input',ev=>{const id=ev.target.dataset?.reviewWorkNote;if(id){const state=reviewWorkRecord(id);state.note=ev.target.value;state.dirty=true;}});
  document.addEventListener('change',ev=>{const id=ev.target.dataset?.reviewWorkOutcome;if(id){const state=reviewWorkRecord(id);state.outcome=ev.target.value;state.dirty=true;}});
  document.addEventListener('submit',ev=>{const id=ev.target.dataset?.reviewWorkForm;if(id){ev.preventDefault();saveReviewWork(id,true);}});
  document.addEventListener('click',ev=>{const progress=ev.target.closest?.('[data-review-work-progress]'),reload=ev.target.closest?.('[data-review-work-reload]'),retry=ev.target.closest?.('[data-review-work-detail-retry]');if(progress)saveReviewWork(progress.dataset.reviewWorkProgress,false);if(reload){loadReviewWork(reload.dataset.reviewWorkReload,true);render();}if(retry){const r=M.REPORTS.find(x=>x.id===retry.dataset.reviewWorkDetailRetry);if(r){r.detailLoaded=false;r.detailError=null;window.HyenaData.detail(r.id);render();}}});
  window.addEventListener('beforeunload',ev=>{if(isReviewer()&&[...reviewWorkRecords.values()].some(s=>s.dirty)){ev.preventDefault();ev.returnValue='';}});
  document.addEventListener('change',ev=>{const t=ev.target;if(!(t instanceof Element))return;if(t.matches('[data-filter]')){clearTimeout(searchTimer);setFilter(t.dataset.filter,t.type==='checkbox'?(t.checked?'yes':'all'):t.value);}else if(t.matches('[data-report-switch]'))navigate(reportHref({id:t.value},route.params.tab||'summary'));});
  function scheduleSearch(q,key='q'){const origin=route.page+'/'+(route.id||'');clearTimeout(searchTimer);searchTimer=setTimeout(()=>{if(!composing&&origin===route.page+'/'+(route.id||''))setFilter(key,q,true);},220);}
  document.addEventListener('compositionstart',ev=>{if(ev.target.matches('[data-search="reports"],[data-search="dast"],[data-search="dast-results"]')){composing=true;clearTimeout(searchTimer);}});
  document.addEventListener('compositionend',ev=>{if(ev.target.matches('[data-search="reports"],[data-search="dast"],[data-search="dast-results"]')){composing=false;scheduleSearch(ev.target.value,ev.target.dataset.search==='dast'?'dast_q':ev.target.dataset.search==='dast-results'?'dast_result_q':'q');}});
  document.addEventListener('input',ev=>{const input=ev.target;if(input.matches?.('[data-dast-modal-search]')&&!ev.isComposing&&dastDetailState){dastDetailState.query=input.value;dastDetailState.page=1;renderDastDetail();}});
  document.addEventListener('compositionend',ev=>{const input=ev.target;if(input.matches?.('[data-dast-modal-search]')&&dastDetailState){dastDetailState.query=input.value;dastDetailState.page=1;renderDastDetail();}});
  document.addEventListener('input',ev=>{const t=ev.target;if(!(t instanceof HTMLInputElement)||!t.matches('[data-search="reports"],[data-search="dast"],[data-search="dast-results"]'))return;if(ev.isComposing||composing){clearTimeout(searchTimer);return;}scheduleSearch(t.value,t.dataset.search==='dast'?'dast_q':t.dataset.search==='dast-results'?'dast_result_q':'q');});
  document.addEventListener('submit',ev=>{if(ev.target.id!=='global-search-form')return;ev.preventDefault();clearTimeout(searchTimer);navigate(scoped('reports',{q:document.getElementById('global-search').value.trim()}));});
  document.addEventListener('click',ev=>{const summary=ev.target.closest?.('details.advanced-filters>summary');if(summary)holdFilterViewport(summary);},true);
  window.addEventListener('scroll',releaseFilterViewportSpace,{passive:true});
  window.addEventListener('resize',clearFilterViewport);
  app.addEventListener('toggle',ev=>{const t=ev.target;if(!(t instanceof HTMLDetailsElement)||!t.isConnected)return;if(t.classList.contains('advanced-filters'))advancedState.set(route.page,t.open);},true);
  document.addEventListener('keydown',ev=>{
    const tab=ev.target.closest?.('[data-dast-record-tab]');if(!tab||!['ArrowLeft','ArrowRight','Home',$t('End')].includes(ev.key))return;
    ev.preventDefault();const buttons=[...tab.parentElement.querySelectorAll('[data-dast-record-tab]')],index=buttons.indexOf(tab),next=ev.key==='Home'?0:ev.key==='End'?buttons.length-1:(index+(ev.key==='ArrowRight'?1:-1)+buttons.length)%buttons.length;
    buttons[next].focus({preventScroll:true});setDastRecordTab(buttons[next]);
  });
  document.addEventListener('keydown',ev=>{const editing=ev.target instanceof Element&&ev.target.matches('input,textarea,select,[contenteditable=true]');if(preview.open&&!editing&&!ev.ctrlKey&&!ev.metaKey&&!ev.altKey&&!ev.shiftKey&&['ArrowLeft','ArrowRight'].includes(ev.key)){ev.preventDefault();updatePreview(ev.key==='ArrowRight'?1:-1);return;}if(ev.key==='Escape'&&mobileOpen&&!dialog.open&&!preview.open&&!signalDialog.open&&!reportInfoDialog.open){ev.preventDefault();mobileOpen=false;document.querySelector('.sidebar')?.classList.remove('open');const menu=document.querySelector('.mobile-menu');menu?.setAttribute('aria-expanded','false');(isAvailableControl(menu)?menu:document.getElementById('main'))?.focus({preventScroll:true});}if(!preview.open&&!dialog.open&&!signalDialog.open&&!reportInfoDialog.open&&((ev.key==='/'&&!editing)||((ev.ctrlKey||ev.metaKey)&&ev.key.toLowerCase()==='k'))){ev.preventDefault();const s=document.getElementById('global-search');if(s?.getClientRects().length)s.focus();else{navigate(scoped('reports'));setTimeout(()=>document.getElementById('report-search')?.focus(),80);}}});
  window.addEventListener('hashchange',()=>{if(location.hash==='#main'){history.replaceState(null,'',href(route.page==='report'?'report/'+route.id:route.page,route.params));document.getElementById('main')?.focus();return;}composing=false;if(preview.open)closePreview(false);render();});
  document.addEventListener('click',ev=>{const part=ev.target.closest?.('[data-part-retry]'),signal=ev.target.closest?.('[data-signal-retry]');if(part)window.HyenaData.part?.(part.dataset.reportId,part.dataset.partRetry,true);if(signal)window.HyenaData.signalDetail?.(signal.dataset.reportId,signal.dataset.signalRetry,true);});
  document.addEventListener('click',ev=>{const retry=ev.target.closest?.('[data-overview-retry]'),asset=ev.target.closest?.('[data-lazy-retry]');if(retry)window.HyenaData.overview(retry.dataset.overviewRetry,true);if(asset){assetErrors.delete(asset.dataset.lazyRetry);prepareAssets(asset.dataset.lazyRetry);render();}});
  window.HyenaData.onChange(()=>{if(!booting){if(remote()&&!remote().error&&mode==='error')mode='normal';render();}});
  const POLL_LIST_MS=30000,POLL_REPORT_MS=60000;let lastPoll=Date.now();
  setInterval(()=>{
    if(route.page==='pipeline'||document.hidden||booting||dialog.open||preview.open||signalDialog.open||reportInfoDialog.open||document.activeElement?.matches('input,textarea,select,.code-block')||window.getSelection()?.isCollapsed===false)return;
    if(Date.now()-lastPoll<(route.page==='report'?POLL_REPORT_MS:POLL_LIST_MS)-1000)return;
    lastPoll=Date.now();
    window.HyenaData.refresh?.({timer:true}).catch(()=>{});
  },POLL_LIST_MS);
  readRoute();if(route.page==='pipeline'||window.HyenaData.ensure?.(route))booting=false;
  render();load();
})();
