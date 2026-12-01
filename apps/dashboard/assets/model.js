/* Report collection and the pure functions over it. The reports come from the
 * dashboard API (assets/api.js); nothing here fetches or executes a package. */
(function (root) {
  'use strict';
  // Periods ("Last 7 days") are measured back from today in Korea time.
  // preview.html and the tests pin it with HYENA_AS_OF so the offline sample keeps its dates.
  const AS_OF = typeof root.HYENA_AS_OF==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(root.HYENA_AS_OF)?root.HYENA_AS_OF
    :new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Seoul',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
  // insufficient_evidence: nothing harmful found, but not shown clean either.
  const LABELS = {benign:$t('Benign'),suspicious:$t('Suspicious'),malicious:$t('Malicious'),insufficient_evidence:$t('Insufficient evidence'),inconclusive:$t('Undecidable')};
  // Not a verdict the analysis makes: what a reviewer concluded about one.
  const REVIEWED_FALSE_POSITIVE_LABEL=$t('False positive (reviewed)');
  // Only for insufficient_evidence: the static scan and the sandbox found nothing, or found weak signals.
  const BASIS = {no_observation:$t('No observation'),weak_signals:$t('Undecided')};
  const OUTCOMES = {succeeded:$t('Success'),partial:$t('Partial'),failed:$t('Failed'),skipped:$t('Skipped'),unsupported:$t('Unsupported'),blocked:$t('Execution blocked'),rejected:$t('Input rejected')};
  const REVIEWS = {pending:$t('Awaiting review'),in_progress:$t('In review'),completed:$t('Review done'),not_required:$t('Review not needed')};
  const SEVERITIES = {critical:$t('Critical'),high:$t('High'),medium:$t('Medium'),low:$t('Low'),info:$t('Info')};
  const TYPES = {install:$t('Install script'),trigger:$t('Execution trigger'),data:$t('Data access'),transfer:$t('External transfer'),binary:$t('Native code'),process:$t('Process'),file:$t('File access'),env:$t('environment variable'),dns:'DNS',network:$t('Network')};
  const STAGES = [['collect',$t('Package collection')],['integrity',$t('Hash and integrity')],['prepare',$t('Safe extraction')],['sast',$t('Static analysis')],['dast',$t('Dynamic analysis')],['normalize',$t('Signal normalization')],['llm',$t('Initial LLM verdict')],['rules',$t('Verification rules')],['report',$t('Report generation')],['review',$t('Review')]];
  const clone = x => JSON.parse(JSON.stringify(x));
  const dayOffset=(day,offset)=>new Date(Date.parse(day+'T00:00:00Z')+offset*86400000).toISOString().slice(0,10);
  // Filled by assets/api.js from /api/reports/summary; one entry per generated report.
  const REPORTS=[];
  const packageKey=r=>JSON.stringify([r.ecosystem,r.name]);
  const knownScore=x=>typeof x==='number'&&Number.isFinite(x)&&x>=0&&x<=100;
  const dateFormatter=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Seoul',year:'numeric',month:'2-digit',day:'2-digit'});
  const dateKey=x=>x&&Number.isFinite(Date.parse(x))?dateFormatter.format(new Date(x)):null;
  const validDate=x=>typeof x==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(x)&&Number.isFinite(Date.parse(x))&&new Date(x+'T00:00:00Z').toISOString().slice(0,10)===x;
  // A completed review that concluded "false positive" is the answer to the verdict: the
  // report stays as it was analysed, and the counts stop calling it a finding. Reviews
  // live next to the report (assets/admin.js overlays them), not inside it.
  const reviewedFalsePositive=r=>r.review==='completed'&&r.reviewOutcome==='false_positive';
  // The other direction, and the one that was missing: a reviewer who confirms a report
  // as malicious is answering the verdict too. Without this the screens keep counting a
  // confirmed package as suspicious, which is the number a person reads when asking
  // how much this pipeline actually found.
  const reviewedMalicious=r=>r.review==='completed'&&r.reviewOutcome==='confirmed_malicious';
  // A person's conclusion replaces the analysis label wherever a report is counted or
  // shown: a false positive is a benign package, a confirmation is a malicious one. How
  // many were false positives is a reviewer's number (summarize().falsePositives) and the
  // screens show it only to a signed-in reviewer.
  const countedLabel=r=>reviewedFalsePositive(r)?'benign'
    :reviewedMalicious(r)?'malicious':(r.final?.label??null);
  // The analysis label a completed review replaced, or null when the review changed nothing.
  const reviewedFrom=r=>{const analysed=r.final?.label??null;return (reviewedFalsePositive(r)||reviewedMalicious(r))&&countedLabel(r)!==analysed?analysed:null;};
  // A score floor: "90 or higher" keeps reports whose recorded risk is at least 90. A report with
  // no recorded risk cannot be shown to meet a floor, so it drops out rather than passing.
  const RISK_FLOORS={95:$t('95 or higher'),90:$t('90 or higher'),80:$t('80 or higher'),70:$t('70 or higher'),50:$t('50 or higher')};
  const riskFloor=f=>{const n=Number(f.risk_min);return f.risk_min&&f.risk_min!=='all'&&Number.isFinite(n)&&n>=0&&n<=100?n:null;};
  // A person looks at what the analysis called malicious or suspicious. Undecided reports stay reachable by status tab and filter, but a queue of every pending report is too long to work.
  // Suspicious reports with only ordinary capability (review priority "low") sit outside the queue, apart from a fixed sample.
  // The suspicious label split by the review queue (display only; the label is unchanged).
  const SUSPICIOUS_SPLIT={suspicious_queue:$t('Suspicious · for review'),suspicious_low:$t('Suspicious · lowest priority')};
  const inQueue=r=>r.final?.label==='malicious'||(r.final?.label==='suspicious'&&(r.reviewPriority!=='low'||r.queueSampled===true))||(r.final?.label==='insufficient_evidence'&&['high','normal'].includes(r.reviewPriority));
  const needsReview=r=>['pending','in_progress'].includes(r.review)&&inQueue(r);
  // A verdict filter asks what the analysis decided; `counted` answers what is still open.
  const stillAFinding=r=>!reviewedFalsePositive(r);
  const changed=r=>r.initial?.label!=null&&r.final?.label!=null&&r.initial.label!==r.final.label;
  // Verdict uncertainty is independent of score availability and analysis coverage.
  const reviewConcern=r=>['benign',$t('suspicious'),'malicious'].includes(r.final?.label)?'verdict':'uncertain';
  function analysisLimitState(r) {
    const bundles=[r.sast,r.dast];
    if ((Array.isArray(r.limitations)&&r.limitations.length>0) || bundles.some(b=>b && (
      ['partial','failed','skipped','unsupported','blocked','rejected'].includes(b.outcome) ||
      (typeof b.cause==='string'&&b.cause.trim()) || (Array.isArray(b.incomplete)&&b.incomplete.length>0)))) return true;
    // Absence of a limitations field is not proof of no limitations.
    if (Array.isArray(r.limitations)&&r.limitationsKnown!==false && bundles.every(b=>b?.outcome==='succeeded')) return false;
    return null;
  }
  const sameTargetKnown=r=>!!(r.name&&r.ecosystem&&r.version&&r.sha256&&r.dast?.profile);
  const targetKey=r=>sameTargetKnown(r)?JSON.stringify([r.ecosystem,r.name,r.version,r.sha256,r.dast.profile]):'unresolved:'+r.id;
  function rangeFor(f={}) {
    if(f.period==='custom')return {from:f.from||null,to:f.to||null};
    if(f.period==='all')return {from:null,to:null};
    return {from:dayOffset(AS_OF,f.period==='7'?-6:-29),to:AS_OF};
  }
  function sortReports(rows,sort='newest') {
    return [...rows].sort((a,b)=>{
      // Review order: reports whose code runs on its own or reached outward in the sandbox first.
      if(sort==='priority'){const rank={high:0,low:2},pa=rank[a.reviewPriority]??1,pb=rank[b.reviewPriority]??1;if(pa!==pb)return pa-pb;const ma=a.final?.label!=='malicious',mb=b.final?.label!=='malicious';if(ma!==mb)return ma-mb;const sa=a.reviewScore??0,sb=b.reviewScore??0;if(sa!==sb)return sb-sa;}
      if(sort.startsWith('risk')) {
        const x=knownScore(a.final?.risk)?a.final.risk:null,y=knownScore(b.final?.risk)?b.final.risk:null;
        if(x===null&&y!==null)return 1;if(y===null&&x!==null)return -1;
        if(x!==null&&y!==null&&x!==y)return sort==='risk_asc'?x-y:y-x;
      }
      const field=sort==='created_desc'?'createdAt':'analyzedAt',x=a[field]?Date.parse(a[field]):NaN,y=b[field]?Date.parse(b[field]):NaN;
      if(!Number.isFinite(x)&&Number.isFinite(y))return 1;if(!Number.isFinite(y)&&Number.isFinite(x))return -1;
      return (sort==='oldest'?1:-1)*(x-y)||String(a.id).localeCompare(String(b.id));
    });
  }
  function latestPerVersion(rows) {
    const groups=new Map();
    for(const r of rows){const key=targetKey(r);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(r);}
    return [...groups.values()].flatMap(peers=>{
      // Missing timestamps and ties cannot prove a unique latest report.
      if(peers.some(r=>!sameTargetKnown(r)||!dateKey(r.createdAt)))return peers;
      const newest=Math.max(...peers.map(r=>Date.parse(r.createdAt)));
      return peers.filter(r=>Date.parse(r.createdAt)===newest);
    });
  }
  function recencyOf(r,rows) {
    if(!sameTargetKnown(r)||!dateKey(r.createdAt))return {state:$t('unknown'),latest:null};
    const peers=rows.filter(x=>targetKey(x)===targetKey(r));
    if(peers.some(x=>!dateKey(x.createdAt)))return {state:$t('unknown'),latest:null};
    const latest=sortReports(peers,'created_desc')[0];
    if(peers.filter(x=>Date.parse(x.createdAt)===Date.parse(latest.createdAt)).length>1)return {state:$t('unknown'),latest:null};
    return {state:latest.id===r.id?'latest':'historical',latest};
  }
  function select(rows,f={}) {
    const {from,to}=rangeFor(f),q=(f.q||'').trim().toLocaleLowerCase();
    if((from&&!validDate(from))||(to&&!validDate(to))||(from&&to&&from>to))return [];
    // Latest by exact version/file/environment, BEFORE query and scope filters.
    const candidates=f.group==='versions'?latestPerVersion(rows):rows;
    return sortReports(candidates.filter(r=>{
      const day=dateKey(f.date_basis==='collected'?r.collectedAt:r.createdAt);
      if(f.date_basis==='collected'&&!day)return false;
      return (!from||(day&&day>=from))&&(!to||(day&&day<=to))&&(!f.eco||f.eco==='all'||r.ecosystem===f.eco)
        &&(!f.package||packageKey(r)===f.package)
        &&(!f.verdict||f.verdict==='all'||(f.verdict==='unknown'?countedLabel(r)==null:f.verdict==='false_positive'?reviewedFalsePositive(r):SUSPICIOUS_SPLIT[f.verdict]?countedLabel(r)==='suspicious'&&inQueue(r)===(f.verdict==='suspicious_queue'):countedLabel(r)===f.verdict))
        &&(!f.basis||f.basis==='all'||(r.final?.label==='insufficient_evidence'&&r.evidenceBasis===f.basis))
        &&(!f.review||f.review==='all'||(f.review==='required'?needsReview(r):r.review===f.review))
        &&(!f.concern||f.concern==='all'||reviewConcern(r)===f.concern)
        &&(f.missing_risk!=='yes'||!knownScore(r.final?.risk))
        &&(riskFloor(f)===null||(knownScore(r.final?.risk)&&r.final.risk>=riskFloor(f)))
        &&(f.limited!=='yes'||analysisLimitState(r)===true)
        &&(!f.sast||f.sast==='all'||(f.sast==='unknown'?r.sast?.outcome==null:r.sast?.outcome===f.sast))
        &&(!f.dast||f.dast==='all'||(f.dast==='unknown'?r.dast?.outcome==null:r.dast?.outcome===f.dast))
        &&(f.changed!=='yes'||changed(r))
        &&(!q||`${r.name} ${r.version??''} ${r.id}`.toLocaleLowerCase().includes(q));
    }),f.sort||'newest');
  }
  function packageGroups(rows,f={}) {
    const matching=select(rows,{...f,group:'reports'}),groups=new Map();
    for(const r of matching){const key=packageKey(r);if(!groups.has(key))groups.set(key,{key,name:r.name,ecosystem:r.ecosystem,matching:[]});groups.get(key).matching.push(r);}
    return [...groups.values()].map(g=>{const history=rows.filter(r=>packageKey(r)===g.key);return {...g,history,latest:sortReports(latestPerVersion(history),'created_desc'),versions:new Set(history.map(r=>r.version).filter(Boolean)).size};});
  }
  function summarize(rows) {
    const verdicts=Object.fromEntries(Object.keys(LABELS).map(k=>[k,0])),reviews=Object.fromEntries(Object.keys(REVIEWS).map(k=>[k,0]));let unknownVerdicts=0,unknownReviews=0;
    const basis=Object.fromEntries(Object.keys(BASIS).map(k=>[k,0]));
    // What the analysis said, and what is still a finding after review. `verdicts` keeps
    // the analysis counts so the pipeline's own numbers stay readable; `counted` is what
    // the screens show, with each reviewed report under the label the review gave it.
    const counted=Object.fromEntries(Object.keys(LABELS).map(k=>[k,0]));
    for(const r of rows){
      if(Object.hasOwn(verdicts,r.final?.label))verdicts[r.final.label]++;else unknownVerdicts++;
      const label=countedLabel(r);if(Object.hasOwn(counted,label))counted[label]++;
      if(Object.hasOwn(reviews,r.review))reviews[r.review]++;else unknownReviews++;
      if(r.final?.label==='insufficient_evidence'&&Object.hasOwn(basis,r.evidenceBasis))basis[r.evidenceBasis]++;
    }
    const falsePositives=rows.filter(reviewedFalsePositive);
    // A confirmation only adds to the count when the analysis had not said malicious.
    const promoted=rows.filter(r=>reviewedMalicious(r)&&r.final?.label!=='malicious');
    return {packages:new Set(rows.map(packageKey)).size,reports:rows.length,verdicts,counted,basis,reviews,unknownVerdicts,unknownReviews,
      falsePositives:falsePositives.length,
      promoted:promoted.length,
      falsePositivesByVerdict:falsePositives.reduce((acc,r)=>{const k=r.final?.label??$t('unknown');acc[k]=(acc[k]||0)+1;return acc;},{}),
      required:rows.filter(needsReview).length,outsideQueue:rows.filter(r=>needsReview(r)&&r.final?.label==='suspicious'&&!inQueue(r)).length,suspiciousSplit:{suspicious_queue:rows.filter(r=>countedLabel(r)==='suspicious'&&inQueue(r)).length,suspicious_low:rows.filter(r=>countedLabel(r)==='suspicious'&&!inQueue(r)).length},changed:rows.filter(changed).length};
  }
  function trend(rows,f={}) {
    const range=rangeFor(f),days=rows.map(r=>dateKey(f.date_basis==='collected'?r.collectedAt:r.createdAt)).filter(Boolean).sort(),from=range.from||days[0]||AS_OF,to=range.to||days.at(-1)||AS_OF,counts=new Map(),points=[];
    if(!validDate(from)||!validDate(to)||from>to)return [];
    // Each day's total splits two ways: by ecosystem, and by final verdict (malicious/suspicious/benign, else undetermined).
    // Reviewed reports count under the label the review gave them: a false positive is a benign day.
    const bucket=label=>['malicious',$t('suspicious'),'benign'].includes(label)?label:'undetermined',empty=()=>({npm:0,pypi:0,malicious:0,suspicious:0,benign:0,undetermined:0});
    for(const r of rows){const key=dateKey(f.date_basis==='collected'?r.collectedAt:r.createdAt);if(!key||!['npm','pypi'].includes(r.ecosystem))continue;if(!counts.has(key))counts.set(key,empty());const c=counts.get(key);c[r.ecosystem]++;c[bucket(countedLabel(r))]++;}
    for(let day=from,i=0;day<=to&&i<366;day=dayOffset(day,1),i++){const c=counts.get(day)||empty();points.push({date:day,...c,total:c.npm+c.pypi});}
    return points;
  }
  function citationsFor(r,id) {const c=[];if(r.initial?.citations?.includes(id))c.push($t('Initial LLM verdict'));if(r.final?.citations?.includes(id))c.push($t('Final verdict'));return c;}
  // Separate exception fixture set; not added to the 36-report main dataset.
  function exceptionReports() {
    if(REPORTS.length<3)return [];
    const r=clone(REPORTS[0]);Object.assign(r,{id:'DEMO-MISSING',name:'@hyena-demo/missing-fields',version:'0.1.0',run:null,sha256:null,model:null});
    r.initial=null;r.final={label:'inconclusive',risk:null,confidence:null,reason:$t('The analysis record is missing, so the verdict cannot be confirmed.'),citations:null};
    r.sast={outcome:null,signals:null};r.dast={outcome:null,executed:null,signals:null,completed:null,incomplete:null};r.stages=null;r.limitations=null;r.rules=null;
    const rules=clone(REPORTS[2]);rules.id='DEMO-RULES';rules.name='@hyena-demo/rule-exceptions';rules.rules=[{id:'R-DEMO-01',name:$t('Rule with unmet condition'),applied:false,reason:$t('Not applied because the target does not meet the condition.'),citations:[]},{id:'R-DEMO-02',name:$t('Rule that failed to apply'),applied:false,failureReason:$t('POLICY_INPUT_MISSING · required policy input missing'),reason:$t('The verification rule result is not available.'),citations:[]},{id:'R-DEMO-03',name:$t('Rule with no recorded status'),reason:$t('Only the rule identifier is recorded.'),citations:null}];
    return [r,rules];
  }
  const api={AS_OF,LABELS,REVIEWED_FALSE_POSITIVE_LABEL,RISK_FLOORS,riskFloor,BASIS,OUTCOMES,REVIEWS,SEVERITIES,TYPES,STAGES,REPORTS,packageKey,targetKey,knownScore,dateKey,validDate,needsReview,inQueue,SUSPICIOUS_SPLIT,changed,stillAFinding,reviewedFalsePositive,reviewedMalicious,countedLabel,reviewedFrom,reviewConcern,analysisLimitState,rangeFor,sortReports,latestPerVersion,recencyOf,packageGroups,select,summarize,trend,citationsFor,dayOffset,exceptionReports};
  if(typeof module!=='undefined'&&module.exports)module.exports=api;root.HyenaModel=api;
})(typeof window!=='undefined'?window:globalThis);
