/* Offline sample for preview.html, the single-file build and the browser tests.
 * The served dashboard (index.html) never loads this file: it reads the report API through
 * assets/api.js. This stands in for api.js with the same load/detail/onChange surface and fills
 * HyenaModel.REPORTS with 36 generated reports of made-up @hyena-demo packages. */
(function(root){
  'use strict';
  const M=root.HyenaModel;
  const {AS_OF,dayOffset,STAGES,LABELS,OUTCOMES,REVIEWS,SEVERITIES,TYPES}=M;
  const clone = x => JSON.parse(JSON.stringify(x));
  const signal = (id,title,type,severity,confidence,file,line,excerpt,reason,suspicious=true) => ({id,title,type,severity,confidence,file,line,excerpt,reason,suspicious});
  function evidence(eco, scenario) {
    const py=eco==='pypi', entry=py?'setup.py':'scripts/prepare.cjs', processName=py?'python3':'node';
    const staticSignals=[
      signal('S-01','Entry point that runs automatically on install','install','medium',96,py?'pyproject.toml':'package.json',12,
        py?'[build-system]\n# Build entry point: setup.py (fictional sample)':'"scripts": {\n  "postinstall": "node scripts/prepare.cjs"\n}',
        'Code runs during package install without any separate user call. An install hook alone does not confirm that a package is malicious.'),
      signal('S-02','Access to environment variable holding credentials','data','critical',98,entry,24,
        py?'# Fictional excerpt · value and follow-up actions anonymized\ntoken = os.environ.get("PYPI_TOKEN")\n# Following statements omitted':'// Fictional excerpt · value and follow-up actions anonymized\nconst token = process.env.NPM_TOKEN;\n// Following statements omitted',
        'The install code was found to access a registry auth variable. The value is neither collected nor shown.'),
      signal('S-03','Outbound path unrelated to package function','transfer','high',91,entry,38,
        '// Non-executable mockup: no send statement included\n// destination: telemetry.hyena-demo.invalid\n// dataflow: credential source → outbound sink',
        'The report records a static data flow between a credential access point and an outbound send point. The domain is a fictional .invalid address.')];
    const dynamicSignals=[
      signal('D-01','Child process spawned from install entry point','process','medium',99,entry,null,
        `+00.421s  process.spawn\nparent: package-installer\nchild: ${processName} ${entry}\npid: 412 · sandbox: demo-linux-x64`,
        'Execution of the install entry point was observed in process events in the isolated environment.'),
      signal('D-02','Registry auth environment variable read','env','critical',98,entry,null,
        `+00.687s  env.read\nname: ${py?'PYPI_TOKEN':'NPM_TOKEN'}\nvalue: [REDACTED]\npid: 412`,
        'A read event for a synthetic auth variable injected into the sandbox. No real credentials were used.'),
      signal('D-03','User config file access','file','high',97,entry,null,
        '+00.732s  file.open\npath: /sandbox/home/.config/registry-demo\nmode: read\ncontent: [SYNTHETIC FIXTURE]',
        'Read access to a synthetic user config file was observed.'),
      signal('D-04','DNS lookup of external collection address','dns','medium',99,entry,null,
        '+00.894s  dns.query\nqname: telemetry.hyena-demo.invalid\nresolver: sandbox DNS sink\nexternal routing: disabled',
        'A query to a fictional DNS collector was recorded. This mockup performs no real external DNS lookup.'),
      signal('D-05','Attempt to send synthetic credentials','network','critical',97,entry,null,
        '+01.106s  network.request\ndestination: telemetry.hyena-demo.invalid:443\nmethod: POST\nsynthetic marker match: true\nresponse: sandbox sink · payload redacted',
        'An attempt matching the synthetic credential marker was observed at an isolated mock receiver. No real credentials or malicious executable code are included.')];
    if(scenario==='clean') return {sast:[],dast:[
      signal('D-01','Documented install check process','process','info',99,entry,null,`+00.180s  process.start: ${processName} --version\n+00.214s  process.exit: code=0`,'Only the documented runtime version check was observed.',false),
      signal('D-02','Package metadata read','file','info',99,py?'PKG-INFO':'package.json',null,'+00.231s  file.read: package metadata\nscope: extracted package directory','The read stayed inside the extracted package directory.',false),
      signal('D-03','Locale environment variable read','env','info',98,entry,null,'+00.243s  env.read: LANG\nvalue: ko_KR.UTF-8','Only locale setting access was recorded. It was not classified as suspicious behavior.',false)]};
    if(scenario==='broken') return {sast:[],dast:[]};
    if(['blocked','unsupported'].includes(scenario)) return {sast:[signal('S-01','Platform-specific native component','binary','high',81,py?'native/extension.so':'native/addon.node',null,'# Binary metadata mockup\nplatform: custom-runtime\nsource mapping: unavailable','An unsupported native component is included, which limits source-level behavior tracing. The code location is not recorded in the report.')],dast:[]};
    if(['skipped','failed'].includes(scenario)) return {sast:[staticSignals[0]],dast:[]};
    if(scenario==='failed_after') return {sast:[staticSignals[0]],dast:[dynamicSignals[0]]};
    if(scenario==='partial') return {sast:staticSignals.slice(0,2),dast:[dynamicSignals[0],dynamicSignals[1],dynamicSignals[3]]};
    if(scenario==='ambiguous') {
      const s=clone(staticSignals[2]),d=clone(dynamicSignals[4]);
      // Two examples of context next to an excerpt: guard is the neighboring lines that restrict the flagged line,
      // bundle is the fact that the file is bundler output (attribution is uncertain).
      Object.assign(s,{title:'External diagnostics address reference',severity:'medium',confidence:79,excerpt:'// Fictional diagnostics config\n// endpoint: telemetry.hyena-demo.invalid\n// payload schema: No information',reason:'An external address for diagnostics exists, but static analysis alone could not confirm how sensitive the transmitted data is.',guard:"L42: if (config.telemetry === 'off') return;",bundle:{bundler:'esbuild',minified:true},buildOutput:true});
      Object.assign(d,{title:'Connection attempt to diagnostics address',severity:'medium',confidence:91,excerpt:'+01.100s  network.connect\nhost: telemetry.hyena-demo.invalid:443\npayload: not captured',reason:'The connection attempt was observed, but the request body was not captured, so it cannot be confirmed whether credentials were sent.'});
      return {sast:[staticSignals[0],s],dast:[dynamicSignals[0],dynamicSignals[3],d]};
    }
    return {sast:staticSignals,dast:dynamicSignals};
  }
  const scenarios={
    exfil:{label:'malicious',risk:94,confidence:97,initial:'suspicious',initialRisk:72,initialConfidence:84,dast:'succeeded',executed:true,
      reason:'Access to auth environment variables during install and an attempt to send synthetic credentials outside were both found.',
      initialReason:'The static data flow and the dynamic access to auth variables are suspicious, but the raw verdict did not fully reflect the send signal.',citations:['S-02','S-03','D-02','D-05'],initialCitations:['S-02','D-02'],
      rule:'R-COR-04',ruleName:'Cross-check of independent evidence',ruleReason:'Static data flow S-03 and dynamic synthetic marker send D-05 support the same behavior, so the verdict was changed from suspicious to malicious.',limited:[],complete:['Install hook execution','Process, file and environment variable observation','DNS and network capture'],incomplete:[]},
    installer:{label:'malicious',risk:91,confidence:95,initial:'malicious',initialRisk:91,initialConfidence:95,dast:'succeeded',executed:true,reason:'Credential access and an outbound send attempt from the automatic install entry point were cross-confirmed.',citations:['S-01','S-02','D-03','D-05'],limited:[],complete:['Install and import paths','All observation types collected'],incomplete:[]},
    partial:{label:'suspicious',risk:68,confidence:72,initial:'suspicious',initialRisk:68,initialConfidence:72,dast:'partial',executed:true,reason:'Auth variable access during install was confirmed, but the later runtime behavior and the actual transmitted content were not captured.',citations:['S-02','D-02','D-04'],cause:'The install hook exceeded the 60 second limit, so the later execution stages were stopped.',limited:['DAST partially completed: only install observations captured, runtime entry point and request body not captured'],complete:['Install process events','Environment variable access','DNS query'],incomplete:['Runtime entry point execution','Outbound send body','Full file access trace']},
    ambiguous:{label:'suspicious',risk:57,confidence:69,initial:'suspicious',initialRisk:57,initialConfidence:69,dast:'succeeded',executed:true,reason:'A connection to an undocumented diagnostics address was observed, but it was not confirmed whether sensitive data was sent.',citations:['S-03','D-05'],limited:['The observation profile does not capture request bodies, so the transmitted data cannot be checked'],complete:['Planned install and connection observation profile'],incomplete:[]},
    skipped:{label:'insufficient_evidence',risk:null,confidence:38,initial:'benign',initialRisk:8,initialConfidence:72,dast:'skipped',executed:false,reason:'Static evidence alone cannot confirm the package is benign, so the initial benign verdict was changed to insufficient evidence.',initialReason:'There were no static suspicious signals other than the install entry point, so the initial model classified the package as benign.',citations:['S-01'],initialCitations:['S-01'],rule:'R-COV-02',ruleName:'Minimum evidence coverage requirement',ruleReason:'There is an automatic install entry point but no dynamic observation, so the minimum evidence to support a benign verdict is not met.',cause:'The package was not included in the dynamic analysis sample under the mockup target selection policy.',limited:['DAST not run: skipped by the target selection policy'],complete:[],incomplete:['All dynamic observations']},
    failed:{label:'insufficient_evidence',risk:32,confidence:34,initial:'insufficient_evidence',initialRisk:32,initialConfidence:34,dast:'failed',executed:false,reason:'The install entry point was found, but a sandbox preparation error prevented capturing dynamic evidence.',citations:['S-01'],cause:'IMAGE_UNAVAILABLE · Sandbox image preparation failed. The package code was not executed.',limited:['Ended before DAST ran because sandbox preparation failed'],complete:[],incomplete:['Package install run','All dynamic observations']},
    failed_after:{label:'insufficient_evidence',risk:36,confidence:31,initial:'insufficient_evidence',initialRisk:36,initialConfidence:31,dast:'failed',executed:true,reason:'Process start was observed, but no logs were captured after the sensor error, so there is not enough evidence to judge the behavior.',citations:['S-01','D-01'],cause:'SENSOR_DISCONNECTED · The observation sensor disconnected after the package ran.',limited:['DAST failed after execution: only 1 process event captured before termination was kept'],complete:['1 process start event'],incomplete:['File, environment variable, DNS and network observation','Process exit result']},
    unsupported:{label:'insufficient_evidence',risk:null,confidence:29,initial:'insufficient_evidence',initialRisk:null,initialConfidence:29,dast:'unsupported',executed:false,reason:'The native component is not supported in the current observation environment, so behavior evidence cannot be captured.',citations:['S-01'],cause:'Platform-specific native extensions are not supported in the mock Linux x64 observation profile.',limited:['DAST unsupported: platform-specific binary'],complete:[],incomplete:['Dynamic observation of native code']},
    blocked:{label:'inconclusive',risk:null,confidence:null,initial:'inconclusive',initialRisk:null,initialConfidence:null,dast:'blocked',executed:false,reason:'Execution was blocked because the package did not meet the isolated execution safety requirements. Whether the package is malicious cannot be determined.',citations:['S-01'],cause:'SAFETY_GATE_DENIED · The package requested permissions the sandbox does not allow, so it was blocked before execution. This does not mean distribution of the package was blocked.',limited:['Execution blocked by the safety gate','Risk score and verdict confidence not recorded'],complete:[],incomplete:['Package execution','All dynamic observations']},
    broken:{label:'inconclusive',risk:null,confidence:null,initial:null,initialRisk:null,initialConfidence:null,dast:'skipped',executed:false,reason:'Archive processing failed, so no analysis input was obtained and whether the package is malicious cannot be determined.',initialReason:'The initial LLM verdict was not recorded.',citations:[],rule:'R-ERR-01',ruleName:'Safe handling of analysis errors',ruleReason:'Missing analysis input was recorded as undecidable, not replaced with benign. There is no initial verdict, so a change cannot be compared.',cause:'PREPARE_FAILED · Safe extraction failed, so there is no DAST input.',limited:['File list generation failed because the archive is corrupt','No normalization stage record and no initial LLM verdict'],complete:[],incomplete:['All dynamic observations']},
    clean:{label:'benign',risk:5,confidence:94,initial:'benign',initialRisk:5,initialConfidence:94,dast:'succeeded',executed:true,reason:'There are no static suspicious signals. Dynamic observation found only documented install checks and access to the package\'s own files.',citations:['D-01','D-02','D-03'],limited:[],complete:['Install and default import path','Process, file, environment variable, DNS and network observation'],incomplete:[]}
  };
  const SPECS=[
    ['env-bridge','npm','2.4.1','exfil',0,'pending',2],['build-helper','pypi','1.8.0','installer',0,'in_progress',1],['lumen-config','npm','3.2.0','partial',1,'pending',2],['vector-addon','pypi','0.9.1','blocked',1,'pending',1],['request-kit','npm','1.6.2','ambiguous',2,'pending',2],['stone-parser','pypi','2.0.3','clean',2,'not_required',1],['orbit-cache','npm','4.1.0','skipped',3,'pending',1],['cloud-bridge','pypi','0.6.0','failed',4,'pending',2],['native-mesh','npm','0.4.2','unsupported',5,'pending',1],['archive-reader','pypi','1.0.0','broken',6,'pending',1],['harbor-utils','npm','2.7.0','clean',7,'not_required',1],['river-format','pypi','1.4.0','clean',8,'completed',1],['theme-helper','npm','0.8.0','installer',9,'completed',1],['log-color','npm','1.2.3','clean',10,'not_required',1],['tiny-io','pypi','0.5.0','clean',11,'not_required',1],['delta-client','pypi','1.1.0','partial',12,'in_progress',1],['path-tools','npm','0.9.0','clean',13,'not_required',1],['quartz-kit','pypi','3.0.1','clean',14,'not_required',1],['signal-parser','npm','1.2.1','ambiguous',15,'completed',1],['marble-data','pypi','2.2.0','clean',16,'not_required',1],['scale-core','npm','0.2.0','clean',17,'not_required',1],['packet-forms','pypi','1.3.0','failed_after',18,'pending',1],['cedar-sdk','npm','3.4.0','clean',19,'not_required',1],['canvas-math','pypi','0.7.1','clean',20,'not_required',1],['env-bridge','npm','2.4.1','exfil',1,'completed',1],['lumen-config','npm','3.2.0','skipped',4,'completed',1],['cloud-bridge','pypi','0.6.0','failed',8,'completed',1],['orbit-cache','npm','4.0.0','clean',12,'not_required',1],['env-bridge','npm','2.4.0','clean',24,'not_required',1],['harbor-utils','npm','2.6.0','clean',25,'not_required',1],['delta-client','pypi','1.0.0','clean',26,'not_required',1],['request-kit','npm','1.6.2','partial',5,'completed',1],['stone-parser','pypi','2.0.2','clean',23,'not_required',1],['quartz-kit','pypi','3.0.0','clean',27,'not_required',1],['theme-helper','npm','0.7.0','clean',28,'not_required',1],['log-color','npm','1.2.2','clean',29,'not_required',1]
  ];
  function mockHash(text) { let n=2166136261;for(const c of text)n=Math.imul(n^c.charCodeAt(0),16777619)>>>0;return Array.from({length:8},(_,i)=>{n=Math.imul(n^i,16777619)>>>0;return n.toString(16).padStart(8,'0');}).join(''); }
  function makeReport(spec,i) {
    const [slug,ecosystem,version,scenario,days,review,run]=spec,s=clone(scenarios[scenario]),name=ecosystem==='npm'?'@hyena-demo/'+slug:'hyena-demo-'+slug;
    const createdAt=dayOffset(AS_OF,-days)+'T14:'+String(48-i).padStart(2,'0')+':00+09:00',bits=evidence(ecosystem,scenario),broken=scenario==='broken';
    const initial={label:s.initial,risk:s.initialRisk,confidence:s.initialConfidence,reason:s.initialReason||s.reason,citations:s.initialCitations||s.citations};
    const final={label:s.label,risk:s.risk,confidence:s.confidence,reason:s.reason,citations:s.citations};
    const rules=[{id:s.rule||'R-VAL-01',name:s.ruleName||'Citation integrity and verdict scope check',reason:s.ruleReason||'Confirmed that the cited signals exist in the actual report and match the verdict reason. The initial verdict was kept.',citations:s.citations,result:'applied'}];
    const stages=[
      {key:'collect',outcome:'succeeded',duration:broken?null:1.24,detail:'Recorded mock artifact collection metadata'},
      {key:'integrity',outcome:'succeeded',duration:0.08,detail:'Recorded mock file hash and integrity check results'},
      {key:'prepare',outcome:broken?'failed':'succeeded',duration:broken?0.12:0.34,detail:broken?'ARCHIVE_CORRUPT · File list generation failed':'Safe path check and file list generation completed'},
      {key:'sast',outcome:broken?'failed':'succeeded',duration:broken?0.02:2.71,detail:broken?'INPUT_MISSING · No file list to analyze':`Static detection signals recorded: ${bits.sast.length}`},
      {key:'dast',outcome:s.dast,duration:s.executed?(s.dast==='partial'?60:12.84):(s.dast==='failed'?1.82:null),detail:s.cause||'Isolated observation profile defined in the report completed'},
      ...(!broken?[{key:'normalize',outcome:'succeeded',duration:0.13,detail:'SAST/DAST signal IDs and types normalized'}]:[]),
      {key:'llm',outcome:broken?'skipped':'succeeded',duration:broken?null:4.26,detail:broken?'Initial verdict not made because there was no analysis input':'The local model\'s initial verdict is recorded in the report'},
      {key:'rules',outcome:'succeeded',duration:0.04,detail:rules[0].id+' · '+rules[0].name},
      {key:'report',outcome:'succeeded',duration:0.11,detail:'Analysis report for viewing generated'},
      {key:'review',outcome:review,duration:null,detail:'Review status recorded in the report. A status changed in the detail view is saved only in this browser.'}];
    return {id:'HY-'+String(36-i).padStart(4,'0'),mock:true,name,slug,ecosystem,version,run,filename:slug+'-'+version+(ecosystem==='npm'?'.tgz':'.tar.gz'),sha256:mockHash(ecosystem+':'+name+'@'+version),collectedAt:new Date(Date.parse(createdAt)-240000).toISOString(),analyzedAt:new Date(Date.parse(createdAt)-60000).toISOString(),createdAt,review,initial,final,rules,stages,
      sast:{outcome:broken?'failed':'succeeded',signals:bits.sast,cause:broken?'INPUT_MISSING · The extracted file list could not be obtained.':null},
      dast:{outcome:s.dast,executed:s.executed,signals:bits.dast,cause:s.cause||null,completed:s.complete,incomplete:s.incomplete,eligibility:s.dast==='skipped'?'Not selected':'Selected',profile:'demo-linux-x64 / install and default import'},limitations:s.limited,scopeNote:'The observation scope is the install and default import path in the mock Linux x64 environment. It does not guarantee safety against other platforms, delayed execution or undetected behavior.',model:broken?null:{name:'hyena-local-instruct (virtual)',version:'demo-1.4',prompt:'verdict-ko-v3'},policyVersion:'hyena-policy-2026.09'};
  }
  // Sample reports are complete already, so opening one never waits for a detail request.
  M.REPORTS.splice(0,M.REPORTS.length,...SPECS.map(makeReport).map(r=>({...r,detailLoaded:true})));
  const listeners=[];
  const data={preview:true,load:()=>Promise.resolve(),detail:()=>Promise.resolve(),onChange:fn=>listeners.push(fn)};
  if(typeof module!=='undefined'&&module.exports)module.exports=data;
  root.HyenaData=data;
})(typeof window!=='undefined'?window:globalThis);
