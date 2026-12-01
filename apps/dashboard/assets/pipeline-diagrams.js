(function () {
  'use strict';
  const diagrams = {
    flow: {
      title: $t('From package collection to human review'), height: 404,
      description: $t('Packages go through collection, file preparation, static analysis, dynamic analysis, LLM verdict and verification, and report generation, in that order. Dynamic analysis checks the run conditions and passes states where it could not run on to the verdict. Human review results after report generation are recorded separately.'),
      nodes: [
        ['collect',20,28,$t('Collection'),$t('Collector · fetch the original'),'collection'],
        ['prepare',270,28,$t('File preparation'),$t('Preparer · verify and extract'),'collection?section=prepare'],
        ['sast',520,28,$t('Static analysis'),$t('SAST · code and config'),'static-analysis'],
        ['dast',520,174,$t('Dynamic analysis'),$t('Check run conditions · observations and status'),'dynamic-analysis'],
        ['llm',270,174,$t('Verdict and verification'),$t('Raw verdict → final verdict'),'verdict'],
        ['report',20,174,$t('Report generation'),$t('Reporter · evidence and limits'),'data?section=report'],
        ['dashboard',20,320,$t('Dashboard'),$t('View and compare reports'),'review'],
        ['review',270,320,$t('Human review'),$t('Record decisions and review history'),'review?section=human'],
        ['draft',520,320,$t('Disclosure draft'),$t('External submission is a separate step'),'review?section=disclosure'],
      ],
      edges: [
        ['M220 66H270'],['M470 66H520'],['M620 104V174',$t('Check whether it ran'),626,140],
        ['M520 212H470'],['M270 212H220'],['M120 250V320'],
        ['M220 358H270'],['M470 358H520','',0,0,true],
      ],
    },
    architecture: {
      title: $t('Analysis environment and run environment kept apart'), height: 420,
      description: $t('The general analysis environment handles collection, file preparation, static analysis, verdict requests, and report generation. Packages run only in a dedicated sandbox, which returns observation results only. The model server receives the verdict input. The job queue and review history are stored in the database, and the analysis evidence and verdict in the report.'),
      groups: [[12,12,728,128,$t('Analysis environment · collected packages are never executed')],[12,258,224,146,$t('Run environment')],[258,258,228,146,$t('Model server')],[508,258,232,146,$t('Records and lookup')]],
      nodes: [
        ['queue',28,52,$t('Job queue · Worker'),'FETCH / PREPARE','architecture?section=queue'],
        ['orchestrator',274,52,'Orchestrator',$t('Combines analysis stages'),'architecture?section=modules'],
        ['storage',520,52,$t('File and report storage'),$t('Originals / prepared files / reports'),'data?section=storage'],
        ['sandbox',24,306,$t('DAST sandbox'),$t('Isolated VM · run observation'),'dynamic-analysis?section=boundary'],
        ['model',272,306,'LLM',$t('Signal interpretation · raw verdict'),'verdict?section=input'],
        ['ui',524,306,'Dashboard API',$t('Report lookup · review records'),'architecture?section=dashboard'],
      ],
      edges: [
        ['M228 90H274'],['M474 90H520'],
        ['M314 128V202H124V306',$t('Run request · observation result'),30,193,false,true],
        ['M374 128V306',$t('Verdict request · response'),382,241,false,true],
        ['M620 128V306',$t('Stored reports'),630,209],
      ],
    },
    sast: {
      title: $t('Static analysis processing by ecosystem'), height: 414,
      description: $t('The verified PreparedArtifact is routed to the npm and PyPI analyzers. The npm analyzer traces install hooks and package entry points and checks code patterns and syntax. The PyPI analyzer follows calls and value flow through the build configuration and the Python syntax tree. Results are converted into a common SignalBundle. Neither branch executes the collected package.'),
      nodes: [
        ['input',274,20,'PreparedArtifact',$t('Verified file list'),'data?section=contracts'],
        ['npm',28,160,$t('npm analysis'),$t('Install hooks, entry points, code patterns'),'static-analysis-npm'],
        ['pypi',520,160,$t('PyPI analysis'),$t('Build config, AST, call flow'),'static-analysis-pypi'],
        ['output',274,318,'SignalBundle',$t('Signals, scope, execution status'),'static-analysis?section=signals'],
      ],
      edges: [
        ['M324 96V126H128V160','npm',130,119],['M424 96V126H620V160','PyPI',575,119],
        ['M128 236V280H324V318'],['M620 236V280H424V318'],
      ],
    },
    'sast-npm': {
      title: $t('npm execution paths and pattern checks'), height: 278,
      description: $t('Reads install hooks and package entry points from package.json and follows the links between commands and files to set the scan scope. After checking code patterns, it interprets the install and normal-run context and records each finding as a signal with its file, line, and connecting path. Results are returned in the common SignalBundle format.'),
      nodes: [
        ['manifest',20,28,'package.json',$t('Install hooks · main · bin · exports'),'static-analysis-npm?section=npm'],
        ['paths',270,28,$t('Path tracing'),$t('Check script and file links'),'static-analysis-npm?section=npm'],
        ['patterns',520,28,$t('Pattern checks'),$t('Credentials, network, commands, etc.'),'static-analysis-npm?section=patterns'],
        ['context',520,174,$t('Context interpretation'),$t('Install path vs. normal run'),'static-analysis-npm?section=results'],
        ['signals',270,174,$t('Signal records'),$t('Finding location, line, execution path'),'static-analysis?section=signals'],
        ['bundle',20,174,'SignalBundle',$t('Passes on evidence and scan scope'),'static-analysis?section=handoff'],
      ],
      edges: [['M220 66H270'],['M470 66H520'],['M620 104V174'],['M520 212H470'],['M270 212H220']],
    },
    'sast-pypi': {
      title: $t('PyPI execution context and code flow analysis'), height: 278,
      description: $t('Reads the build configuration and Python source and separates build, module loading, normal run, and development code contexts. From the syntax tree it checks call targets and value passing, and records the connected code flow in the signal. Results are returned in the common SignalBundle format.'),
      nodes: [
        ['files',20,28,$t('Build config, Python source'),$t('Analysis targets in the distribution'),'static-analysis-pypi?section=scope'],
        ['entry',270,28,$t('Context classification'),$t('Build, import, runtime, development'),'static-analysis-pypi?section=pypi'],
        ['syntax',520,28,$t('Syntax structure analysis'),$t('AST · calls and variable references'),'static-analysis-pypi?section=pypi'],
        ['flow',520,174,$t('Call and value flow tracing'),$t('Links value sources to their uses'),'static-analysis-pypi?section=results'],
        ['signals',270,174,$t('Signal records'),$t('Code flow, evidence location'),'static-analysis?section=signals'],
        ['bundle',20,174,'SignalBundle',$t('Passes on evidence and scan scope'),'static-analysis?section=handoff'],
      ],
      edges: [['M220 66H270'],['M470 66H520'],['M620 104V174'],['M520 212H470'],['M270 212H220']],
    },
    dast: {
      title: $t('Dynamic analysis run conditions and result handoff'), height: 468,
      description: $t('Checks the runtime attestation, execution enablement, candidate selection, and safety profile. If the conditions pass, the package runs in the sandbox and the run leaves a status such as succeeded, partial, or failed, plus its observations. If it does not run, a skipped or blocked status and the reason are recorded. Both paths are passed to the verdict and the report.'),
      nodes: [
        ['gate',274,20,$t('Check run conditions'),$t('Attestation, enablement, target, safety conditions'),'dynamic-analysis?section=eligibility'],
        ['run',28,178,$t('Sandbox run'),$t('Install, module, and entry point checks'),'dynamic-analysis?section=observe'],
        ['skip',520,178,$t('Not run'),$t('Skipped / blocked / reason recorded'),'dynamic-analysis?section=states'],
        ['result',28,350,$t('Observations, execution status'),$t('Succeeded / partial / failed, etc.'),'dynamic-analysis?section=coverage'],
        ['handoff',520,350,'LLM and Reporter',$t('Passes evidence and limits on together'),'verdict'],
      ],
      edges: [
        ['M324 96V130H128V178',$t('Conditions met'),46,125],
        ['M424 96V130H620V178',$t('Conditions not met'),529,125,true],
        ['M128 254V350'],['M620 254V350'],['M228 388H520',$t('Observations and limits'),302,378],
      ],
    },
    'dast-npm': {
      title: $t('npm install and follow-up run checks'), height: 278,
      description: $t('Observes install hooks while the npm package is installed. After installation it checks module loading, public functions, and the CLI. Raw records are organized into per-area JSON and probe results and converted into common signals.'),
      nodes: [
        [$t('install'),20,28,$t('npm install'),$t('Lifecycle scripts'),'dynamic-analysis-npm?section=install'],
        ['module',270,28,$t('Module loading'),$t('Entry point and extra module checks'),'dynamic-analysis-npm?section=probe-1'],
        ['probe',520,28,$t('Function and CLI checks'),$t('export calls · bin runs'),'dynamic-analysis-npm?section=probe-2'],
        ['logs',520,174,$t('Run records'),$t('Node instrumentation, system, network'),'dynamic-analysis-npm?section=results'],
        ['details',270,174,$t('Per-area results'),'signals/ · require-probe.json','dynamic-analysis-npm?section=results'],
        ['bundle',20,174,'SignalBundle',$t('Passes on evidence and execution status'),'dynamic-analysis?section=coverage'],
      ],
      edges: [['M220 66H270'],['M470 66H520'],['M620 104V174'],['M520 212H470'],['M270 212H220']],
    },
    'dast-pypi': {
      title: $t('PyPI build, install, and run stages'), height: 278,
      description: $t('Checks the format and metadata of the distribution file, then builds and installs it. Import candidates and extra modules, functions, and console scripts are checked. Stage results and observations are organized into report.json and converted into common signals.'),
      nodes: [
        ['artifact',20,28,$t('Check distribution file'),$t('sdist / wheel · Python environment'),'dynamic-analysis-pypi?section=flow'],
        [$t('install'),270,28,$t('Build and install'),$t('Built wheel or distribution file'),'dynamic-analysis-pypi?section=install'],
        ['import',520,28,$t('Module import'),$t('Import candidates, extra modules'),'dynamic-analysis-pypi?section=probe-1'],
        ['probe',520,174,$t('Function and CLI checks'),$t('Call candidates · console --help'),'dynamic-analysis-pypi?section=probe-2'],
        ['report',270,174,'report.json',$t('signals · analysis · stage records'),'dynamic-analysis-pypi?section=results'],
        ['bundle',20,174,'SignalBundle',$t('Passes on evidence and execution status'),'dynamic-analysis?section=coverage'],
      ],
      edges: [['M220 66H270'],['M470 66H520'],['M620 104V174'],['M520 212H470'],['M270 212H220']],
    },
    verdict: {
      title: $t('How the model verdict, verification rules, and review results relate'), height: 412,
      description: $t('Package metadata and SAST and DAST results are assembled into the model input. Verification rules are applied to the model\'s initial verdict to produce the final verdict, and both verdicts and the rule application records are kept in the report. Human review is recorded separately based on the report and does not overwrite the automatic verdict.'),
      nodes: [
        ['input',20,28,$t('Verdict input'),$t('Metadata + SAST + DAST'),'verdict?section=input'],
        ['raw',270,28,$t('Initial verdict'),$t('LLM · reason and citations'),'verdict?section=raw-final'],
        ['verify',520,28,$t('Verification rules'),$t('Checks evidence, context, observation scope'),'verdict?section=policy'],
        ['final',520,176,$t('Final verdict'),$t('Keep or adjust'),'verdict?section=labels'],
        ['report',270,176,'AnalysisReport',$t('Both verdicts + rule application records'),'data?section=report'],
        ['human',270,324,$t('Human review'),$t('Results and history stored in the DB'),'review?section=human'],
      ],
      edges: [
        ['M220 66H270'],['M470 66H520'],['M620 104V176'],['M520 214H470'],
        ['M370 104V176',$t('Initial verdict preserved'),378,146,true],['M370 252V324',$t('Review'),379,294,true],
      ],
    },
    'verdict-stages': {
      title: $t('Internal structure of the verdict stage'), height: 436,
      description: $t('Builds the verdict input, sends it to the model, and applies the verification rules in order to the initial verdict it returns. If no malicious confirmation rule matches, the downgrade and benign confirmation rules are checked, and verdicts that remain suspicious go through the risk consistency rules. The final verdict and the rule application records are stored together in the report.'),
      groups: [[12,140,728,150,$t('Verification rules · deterministic rules')]],
      nodes: [
        ['input',20,28,$t('Build verdict input'),$t('LlmInput · display-only fields excluded'),'verdict?section=input'],
        [$t('request'),270,28,$t('Model request'),$t('Retry · citation repair · evidence request'),'verdict?section=failure'],
        ['raw',520,28,$t('Initial verdict'),$t('Label · risk · citations'),'verdict?section=raw-final'],
        ['malicious',520,176,$t('Malicious confirmation rules'),$t('22 rules · complete chains only'),'verdict?section=rules'],
        ['downgrade',270,176,$t('Downgrade / confirm benign'),$t('6 conditions · first match'),'verdict?section=rules'],
        ['risk',20,176,$t('Risk consistency'),$t('2 rules · verdicts that stayed suspicious'),'verdict?section=rules'],
        ['final',20,324,$t('Final verdict'),$t('Keep or adjust'),'verdict?section=labels'],
        ['records',270,324,$t('Rule application records'),$t('Rule · version · labels before and after'),'verdict?section=raw-final'],
        ['report',520,324,'AnalysisReport',$t('Both verdicts + application records'),'data?section=report'],
      ],
      edges: [
        ['M220 66H270'],['M470 66H520'],['M620 104V176'],
        ['M520 214H470'],['M270 214H220'],
        ['M120 252V324'],['M220 362H270','',0,0,true],['M470 362H520'],
      ],
    },
    evidence: {
      title: $t('References from a verdict to its original evidence'), height: 292,
      description: $t('A verdict in the report points to individual signals through evidence_signal_ids. A signal leads to the Evidence file, line, and excerpt and to the display-only code context. signal_type is the kind of rule, and signal_id is the unique identifier of a signal generated in that analysis.'),
      nodes: [
        ['verdict',20,30,$t('Verdict'),'evidence_signal_ids','data?section=identity'],
        ['signal',270,30,'SignalEnvelope','signal_id · signal_type','data?section=contracts'],
        ['evidence',520,30,'Evidence',$t('File · line · excerpt'),'static-analysis?section=signals'],
        ['context',520,194,$t('Display-only code context'),$t('Detected code, rule snapshot'),'static-analysis?section=snapshots'],
      ],
      edges: [['M220 68H270'],['M470 68H520'],['M620 106V194',$t('View detailed evidence'),628,157,true]],
    },
  };
  // All labels and destinations below are authored locally, never report-supplied HTML.
  // Wrap node text inside the 200px box (English is longer than the Korean it replaced).
  function wrapText(s, max) {
    const lines = [];
    let cur = '';
    String(s).split(' ').forEach(w => {
      if (cur && (cur + ' ' + w).length > max) { lines.push(cur); cur = w; } else { cur = cur ? cur + ' ' + w : w; }
    });
    if (cur) lines.push(cur);
    return lines;
  }
  function nodeText(x, y, title, sub) {
    const t = wrapText(title, 21), s = wrapText(sub, 33);
    const tl = t.length, sl = s.length;
    const ty = tl > 1 ? 22 : sl > 1 ? 26 : 30;
    const sy = tl > 1 ? (sl > 1 ? 52 : 62) : sl > 1 ? 46 : 54;
    const tsp = (lines, cls, y0, step) => `<text x="${x+14}" y="${y+y0}" class="${cls}">${lines.map((l, i) => `<tspan x="${x+14}" dy="${i ? step : 0}">${l}</tspan>`).join('')}</text>`;
    return tsp(t, 'diagram-node-title', ty, 16) + tsp(s, 'diagram-node-sub', sy, 13);
  }
  function render(id) {
    const d = diagrams[id];
    if (!d) return '';
    return $tf('<figure class="wiki-diagram" aria-labelledby="diagram-{0}-caption"><figcaption id="diagram-{1}-caption"><span>Diagram</span><strong>{2}</strong></figcaption><div class="wiki-diagram-scroll" role="region" aria-label="{3} diagram, scrolls horizontally on narrow screens" tabindex="0"><svg viewBox="0 0 752 {4}" role="group" aria-labelledby="diagram-{5}-title diagram-{6}-description"><title id="diagram-{7}-title">{8}</title><desc id="diagram-{9}-description">{10}</desc><defs><marker id="arrow-{11}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10Z"/></marker></defs>{12}{13}{14}</svg></div><div class="diagram-legend"><span><i></i>Processing and data flow</span><span><i class="is-conditional"></i>Conditional path or separate record</span><span>Select an item to go to its description</span></div><details class="diagram-description"><summary>Diagram description</summary><p>{15}</p></details></figure>', id, id, d.title, d.title, d.height, id, id, id, d.title, id, d.description, id, (d.groups || []).map(([x,y,w,h,title]) => `<g class="diagram-boundary"><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/><text x="${x+12}" y="${y+23}">${title}</text></g>`).join(''), d.edges.map(([path,label,x,y,dashed,both]) => `<g class="diagram-edge ${dashed ? 'is-conditional' : ''}"><path d="${path}" marker-end="url(#arrow-${id})" ${both ? `marker-start="url(#arrow-${id})"` : ''}/>${label ? `<text x="${x}" y="${y}">${label}</text>` : ''}</g>`).join(''), d.nodes.map(([key,x,y,title,sub,page]) => `<a class="diagram-node" href="#/pipeline/${page}" aria-label="${title}: ${sub}. Go to related description"><rect x="${x}" y="${y}" width="200" height="76" rx="8"/>${nodeText(x, y, title, sub)}<title>${title} · ${sub}</title></a>`).join(''), d.description);
  }
  window.HyenaDiagrams = {render};
})();
