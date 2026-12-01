/* The report API behind the v7 screens.
 *
 * Screens read bounded /api/dashboard queries. Aggregates, filtering, sorting and
 * history identity are computed by the server. Only the active page and its selected
 * detail are retained. The full AnalysisReport is fetched from /api/reports/{id}.
 *
 * What a summary row does not carry stays unknown -- null, never a guessed value --
 * so the screens show "No information" instead of an empty list that looks like "nothing
 * found". Scores arrive on the contract's 0..1 scale and are shown on 0..100.
 */
(function (root) {
  'use strict';
  const M = root.HyenaModel;
  const listeners = [];
  const pending = new Map();
  const displayRequests = new Map();
  let activeDetail = null, detailController = null;

  const pct = x => (typeof x === 'number' && Number.isFinite(x) ? Math.round(x * 10000) / 100 : null);
  const text = x => (typeof x === 'string' && x.trim() ? x : null);
  const notify = () => listeners.forEach(fn => { try { fn(); } catch (err) { console.error(err); } });

  // DAST reason codes (hyena_contracts FailureReasonCode) and the free-text errors older
  // reports carry instead, in the words the screens use. An error none of these match is
  // shown as recorded.
  const DAST_REASONS = {
    no_entry_point: $t('No entry point to load'),
    declared_entry_missing: $t('The entry point file named in package.json is missing'),
    install_timeout: $t('Install did not finish within the time limit'),
    runtime_timeout: $t('Run did not finish within the time limit'),
    build_dependency_missing: $t('A dependency needed for the build is missing'),
    package_metadata_invalid: $t('Package metadata is invalid'),
    import_name_unresolved: $t('Could not find the module name to import'),
    sandbox_start_failed: $t('Could not start the analysis environment'),
    observability_failed: $t('Some observation tools did not work'),
    resource_limit_exceeded: $t('Hit a resource limit of the analysis environment'),
    dependency_unavailable: $t('Could not fetch dependencies'),
    unsupported_package_layout: $t('Unsupported package layout'),
    install_failed: $t('Install did not finish'),
    probe_result_missing: $t('The load probe ran but no result was recorded'),
    package_code_failed: $t('Package code stopped with an error during the run'),
    runner_failed: $t('The analysis runner exited abnormally'),
    execution_disabled: $t('Dynamic analysis was turned off'),
    not_eligible: $t('Not selected for dynamic analysis'),
    safety_gate_failed: $t('Not run because safety conditions could not be verified'),
    adapter_failed: $t('The analysis adapter returned an error'),
  };
  const DAST_REASON_DETAILS = {
    sast_not_successful: $t('Static analysis incomplete'),
    no_eligible_static_evidence: $t('No static evidence that calls for dynamic analysis'),
    prepared_artifact_not_successful: $t('Package preparation failed'),
    runtime_attestation_invalid: $t('No analysis environment attestation'),
  };
  const reasonSentence = (code, details) => {
    const shown = (details || []).filter(Boolean).map(x => DAST_REASON_DETAILS[x] || x);
    return DAST_REASONS[code] + (shown.length ? ` (${shown.join(', ')})` : '');
  };
  const DAST_ERRORS = [
    [/^DAST eligibility skipped: ?(.*)$/, m => reasonSentence('not_eligible', m[1].split(','))],
    [/^DAST execution was not enabled/, () => DAST_REASONS.execution_disabled],
    [/^safety_gate_failed:(.*)$/, m => reasonSentence('safety_gate_failed', m[1].split(','))],
    [/^npm_driver_failed/, () => DAST_REASONS.runner_failed],
    [/^npm_lifecycle_did_not_return$/, () => DAST_REASONS.install_timeout],
    [/^npm_install_failed_or_unverified$/, () => $t('Could not confirm that the install succeeded')],
    [/^npm_require_probe_failed_or_missing$/, () => $t('The load probe failed or has no result record')],
    [/^npm_require_probe_no_entry_point$/, () => DAST_REASONS.no_entry_point],
    [/^npm_require_probe_target_count_invalid$/, () => $t('The load probe result has an invalid format')],
    [/^npm_require_probe_target_failed$/, () => $t('An error occurred while loading the package')],
    [/^npm_bin_probe_missing$/, () => $t('No command-line entry point probe result')],
    [/^npm_bin_probe_failed$/, () => $t('Running the command-line entry point failed')],
    [/^execution did not fully complete/, () => $t('The run did not complete')],
    [/^no stage produced usable evidence$/, () => $t('No stage left usable observations')],
    [/^pypi_telemetry_incomplete/, () => $t('Some observations, such as packet capture, did not complete')],
    [/^dependencies_not_installed: ?front_unavailable$/, () => $t('The dependency relay front did not start, so the package was installed without dependencies')],
    [/^dependencies_not_installed: ?(.+)$/, m => $tf('Dependency install failed, so only the package was installed ({0})', m[1])],
    [/^registry_requests_not_served: ?(\d+)$/, m => $tf('The dependency relay could not serve {0} requests', m[1])],
  ];
  // The code wins when there is one; otherwise each "; "-joined part of the error is read
  // on its own. Text with no known part comes back unchanged.
  function dastCause(error, code, details) {
    if (typeof code === 'string' && Object.hasOwn(DAST_REASONS, code)) return reasonSentence(code, details);
    if (!text(error)) return null;
    let matched = false;
    const read = part => {
      for (const [re, say] of DAST_ERRORS) {
        const m = part.match(re);
        if (m) { matched = true; return say(m); }
      }
      return null;
    };
    // A multi-platform PyPI run prefixes each part with its platform ("linux: ...").
    const parts = error.split('; ').map(part => {
      const platform = part.match(/^([\w-]+): (.+)$/);
      return read(part) ?? (platform && read(platform[2]) !== null ? `${platform[1]}: ${read(platform[2])}` : part);
    });
    return matched ? parts.join(' · ') : error;
  }

  function limitationsFrom(limitations, errors) {
    return [...limitations.map(x => typeof x === 'string' ? dastCause(x) || x : x), ...Object.entries(errors).map(([stage, err]) => $tf('{0} error: {1}', stage, (stage === 'dast' ? dastCause(err) : err) || $t('See the detailed report')))];
  }

  // Must match the summary's dast_profile: the screens compare the two.
  function producerLabel(producer) {
    if (!producer || !producer.name || !producer.version) return null;
    const label = `${producer.name} ${producer.version}`;
    return producer.config_hash ? `${label} · ${String(producer.config_hash).slice(0, 12)}` : label;
  }

  // Whether the package's code ran. Failed is left unknown: a DAST stage can fail
  // before or after the sandbox started, and the outcome alone does not say which.
  function executed(outcome) {
    if (outcome === 'succeeded' || outcome === 'partial') return true;
    if (['skipped', 'blocked', 'rejected', 'unsupported'].includes(outcome)) return false;
    return null;
  }

  function fromSummary(row) {
    return {
      id: row.report_id,
      reviewsFromServer: true,
      name: row.name,
      ecosystem: row.ecosystem,
      version: row.version ?? null,
      run: row.run ?? null,
      recency: row.recency ?? null,
      latestReportId: row.latest_report_id ?? null,
      artifactVariants: row.artifact_variants ?? null,
      filename: row.filename ?? null,
      sha256: row.sha256 ?? null,
      collectedAt: row.collected_at ?? null,
      publishedAt: row.published_at ?? null,
      analyzedAt: row.created_at,
      createdAt: row.created_at,
      review: row.review_status ?? null,
      reviewOutcome: row.review_outcome ?? null,
      initial: { label: row.raw_label ?? null, risk: pct(row.raw_risk_score), confidence: pct(row.raw_confidence), reason: null, citations: null },
      // A one-line reason; the full rationale arrives with the detail.
      final: { label: row.final_label ?? null, risk: pct(row.risk_score), confidence: pct(row.confidence), reason: text(row.final_reason), citations: null },
      evidenceBasis: row.evidence_basis ?? null,
      reviewPriority: row.review_priority ?? null,
      reviewScore: row.review_score ?? null,
      queueSampled: row.queue_sampled === true,
      rules: null,
      stages: null,
      sast: { outcome: row.sast_outcome ?? null, signals: null, findingCount: row.sast_finding_count ?? null, cause: null },
      dast: { outcome: row.dast_outcome ?? null, executed: executed(row.dast_outcome), signals: null, findingCount: row.dast_finding_count ?? null, cause: dastCause(row.dast_error, row.dast_reason_code), causeRecorded: text(row.dast_error), completed: null, incomplete: null, eligibility: null, profile: text(row.dast_profile) },
      // Same list the detail builds, so the count does not move when a report is opened.
      // Only the DAST error is in the summary; another stage's text waits for the detail.
      limitations: Array.isArray(row.limitations)
        ? limitationsFrom(row.limitations, Object.fromEntries((row.error_stages || []).map(stage => [stage, stage === 'dast' ? text(row.dast_error) : null])))
        : null,
      limitationsKnown: Array.isArray(row.limitations),
      scopeNote: null,
      model: null,
      policyVersion: null,
      detailLoaded: false,
    };
  }

  // The screens group signals by these kinds. The analyzers name signals their own way
  // (`install-lifecycle-trigger`, `dast.npm.process.execve`), so this is a keyword map.
  const KINDS = [
    [$t('install'), /install|lifecycle|setup\.py|preinstall|postinstall/],
    ['transfer', /exfil|upload|transfer|post-data/],
    ['data', /token|credential|secret|password|\.npmrc|pypirc|env-harvest/],
    ['process', /process|execve|spawn|shell|exec/],
    ['env', /\benv\b|environ|env\./],
    ['file', /file|\bfs\b|write|read|path/],
    ['dns', /dns/],
    ['network', /network|connect|http|sinkhole|url|socket/],
    ['binary', /binary|native|\.so\b|\.node\b|wasm/],
    ['trigger', /import|require|entry|trigger/],
  ];
  function kind(signalType) {
    const t = String(signalType || '').toLowerCase();
    const hit = KINDS.find(([, pattern]) => pattern.test(t));
    return hit ? hit[0] : null;
  }

  const SUMMARY_TITLES = { 'sast-summary': $t('Static analysis summary (score and grade totals)'), 'dast-summary': $t('Dynamic analysis summary (execution and observation totals)') };

  const validContext = c => c && typeof c.location === "string" && typeof c.excerpt === "string" && Number.isInteger(c.line_start) && c.line_start > 0 && Number.isInteger(c.match_start) && Number.isInteger(c.match_end);

  // SAST stores each distinct excerpt once on its `sast-summary` signal (`code_contexts`, each
  // with an `id`); a signal names them in `context_highlights` with its own match lines and
  // highlight offsets. Older reports carry `code_contexts` on every signal.
  function contextsOf(payload, shared) {
    if (Array.isArray(payload.code_contexts)) return payload.code_contexts.filter(validContext);
    if (!Array.isArray(payload.context_highlights) || !shared) return [];
    return payload.context_highlights
      .map(h => (h && shared.has(h.id) ? { ...shared.get(h.id), match_start: h.match_start, match_end: h.match_end, highlight_start: h.highlight_start, highlight_end: h.highlight_end } : null))
      .filter(validContext);
  }

  function sharedContexts(signals) {
    const summary = signals.find(s => s?.signal_type === 'sast-summary');
    const list = summary?.payload?.code_contexts;
    if (!Array.isArray(list)) return null;
    return new Map(list.filter(c => c && typeof c.id === 'string').map(c => [c.id, c]));
  }

  function signalFrom(s, source, shared) {
    const payload = s.payload && typeof s.payload === 'object' ? s.payload : {};
    const evidence = Array.isArray(s.evidence) ? s.evidence : [];
    const first = evidence[0] || {};
    const summary = SUMMARY_TITLES[s.signal_type];
    const ruleId = text(payload.flag_id) || text(payload.rule_id) || s.signal_type;
    const observation = source === 'dast' && !summary ? window.HyenaDast?.describe(s) : null;
    return {
      id: s.signal_id,
      detailsLoaded: !s.display_details,
      title: summary || observation?.title || window.HyenaPresentation.signalTitle(ruleId,payload),
      summary: Boolean(summary),
      type: observation?.category || kind(s.signal_type),
      rawType: s.signal_type,
      ruleId,
      observation,
      observationRaw: source === 'dast' && !summary ? s : null,
      contexts: summary ? [] : contextsOf(payload, shared),
      contextUnavailable: Array.isArray(payload.code_context_unavailable) ? payload.code_context_unavailable.filter(c => c && typeof c.location === 'string' && Number.isInteger(c.match_start) && typeof c.reason === 'string') : [],
      severity: s.severity,
      confidence: pct(s.confidence),
      file: text(first.location),
      line: first.line_start ?? null,
      excerpt: text(first.excerpt),
      reason: (summary && (text(payload.reason) || text(payload.description)
        || (payload.sast_score != null ? $tf('Static analysis score {0}', payload.sast_score) : null)
        || (text(payload.verdict_hint) ? $tf('Verdict hint {0}', payload.verdict_hint) : null)))
        || observation?.summary || window.HyenaPresentation.signalDescription(ruleId,payload),
      suspicious: source === 'dast' ? (typeof payload.severity_policy?.review_required === 'boolean' ? payload.severity_policy.review_required : null) : !summary && s.severity !== 'info',
      // Nearby code selected by lexical heuristics (hyena_sast.guards). It may be
      // an allow-list check or an ordinary fallback; mitigation is not established.
      guard: text(payload.guard_context),
      // Bundler markers and long lines suggest bundled/minified code.
      // These heuristics do not establish the origin of individual code fragments.
      bundle: payload.bundle && typeof payload.bundle === 'object'
        ? { bundler: text(payload.bundle.bundler), minified: payload.bundle.minified === true }
        : null,
      buildOutput: payload.build_output === true,
      evidences: evidence.map(e => ({ location: text(e.location), lineStart: e.line_start ?? null, lineEnd: e.line_end ?? null, excerpt: text(e.excerpt) })),
    };
  }

  // Every signal, the bundle's summary included: verdicts cite the summary too, and a
  // citation that points at nothing on screen reads as a broken report.
  const findings = (bundle, source) => {
    if (!Array.isArray(bundle?.signals)) return null;
    const shared = sharedContexts(bundle.signals);
    return bundle.signals.map(s => signalFrom(s, source, shared));
  };

  function verdictFrom(v) {
    if (!v) return null;
    return { label: v.label ?? null, risk: pct(v.risk_score), confidence: pct(v.confidence), reason: text(v.rationale), citations: Array.isArray(v.evidence_signal_ids) ? v.evidence_signal_ids : null };
  }

  function ruleFrom(record) {
    const state = record.applied === false ? (text(record.failure_reason) ? 'failed' : 'not_applied') : 'applied';
    return {
      id: record.rule_id,
      name: record.rule_id,
      version: record.rule_version,
      reason: text(record.reason),
      before: record.before_label,
      after: record.after_label,
      applied: record.applied,
      failureReason: text(record.failure_reason),
      citations: Array.isArray(record.evidence_signal_ids) ? record.evidence_signal_ids : [],
      result: state,
    };
  }

  function stagesFrom(report) {
    const t = report.stage_timings_seconds || {};
    const seconds = key => (typeof t[key] === 'number' ? Math.round(t[key] * 100) / 100 : null);
    const sast = report.sast_signals || {}, dast = report.dast_signals || {};
    const count = b => Number.isInteger(b.finding_count)?b.finding_count:(Array.isArray(b.signals) ? b.signals.filter(s => !/-summary$/.test(s.signal_type)).length : 0);
    const integrity = report.artifact?.artifact_reference?.integrity_status;
    const stages = [
      { key: 'collect', outcome: report.artifact ? 'succeeded' : null, duration: null, detail: text(report.artifact?.filename) },
      { key: 'integrity', outcome: integrity === 'verified' ? 'succeeded' : integrity ? 'failed' : null, duration: null, detail: integrity ? $tf('Integrity {0}', integrity) : null },
      { key: 'prepare', outcome: 'prepare' in t ? 'succeeded' : null, duration: seconds('prepare'), detail: text(report.errors?.prepare) },
      { key: 'sast', outcome: sast.outcome ?? null, duration: seconds('sast'), detail: text(sast.error) || $tf('Static analysis signals: {0}', count(sast)) },
      { key: 'dast', outcome: dast.outcome ?? null, duration: seconds('dast'), detail: text(dast.error) || $tf('Dynamic analysis signals: {0}', count(dast)) },
      { key: 'llm', outcome: text(report.errors?.llm) ? 'failed' : 'llm' in t ? 'succeeded' : null, duration: seconds('llm'), detail: text(report.errors?.llm) || text(report.raw_llm_verdict?.model_name) },
      { key: 'rules', outcome: 'adjudication' in t ? 'succeeded' : null, duration: seconds('adjudication'), detail: $tf('Verification rule records: {0}', (report.adjudication_records || []).length) },
      { key: 'report', outcome: 'reporter' in t ? 'succeeded' : null, duration: seconds('reporter'), detail: null },
      { key: 'review', outcome: report.human_review_status ?? null, duration: null, detail: report.human_review_outcome ? $tf('Review outcome {0}', report.human_review_outcome) : null },
    ];
    return stages;
  }

  function fromReport(report) {
    const artifact = report.artifact || {}, pkg = artifact.package || {};
    const dast = report.dast_signals || {}, sast = report.sast_signals || {};
    const attempts = Array.isArray(dast.execution?.stages) ? dast.execution.stages : null;
    const dastSummary = (dast.signals || []).find(s => s.signal_type === 'dast-summary')?.payload || null;
    const cached = M.REPORTS.find(r => r.id === report.report_id);
    const limitations = limitationsFrom(Array.isArray(report.limitations) ? report.limitations : [], report.errors || {});
    const model = report.final_verdict?.model_name
      ? { name: report.final_verdict.model_name, version: report.final_verdict.model_revision ?? null, prompt: report.prompt_version ?? report.final_verdict.prompt_version ?? null }
      : null;
    return {
      id: report.report_id,
      name: pkg.name,
      ecosystem: pkg.ecosystem,
      version: pkg.version ?? null,
      run: null,
      filename: artifact.filename ?? null,
      sha256: artifact.sha256 ?? null,
      collectedAt: artifact.collected_at ?? null,
      collectorPriority: {
        score: artifact.metadata_risk_score ?? null,
        reasons: Array.isArray(artifact.priority_reasons) ? artifact.priority_reasons : null,
        details: artifact.metadata?.collector_priority_details?.schema_version === 1
          && artifact.metadata.collector_priority_details.package_name === pkg.name
          && artifact.metadata.collector_priority_details.package_version === pkg.version
          ? artifact.metadata.collector_priority_details : null,
      },
      publishedAt: artifact.published_at ?? null,
      synthetic: artifact.metadata?.dashboard_sample === true,
      registryAvailable: artifact.metadata?.registry_available,
      packageContext: artifact.metadata?.package_context ?? null,
      analyzedAt: report.created_at,
      createdAt: report.created_at,
      review: report.human_review_status ?? null,
      reviewOutcome: report.human_review_outcome ?? null,
      initial: verdictFrom(report.raw_llm_verdict),
      final: verdictFrom(report.final_verdict),
      evidenceBasis: report.evidence_basis ?? null,
      rules: (report.adjudication_records || []).map(ruleFrom),
      stages: stagesFrom(report),
      sast: { outcome: sast.outcome ?? null, signals: findings(sast, 'sast'), cause: text(sast.error),
        producer: sast.producer ? { name: text(sast.producer.name), version: text(sast.producer.version) } : null },
      dast: {
        outcome: dast.outcome ?? null,
        executed: dast.execution && typeof dast.execution.install_succeeded === 'boolean' ? true : executed(dast.outcome),
        signals: findings(dast, 'dast'),
        execution: dast.execution || null,
        summary: dastSummary,
        context: cached?.dast?.context || null,
        cause: dastCause(dast.error, dast.reason_code, dast.reason_details),
        causeRecorded: text(dast.error),
        reasonCode: text(dast.reason_code),
        completed: attempts ? attempts.filter(a => a.status === 'succeeded').map(a => a.name) : null,
        incomplete: attempts ? attempts.filter(a => a.status !== 'succeeded').map(a => `${a.name} (${a.status})`) : null,
        eligibility: dast.outcome === 'skipped' ? $t('Not selected') : $t('Selected'),
        profile: producerLabel(dast.producer),
      },
      limitations,
      limitationsKnown: Array.isArray(report.limitations),
      scopeNote: null,
      model,
      policyVersion: report.policy_version ?? null,
      detailLoaded: true,
    };
  }

  // Server busy (503 + Retry-After): timer refreshes stay quiet until this time. REVIEW_RELOAD_MS caps how often timer ticks re-read /review.
  let busyUntil = 0, reviewsAt = 0, reviewsFor = '';
  const REVIEW_RELOAD_MS = 5 * 60 * 1000;
  async function getJson(url, signal, attempt=0) {
    const response = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' }, signal });
    if(response.status===503&&response.headers?.get('X-Hyena-Preparing')==='1'&&attempt<30){
      await new Promise((resolve,reject)=>{
        const aborted=()=>{clearTimeout(timer);reject(new DOMException('Request cancelled','AbortError'));};
        const timer=setTimeout(()=>{signal?.removeEventListener('abort',aborted);resolve();},1000);
        if(signal?.aborted)aborted();else signal?.addEventListener('abort',aborted,{once:true});
      });
      return getJson(url,signal,attempt+1);
    }
    if (response.status === 503) {
      const wait = Number(response.headers.get('Retry-After'));
      busyUntil = Date.now() + (Number.isFinite(wait) && wait > 0 ? Math.min(wait, 300) : 30) * 1000;
    }
    if (!response.ok) { const err = new Error(`${url} → HTTP ${response.status}`); if (response.status === 503) err.busy = true; if(response.status===413)err.tooLarge=true; throw err; }
    markIndexState(response);
    return response.json();
  }

  // While the server rebuilds its index it answers from the previous row version and says
  // so with X-Hyena-Index: rebuilding (dashboard-api _StaleIndexHeader). Counts can then
  // differ slightly from the rebuilt index, so the page says it is catching up.
  function markIndexState(response) {
    const rebuilding = response.headers?.get?.('X-Hyena-Index') === 'rebuilding';
    const note = root.document?.getElementById?.('index-status');
    if (note) note.hidden = !rebuilding;
  }

  // Reviews recorded in the dashboard's database (admin.js) take the place of the
  // status a report file was written with. Without administrator login this is a no-op.
  const overlay = entry => (root.HyenaAdmin ? root.HyenaAdmin.overlay(entry) : entry);

  function replace(entry) {
    overlay(entry);
    const index = M.REPORTS.findIndex(r => r.id === entry.id);
    if (index >= 0) {
      for (const key of ['run','recency','latestReportId','artifactVariants','review','reviewOutcome','reviewsFromServer','reviewPriority','reviewScore','queueSampled']) entry[key] = M.REPORTS[index][key];
      M.REPORTS[index] = entry;
    } else {
      M.REPORTS.push(entry);

    }
  }

  let current = null, currentKey = '', activeRoute = null, queryRequest = null, queryGeneration = 0;
  let authLoaded = false, authRequest = null, selectedRequest = null, reviewGeneration = 0;
  const reviewRequests = new Map();
  const queryKeys = ['period','eco','from','to','date_basis','q','group','sort','review','verdict','basis','concern','missing_risk','risk_min','limited','sast','dast','changed','package','page','queue'];
  function queryFor(route) {
    const params = Object.fromEntries(queryKeys.filter(k=>route.params[k]).map(k=>[k,route.params[k]]));
    if (route.page === 'review') {
      params.group = 'reports';
      params.analysis_verdict = route.params.verdict === 'suspicious' ? $t('suspicious') : 'malicious';
      params.queue = route.params.queue === 'low' ? 'low' : 'main';
      delete params.verdict;
    }
    if (route.page === 'report') params.page = route.params.related_page || '1';
    if (route.page === 'overview' || route.page === 'report') {
      for (const key of queryKeys) if (!['period','eco','from','to','date_basis','page'].includes(key)) delete params[key];
    }
    if (route.page === 'overview') { params.period = 'all'; params.eco = 'all'; params.insights = 'registrations'; delete params.from; delete params.to; }
    const path = route.page === 'report' ? 'reports/'+encodeURIComponent(route.id)+'/context'
      : route.page === 'overview' ? 'overview' : params.group === 'packages' ? 'packages' : 'reports';
    return 'api/dashboard/'+path+'?'+new URLSearchParams(params);
  }
  const keyFor = route => queryFor(route);
  const viewCache=new Map(),VIEW_CACHE_BYTES=2*1024*1024,VIEW_CACHE_AGE=15000;
  let viewCacheBytes=0;
  function remember(key,data){
    if(!data||data.error)return;
    const bytes=JSON.stringify(data).length*2;
    if(bytes>VIEW_CACHE_BYTES)return;
    if(viewCache.has(key)){viewCacheBytes-=viewCache.get(key).bytes;viewCache.delete(key);}
    const publishedAt=Date.parse(data.snapshot_at||'');
    const age=Number.isFinite(publishedAt)?Math.max(0,Date.now()-publishedAt):Number.isFinite(data.snapshot_age_seconds)?Math.max(0,data.snapshot_age_seconds)*1000:0;
    viewCache.set(key,{data:{...data},bytes,at:Date.now()-Math.min(86400000,age)});viewCacheBytes+=bytes;
    while(viewCache.size>6||viewCacheBytes>VIEW_CACHE_BYTES){const oldest=viewCache.keys().next().value;viewCacheBytes-=viewCache.get(oldest).bytes;viewCache.delete(oldest);}
  }
  const summaryRows = data => [...(data?.items||[]), ...(data?.groups||[]).flatMap(g=>g.latest),
    ...(data?.report?[data.report]:[]), ...(data?.latest?[data.latest]:[]), ...(data?.other_malicious||[])];
  function adopt(data,key,raw=summaryRows(data)){
    const loaded=new Map(M.REPORTS.filter(r=>r.detailLoaded||r.summaryLoaded||r.partsLoaded?.priority).map(r=>[r.id,r]));
    const entries=new Map();
    for(const row of raw){
      const item=fromSummary(row),full=loaded.get(item.id);
      if(full)Object.assign(item,full,{review:row.review_status,reviewOutcome:row.review_outcome,run:row.run,recency:row.recency,latestReportId:row.latest_report_id,artifactVariants:row.artifact_variants});
      entries.set(item.id,item);
    }
    M.REPORTS.splice(0,M.REPORTS.length,...entries.values());
    current={...data};currentKey=key;
  }
  try{
    const seed=JSON.parse(root.document?.getElementById('hyena-bootstrap')?.textContent||'null');
    if(seed?.overview)remember(keyFor({page:'overview',params:{period:'all',eco:'all',date_basis:'created'}}),seed.overview);
    for(const group of ['reports','packages'])if(seed?.[group])remember(keyFor({page:'reports',params:{period:'30',eco:'all',group,sort:'newest'}}),seed[group]);
  }catch{}
  const selectedKeyFor = route => route?.page === 'review' && !root.HyenaAdmin?.visitor && route.params.selected
    ? keyFor(route)+'#'+route.params.selected : '';
  function cancelQuery() {
    queryGeneration += 1;
    queryRequest?.controller.abort();
    queryRequest = null;
  }
  function selectRoute(route) {
    activeRoute = route;
    for(const [key,request] of displayRequests){
      const reportSelected=route.page==='report'&&route.id===request.id;
      const reviewPrioritySelected=key==='priority:'+request.id&&route.page==='review'&&route.params.selected===request.id&&route.params.tab==='metadata'&&!root.HyenaAdmin?.visitor;
      if(!reportSelected&&!reviewPrioritySelected){request.controller.abort();displayRequests.delete(key);pending.delete(key);}
    }
    if (queryRequest && queryRequest.key !== keyFor(route)) cancelQuery();
    if (selectedRequest && selectedRequest.key !== selectedKeyFor(route)) {
      selectedRequest.controller.abort(); selectedRequest = null;
      if (current) delete current.selectionError;
    }
  }
  const isCurrentQuery = request => queryRequest === request && request.generation === queryGeneration
    && !request.controller.signal.aborted && activeRoute && keyFor(activeRoute) === request.key;

  function ensureSelected(route) {
    const key = selectedKeyFor(route), id = route.params.selected;
    if (!key || current?.error) return true;
    // Retain the visible list plus at most one selected summary from another page.
    const visible = new Set(summaryRows(current).map(row=>row.report_id));
    for (let i=M.REPORTS.length-1;i>=0;i--) if (!visible.has(M.REPORTS[i].id) && M.REPORTS[i].id !== id) M.REPORTS.splice(i,1);
    if (M.REPORTS.some(r=>r.id===id)) return true;
    if (selectedRequest?.key === key) return Boolean(selectedRequest.error);
    const request = {key, row:null, error:null, controller:new AbortController()};
    selectedRequest = request;
    const active = () => selectedRequest === request && !request.controller.signal.aborted
      && selectedKeyFor(activeRoute) === key && currentKey === keyFor(activeRoute);
    getJson('api/dashboard/reports/'+encodeURIComponent(id)+'/context',request.controller.signal)
      .then(data=>{
        if (!active()) return;
        if (!data.report) throw new Error($t('The selected report was not found'));
        request.row = data.report;
        if (!M.REPORTS.some(r=>r.id===id)) M.REPORTS.push(fromSummary(data.report));
      })
      .catch(err=>{if(active()){request.error=String(err.message||err);current={...current,selectionError:request.error};}})
      .finally(()=>{if(active())notify();});
    return false;
  }

  function loadReportReviews(route, timer) {
    if (route.page !== 'report' || !root.HyenaAdmin?.enabled || !root.HyenaAdmin.loadReviews) return;
    const id = route.id;
    if (timer && reviewsFor === id && Date.now() - reviewsAt < REVIEW_RELOAD_MS) return;
    current.reviewLoading = true;
    if (reviewRequests.has(id)) return;
    const generation = reviewGeneration;
    const active = () => generation === reviewGeneration && reviewRequests.get(id) === request;
    const visible = () => root.HyenaAdmin?.enabled && activeRoute?.page === 'report'
      && activeRoute.id === id && currentKey === keyFor(activeRoute);
    const request = Promise.resolve().then(()=>active()?root.HyenaAdmin.loadReviews(id,{strict:true}):undefined)
      .then(()=>{if(active()){reviewsFor=id;reviewsAt=Date.now();if(visible())delete current.reviewError;}})
      .catch(err=>{if(active()&&visible())current={...current,reviewError:String(err.message||err)};})
      .finally(()=>{if(active()){reviewRequests.delete(id);if(visible()){current.reviewLoading=false;notify();}}});
    reviewRequests.set(id,request);
  }

  function load(route = activeRoute, {timer = false} = {}) {
    if (!route || (timer && Date.now() < busyUntil)) return Promise.resolve();
    selectRoute(route);
    const key = keyFor(route);
    // A timer or another render joins the current request; it never restarts it.
    if (queryRequest?.key === key) return queryRequest.promise;
    cancelQuery();
    const request = {key, generation:queryGeneration, controller:new AbortController(), promise:null};
    queryRequest = request;
    request.promise = (async()=>{
      try {
        if (!authLoaded) {
          if (!authRequest) authRequest = Promise.resolve(root.HyenaAdmin?.load({compact:true})).catch(()=>{}).finally(()=>{
            authRequest=null;authLoaded=true;
            if(current&&activeRoute){loadReportReviews(activeRoute,false);notify();}
          });
          if(route.page==='review')await authRequest;
        }
        if (!isCurrentQuery(request)) return;
        const data = route.page === 'review' && root.HyenaAdmin?.visitor
          ? {items:[],total:0,scope:{required:0}}
          : await getJson(key, request.controller.signal);
        if (!isCurrentQuery(request)) return;
        const raw = summaryRows(data);
        if (selectedRequest?.row && selectedRequest.key === selectedKeyFor(activeRoute)
          && !raw.some(r=>r.report_id===selectedRequest.row.report_id)) raw.push(selectedRequest.row);
        remember(key,data);adopt(data,key,raw);
        if (selectedRequest?.error) {selectedRequest=null;}
        loadReportReviews(activeRoute, timer);
      } catch (err) {
        if (!isCurrentQuery(request)) return;
        if (timer && err.busy) return;
        if(currentKey===key&&current&&!current.error)current={...current,refreshError:true};
        else {current = {error: String(err.message || err)}; currentKey = key;}
        throw err;
      } finally {
        if (isCurrentQuery(request)) {queryRequest=null;notify();}
      }
    })();
    return request.promise;
  }
  function ensure(route) {
    selectRoute(route);
    const key = keyFor(route);
    if (currentKey === key) return ensureSelected(route);
    const cached=viewCache.get(key);
    if(cached&&route.page!=='review'){
      viewCache.delete(key);viewCache.set(key,cached);
      adopt(cached.data,key);
      if(Date.now()-cached.at>VIEW_CACHE_AGE&&queryRequest?.key!==key)load(route).catch(()=>{});
      return ensureSelected(route);
    }
    if(route.page==='report'){
      const row=summaryRows(current).find(r=>r.report_id===route.id);
      if(row){
        adopt({report:row,items:[row],scope:current.scope,contextLoading:true},key);
        if(queryRequest?.key!==key)load(route).catch(()=>{});
        return true;
      }
    }
    if (queryRequest?.key !== key) load(route).catch(()=>{});
    return false;
  }
  function refresh(opts) { return load(activeRoute, opts); }

  function overview(id,retry=false){
    const row=M.REPORTS.find(r=>r.id===id),key='overview:'+id;
    if(!row||row.detailLoaded||(row.summaryLoaded&&!retry)||pending.has(key))return;
    const task=getJson('api/reports/'+encodeURIComponent(id)+'/overview')
      .then(report=>{
        const current=M.REPORTS.find(r=>r.id===id);
        if(!current||current.detailLoaded||current.partsLoaded&&Object.entries(current.partsLoaded).some(([key,loaded])=>key!=='priority'&&loaded))return;
        const item=fromReport(report);item.detailLoaded=false;item.summaryLoaded=true;
        if(current.partsLoaded?.priority){item.collectorPriority=current.collectorPriority;item.partsLoaded={priority:true};}
        for(const bundle of ['sast','dast']){item[bundle].signals=null;item[bundle].findingCount=current[bundle].findingCount;}
        replace(item);
      })
      .catch(err=>{
        const current=M.REPORTS.find(r=>r.id===id);
        if(current&&!current.detailLoaded){current.summaryLoaded=true;current.overviewError=true;current.detailTooLarge=Boolean(err.tooLarge);}
      })
      .finally(()=>{pending.delete(key);notify();});
    pending.set(key,task);return task;
  }

  function priority(id,retry=false){
    const row=M.REPORTS.find(r=>r.id===id),key='priority:'+id;
    if(!row||(row.detailLoaded&&!row.detailError)||(row.partsLoaded?.priority||row.partErrors?.priority)&&!retry)return;
    if(pending.has(key))return pending.get(key);
    const controller=new AbortController(),signal=controller.signal;
    displayRequests.set(key,{id,controller});
    const task=getJson('api/reports/'+encodeURIComponent(id)+'/view/priority',signal)
      .then(report=>{
        if(signal.aborted)return;
        const current=M.REPORTS.find(r=>r.id===id);if(!current||(current.detailLoaded&&!current.detailError))return;
        const pkg=report.artifact?.package;
        if(!pkg||pkg.name!==current.name||pkg.version!==current.version||pkg.ecosystem!==current.ecosystem)throw Error('priority identity mismatch');
        current.collectorPriority=fromReport(report).collectorPriority;
        current.partsLoaded={...current.partsLoaded,priority:true};
        current.partErrors={...current.partErrors};delete current.partErrors.priority;
      })
      .catch(()=>{if(signal.aborted)return;const current=M.REPORTS.find(r=>r.id===id);if(current)current.partErrors={...current.partErrors,priority:true};})
      .finally(()=>{if(displayRequests.get(key)?.controller===controller){displayRequests.delete(key);pending.delete(key);}notify();});
    pending.set(key,task);return task;
  }

  function part(id,section,retry=false){
    if(section==='priority')return priority(id,retry);
    const current=M.REPORTS.find(r=>r.id===id),key='part:'+id+':'+section;
    if(!current||current.detailLoaded||(current.partsLoaded?.[section]||current.partErrors?.[section])&&!retry||pending.has(key))return;
    const summaries=summaryRows(window.HyenaData.current);
    M.REPORTS.forEach((row,index)=>{if(row.id!==id&&(row.partsLoaded||row.detailLoaded)){const summary=summaries.find(value=>value.report_id===row.id);if(summary)M.REPORTS[index]=fromSummary(summary);}});
    const controller=new AbortController(),signal=controller.signal;
    displayRequests.set(key,{id,controller});
    const task=getJson('api/reports/'+encodeURIComponent(id)+'/view/'+encodeURIComponent(section),signal)
      .then(report=>{
        if(signal.aborted)return;
        const previous=M.REPORTS.find(r=>r.id===id);if(!previous||previous.detailLoaded)return;
        const item=fromReport(report),same=!previous.displayVersion||previous.displayVersion===report.display_version;
        const loaded=section==='decision'?['sast','dast']:[section];
        for(const kind of ['sast','dast']){
          item[kind].findingCount=report[kind+'_signals']?.finding_count??previous[kind].findingCount;
          if(!loaded.includes(kind)){
            if(same)item[kind]={...item[kind],...previous[kind]};
            else item[kind].signals=null;
          }else if(same&&Array.isArray(item[kind].signals)){
            const details=new Map((previous[kind].signals||[]).filter(s=>s.detailsLoaded).map(s=>[s.id,s]));
            item[kind].signals=item[kind].signals.map(s=>details.get(s.id)||s);
          }
        }
        if(!['decision','metadata','dast'].includes(section)&&same)item.rules=previous.rules;
        item.detailLoaded=false;item.summaryLoaded=true;item.displayVersion=report.display_version;
        item.partsLoaded={...(same?previous.partsLoaded:{}),[section]:true};
        if(section==='decision')Object.assign(item.partsLoaded,{sast:true,dast:true,metadata:true});
        item.partErrors={...(same?previous.partErrors:{})};delete item.partErrors[section];item.partTooLarge={...(same?previous.partTooLarge:{})};delete item.partTooLarge[section];
        replace(item);
      })
      .catch(err=>{if(signal.aborted)return;const row=M.REPORTS.find(r=>r.id===id);if(row){row.partErrors={...row.partErrors,[section]:true};if(err.tooLarge)row.partTooLarge={...row.partTooLarge,[section]:true};}})
      .finally(()=>{if(displayRequests.get(key)?.controller===controller){displayRequests.delete(key);pending.delete(key);}notify();});
    pending.set(key,task);return task;
  }

  function signalDetail(id,signalId,retry=false){
    const row=M.REPORTS.find(r=>r.id===id),key='signal:'+id+':'+signalId;
    const kind=['sast','dast'].find(k=>(row?.[k]?.signals||[]).some(s=>s.id===signalId));
    const selected=kind&&row[kind].signals.find(s=>s.id===signalId);
    if(!selected||selected.detailsLoaded||selected.detailsError&&!retry||pending.has(key))return;
    const version=row.displayVersion;
    const controller=new AbortController(),signal=controller.signal;
    displayRequests.set(key,{id,controller});
    const task=getJson('api/reports/'+encodeURIComponent(id)+'/signals/'+encodeURIComponent(signalId),signal)
      .then(raw=>{
        if(signal.aborted)return;
        const current=M.REPORTS.find(r=>r.id===id);if(!current||current.displayVersion!==version)return;
        if(raw.display_version&&version&&raw.display_version!==version){current.partsLoaded={};current.displayVersion=null;part(id,kind,true);return;}
        const index=current[kind].signals.findIndex(s=>s.id===signalId);
        if(index>=0)current[kind].signals[index]=signalFrom(raw,kind);
      })
      .catch(()=>{if(signal.aborted)return;const current=M.REPORTS.find(r=>r.id===id)?.[kind]?.signals?.find(s=>s.id===signalId);if(current)current.detailsError=true;})
      .finally(()=>{if(displayRequests.get(key)?.controller===controller){displayRequests.delete(key);pending.delete(key);}notify();});
    pending.set(key,task);return task;
  }

  function detail(id) {
    if(activeDetail!==id){detailController?.abort();activeDetail=id;}
    // Full reports can be tens of megabytes. Keep only the selected detail in memory.
    const summaries=[...(current?.items||[]),...(current?.groups||[]).flatMap(g=>g.latest),
      ...(current?.report?[current.report]:[]),...(current?.latest?[current.latest]:[]),...(current?.other_malicious||[])];
    M.REPORTS.forEach((r,i)=>{if(r.id!==id&&r.detailLoaded){const row=summaries.find(x=>x.report_id===r.id);if(row)M.REPORTS[i]=fromSummary(row);}});
    if (pending.has(id)) return pending.get(id);
    detailController=new AbortController();
    const signal=detailController.signal;
    const task = getJson('api/reports/' + encodeURIComponent(id),signal)
      .then(report => { if(!signal.aborted&&activeDetail===id&&M.REPORTS.some(r=>r.id===id))replace(fromReport(report)); })
      .catch(err => {
        if(signal.aborted)return;
        // Mark it loaded so the page shows what the summary knows instead of spinning.
        const r = M.REPORTS.find(x => x.id === id);
        if (r) {
          r.detailLoaded = true;
          r.detailTooLarge = Boolean(err.tooLarge);
          r.detailError = $t('Could not load the detailed report');
          r.limitations = [$tf('Could not load the detailed report: {0}', String(err && err.message || err))];
        }
      })
      .finally(() => { pending.delete(id); notify(); });
    pending.set(id, task);
    return task;
  }

  function refreshOverlay() {
    // Auth changes must not reuse a response requested by the previous session.
    cancelQuery();
    viewCache.clear();viewCacheBytes=0;
    reviewGeneration += 1; reviewRequests.clear(); reviewsFor=''; reviewsAt=0;
    selectedRequest?.controller.abort(); selectedRequest=null;
    M.REPORTS.forEach(overlay);
    notify();
    refresh().catch(()=>{});
  }

  function context(id, retry=false) {
    const report=M.REPORTS.find(r=>r.id===id), key='context:'+id;
    if(!report || pending.has(key) || (report.packageContext && !retry))return;
    report.packageContext={status:'loading'};
    const request=getJson('api/reports/'+encodeURIComponent(id)+'/package-context')
      .catch(()=>({status:'unavailable'}))
      .then(data=>{const current=M.REPORTS.find(r=>r.id===id);if(current)current.packageContext=data;})
      .finally(()=>{pending.delete(key);notify();});
    pending.set(key,request);
    return request;
  }
  const ruleSource=(id,signalId)=>getJson('api/reports/'+encodeURIComponent(id)+'/sast-rules/'+encodeURIComponent(signalId));

  function dastContext(id, retry=false) {
    const report=M.REPORTS.find(r=>r.id===id), key='dast-context:'+id;
    if(!report || pending.has(key) || (report.dast.context && !retry))return;
    report.dast.context={status:'loading',source:null,snapshot:null};
    const request=getJson('api/reports/'+encodeURIComponent(id)+'/dast-context')
      .catch(()=>({status:'unavailable',source:'unavailable',snapshot:null,reason:'fetch_failed'}))
      .then(data=>{const current=M.REPORTS.find(r=>r.id===id);if(current)current.dast.context=data;})
      .finally(()=>{pending.delete(key);notify();});
    pending.set(key,request);
    return request;
  }

  const api = { load, ensure, refresh, get current() { return current; }, overview, part, signalDetail, detail, context, ruleSource, dastContext, refreshOverlay, onChange: fn => listeners.push(fn), fromSummary, fromReport };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.HyenaData = api;
})(typeof window !== 'undefined' ? window : globalThis);
