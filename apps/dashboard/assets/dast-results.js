/* Read-only presentation of recorded DAST results. Never infer a missing measurement. */
(function(root){
  'use strict';
  const object=x=>x&&typeof x==='object'&&!Array.isArray(x)?x:{};
  const list=x=>Array.isArray(x)?x:[];
  const text=x=>typeof x==='string'&&x.length?x:null;
  const number=x=>typeof x==='number'&&Number.isFinite(x)&&x>=0?x:null;
  const boolean=x=>typeof x==='boolean'?x:null;
  const first=(...xs)=>xs.find(x=>x!==null&&x!==undefined)??null;
  const display=x=>x===null||x===undefined||x===''?$t('No information'):Array.isArray(x)?x.map(display).join(', '):typeof x==='object'?$t('No information'):String(x);
  const row=(...cells)=>({cells:cells.map(display)});
  const lookup=(labels,x,fallback)=>typeof x==='string'&&Object.hasOwn(labels,x)?labels[x]:text(x)||fallback;
  const outcome=x=>lookup({returned:$t('Returned'),exception:$t('Exception raised'),rejected:$t('Async errors'),timeout:$t('timed out'),skipped_budget:$t('Skipped (limit reached)'),succeeded:$t('Done'),completed:$t('Done'),failed:$t('Failed'),skipped:$t('Skipped'),partial:$t('Partial')},x,$t('Result not recorded'));
  const phase=x=>lookup({install:$t('install'),build:$t('Build'),dependency_install:$t('Dependency install'),require_probe:$t('Entry point probe'),module_sweep:$t('Module load test'),import_sweep:$t('Module load test'),call_sweep:$t('Function call test'),bin_probe:$t('Command-line entry point probe'),import:$t('Module import'),execute:$t('Execute')},x,$t('Stage not recorded'));
  const result=x=>boolean(x.succeeded)===true?$t('success'):boolean(x.succeeded)===false?$t('Failed'):$t('Result not recorded');
  const target=x=>{const v=object(x);return typeof x==='string'?x:first(v.path,v.pathname,v.exe,v.filename,v.module,v.specifier,v.key);};
  const array=x=>Array.isArray(x)?x:null;
  // Who ran a record and in which stage, as the npm extractor stamps them. PyPI records carry no owner yet.
  const owners={package:$t('Package'),dependency:$t('Dependency'),installer:$t('install tool'),harness:$t('Analysis tool'),runtime:$t('Run environment'),unknown:$t('Not confirmed')};
  const triggers={lifecycle:$t('Install script'),require_probe:$t('Load test'),function_call_probe:$t('Function call test'),bin_probe:$t('CLI test')};
  const ownerLabel=x=>typeof x==='string'&&Object.hasOwn(owners,x)?owners[x]:text(x);
  const stageLabel=x=>typeof x.trigger==='string'&&Object.hasOwn(triggers,x.trigger)?triggers[x.trigger]:text(x.stage)?phase(x.stage):null;
  const stageRank=x=>{const keys=Object.keys(triggers),i=keys.indexOf(x.trigger);return i<0?keys.length:i;};
  // The sandbox's own work: the harness, npm or pip installing, and Node itself.
  const plumbingOwner=x=>['harness','installer','runtime'].includes(x);
  // The sandbox's own network: loopback, and the per-run gateway's DNS resolver (53) and dependency relay (8443).
  const loopback=ip=>typeof ip==='string'&&(/^127\./.test(ip)||ip==='::1'||ip==='localhost');
  const sandboxService=(ip,port)=>loopback(ip)||typeof ip==='string'&&/^10\.8[67]\./.test(ip)&&[53,8443].includes(Number(port));
  // Files npm or pip wrote while installing, the package staged for them, and the harness's own scratch files.
  const installPath=x=>typeof x==='string'&&(/^\/app\/(node_modules|\.hyena-local)(\/|$)/.test(x)||/^\/app\/package(-lock)?\.json$/.test(x)||/\/site-packages\//.test(x)||/\/\.dast-/.test(x)||/^\/home\/dev\/\.(npm|cache)\//.test(x));
  function coverage(execution,summary,code,record){
    const e=object(execution),s=object(summary),p=object(s.require_probe),counts=object(s.counts),fallback=object(e.call_coverage);
    const rec=object(record),rawNative=object(rec.data),native={...object(rawNative.require_probe),...rawNative},nativeCalls=object(native.call_coverage),sweep=object(native.import_sweep);
    const complete=rec.status==='available'&&!list(rec.truncated_paths).length;
    const nativeCallRows=array(native.called_functions);
    const completeCalls=complete&&nativeCallRows&&nativeCallRows.every(x=>text(object(x).outcome));
    const callCount=kind=>completeCalls?nativeCallRows.filter(x=>x.outcome===kind).length:null;
    // A present, complete histogram omits zero categories. Missing histograms are unknown.
    const histogram=(bucket,key)=>first(number(object(bucket)[key]),complete&&bucket&&typeof bucket==='object'&&!Array.isArray(bucket)&&!Object.hasOwn(bucket,key)?0:null);
    const nativeMetrics={
      modules_loaded:first(number(native.module_sweep_loaded),number(sweep.loaded)),
      modules_enumerated:first(number(native.module_sweep_enumerated),complete&&array(native.import_sweep_modules)?native.import_sweep_modules.length:null),
      call_candidates:first(number(nativeCalls.total),completeCalls?nativeCallRows.length:null),calls_completed:first(histogram(nativeCalls.outcomes,'returned'),callCount('returned')),
      calls_exception:first(histogram(nativeCalls.outcomes,'exception'),callCount('exception')),calls_type_error:first(histogram(nativeCalls.error_types,'TypeError'),completeCalls?nativeCallRows.filter(x=>x.error_type==='TypeError').length:null),
      calls_rejected:first(histogram(nativeCalls.outcomes,'rejected'),callCount('rejected')),calls_timeout:first(histogram(nativeCalls.outcomes,'timeout'),callCount('timeout'))
    };
    const measured=key=>first(number(counts[key]),number(fallback[key]),number(nativeCalls[key]),nativeMetrics[key]);
    const moduleList=first(array(s.module_sweep),array(p.module_sweep),array(native.module_sweep),array(native.import_sweep));
    const calls=first(array(s.called_functions),array(p.called_functions),array(native.called_functions));
    const attempts=first(array(s.entry_point_attempts),array(p.attempts),array(native.attempts),array(native.entry_point_attempts));
    const probes=first(array(p.probed),array(code.require_probe),array(native.probed));
    const candidates=first(array(native.import_sweep_modules),array(native.import_candidates));
    const moduleRows=(moduleList||probes||candidates||[]).map(raw=>{const x=object(raw);return row(first(text(raw),x.module,x.name),x.skipped?$t('Skipped'):boolean(x.ok)===true||boolean(x.required)===true?$t('Loaded'):boolean(x.ok)===false||boolean(x.required)===false?$t('Not loaded'):$t('Result not recorded'),first(x.loader,x.entry_point_kind),first(x.error,x.skipped));});
    const callRows=list(calls).map(object).map(x=>{const path=text(x.path),module=text(x.module),name=path&&module&&path.startsWith(module+'.')?path.slice(module.length+1):first(x.path,x.module);return row(name,x.module,outcome(x.outcome),x.error_type,x.error);});
    const notes=[];
    if(first(boolean(s.module_sweep_budget_exhausted),boolean(p.module_sweep_budget_exhausted),boolean(native.module_sweep_budget_exhausted))===true)notes.push($t('The module sweep did not finish because the execution limit was reached'));
    if(rec.status==='partial'||list(rec.truncated_paths).length)notes.push($t('Only part of the execution detail was stored'));
    if(boolean(first(s.observability_ok,e.observability_ok))===false)notes.push($t('Some observation records could not be obtained'));
    const packet=object(s.packet_observation);
    if(packet.status==='partial')notes.push($t('Only some packets were observed'));
    else if(Object.keys(packet).length&&packet.status!=='complete')notes.push($t('Check the packet capture status'));
    return {
      install:first(boolean(s.install_succeeded),boolean(e.install_succeeded),boolean(native.install_succeeded)),
      import:first(boolean(s.require_or_import_succeeded),boolean(e.import_or_require_succeeded),boolean(native.require_or_import_succeeded),boolean(native.import_or_require_succeeded)),
      entry:{path:first(text(s.entry_point),text(p.entry_point),text(e.entry_point_path),text(native.entry_point),text(native.entry_point_path),text(native.import_module)),kind:first(text(s.entry_point_kind),text(p.entry_point_kind),text(e.entry_point_kind),text(native.entry_point_kind)),fallback:first(boolean(s.fallback_used),boolean(p.fallback_used),boolean(e.fallback_used),boolean(native.fallback_used)),rationale:first(text(e.entry_point_rationale),text(native.entry_point_rationale)),loaded:first(array(s.fallback_loaded),array(p.fallback_loaded),array(e.fallback_loaded),array(native.fallback_loaded))},
      modules:{loaded:measured('modules_loaded'),total:measured('modules_enumerated')},
      calls:{total:measured('call_candidates'),returned:first(number(counts.exported_functions_called),measured('calls_completed')),exceptions:measured('calls_exception'),typeErrors:measured('calls_type_error'),rejected:measured('calls_rejected'),timeouts:measured('calls_timeout')},
      moduleColumns:[$t('Module'),$t('Result'),$t('Load method'),$t('Error or skip reason')],moduleRows,
      callColumns:[$t('Function'),$t('Module'),$t('Result'),$t('Error type'),$t('Error details')],callRows,
      attemptColumns:[$t('Entry point type'),$t('Declared path'),$t('Checked path'),$t('Result'),$t('Error')],attemptRows:list(attempts).map(object).map(x=>row(x.kind,x.declared,x.path,boolean(x.ok)===true?$t('Loaded'):boolean(x.ok)===false?$t('Not loaded'):$t('Result not recorded'),x.error)),
      stageColumns:[$t('Stage'),$t('Result'),$t('Start'),$t('End'),$t('Exit code'),$t('Reason')],stageRows:list(first(array(e.stages),array(s.stages),array(native.stages))).map(object).map(x=>row(phase(first(x.name,x.stage)),outcome(x.status),x.started_at,first(x.ended_at,x.finished_at),x.exit_code,first(text(x.detail),text(x.reason_code),text(x.error),text(x.stderr)))),
      notes,packet:Object.keys(packet).length?packet:null
    };
  }
  const titles={process:$t('Process'),filesystem:$t('File changes'),network:$t('Network'),network_records:$t('Network by record'),env:$t('environment variable'),code:$t('Code execution and modules'),timing:$t('Run time and resources'),evasion:$t('Environment checks and waits'),reputation:$t('Package reference info'),correlations:$t('Links between actions')};
  function section(id,record){
    const rec=object(record),d=object(rec.data),rows=[];
    let columns=[],note=null,known=false,foldLabel=null;
    const add=(key,fn)=>{if(Array.isArray(d[key])){known=true;d[key].forEach(x=>rows.push(fn(object(x),x)));}};
    const metric=(label,value)=>{if(value!==null&&value!==undefined){known=true;rows.push(row(label,value));}};
    if(id==='process'){
      columns=['PID',$t('Parent PID'),$t('Executable'),$t('Arguments'),$t('Actor'),$t('Stage')];
      const executable=x=>first(text(x.pathname),text(x.exe),text(x.process_name),text(x.comm));
      const argumentsFor=x=>{const args=first(x.argv,x.args);return Array.isArray(args)?args.map(a=>typeof a==='string'?(/\s|^$/.test(a)?JSON.stringify(a):a):display(a)).join(' '):display(args);};
      if(Array.isArray(d.process_tree)&&d.process_tree.length){
        known=true;
        const commands=list(d.commands).map(object),tree=d.process_tree.map(object),pids=new Set(tree.map(x=>x.pid).filter(x=>x!==null&&x!==undefined));
        tree.forEach(x=>{
          const matches=x.pid===null||x.pid===undefined?[]:commands.filter(c=>c.pid===x.pid);
          const paths=matches.map(executable).filter(x=>x!==null),treePath=executable(x);
          if(treePath!==null&&!paths.includes(treePath))paths.push(treePath);
          const by=matches.find(c=>text(c.owner))||matches[0]||x;
          rows.push({...row(x.pid,first(x.ppid,...matches.map(c=>c.ppid)),[...new Set(paths)].join('\n'),matches.length?matches.map(argumentsFor).join('\n'):null,ownerLabel(by.owner),stageLabel(by)),plumbing:plumbingOwner(by.owner)});
        });
        commands.filter(c=>Object.keys(c).length&&!pids.has(c.pid)).forEach(c=>rows.push({...row(c.pid,c.ppid,executable(c),argumentsFor(c),ownerLabel(c.owner),stageLabel(c)),plumbing:plumbingOwner(c.owner)}));
      }else add('commands',x=>({...row(x.pid,x.ppid,executable(x),argumentsFor(x),ownerLabel(x.owner),stageLabel(x)),plumbing:plumbingOwner(x.owner)}));
      if(Array.isArray(d.process_tree)&&!d.process_tree.length&&!Array.isArray(d.commands))known=true;
      note=$t('These are execution request records. They do not mean the program exited normally');
      foldLabel=$t('Execution of analysis and install tools');
    }else if(id==='filesystem'){
      columns=[$t('Type'),$t('Path'),$t('Permission or result'),$t('Stage')];
      const paths=new Map();
      const collect=(key,label,extra=false)=>{
        if(!Array.isArray(d[key]))return;
        known=true;
        d[key].forEach(raw=>{
          const x=object(raw),path=target(raw),identity=text(path)||Symbol();
          if(!paths.has(identity))paths.set(identity,{path,kinds:new Set(),notable:new Set(),details:new Set(),stages:new Set()});
          const item=paths.get(identity);
          (extra?item.notable:item.kinds).add(label);
          if(x.mode!==null&&x.mode!==undefined)item.details.add($t('Mode ')+display(x.mode));
          if(key==='chmod_results')item.details.add($t('Permission change ')+result(x));
          if(text(x.type))item.details.add(lookup({'file.read':$t('File read'),'file.write':$t('File write')},x.type,x.type));
          if(text(x.stage))item.stages.add(phase(x.stage));
          if(text(x.note))item.details.add(x.note);
        });
      };
      for(const [key,label] of [['changed_paths',$t('Changes')],['created',$t('Created')],['modified',$t('Changed')],['deleted',$t('Deleted')],['chmod_attempts',$t('Permission change request')],['chmod_results',$t('Permission change result')]])collect(key,label);
      for(const [key,label] of [['outside_package_dir',$t('Outside the package path')],['sensitive_path_hits',$t('Sensitive paths')],['sensitive_path_access',$t('Sensitive path access')],['autostart_writes',$t('Autostart paths')],['autorun_location_write',$t('Write to auto-run path')],['exec_drop_chmod',$t('Created files and execute permission changes')]])collect(key,label,true);
      // What the package did outside its own install comes first; what npm or pip unpacked is folded.
      const items=[...paths.values()];
      items.sort((a,b)=>(b.notable.size>0)-(a.notable.size>0));
      items.forEach(x=>rows.push({...row([...x.notable,...x.kinds].join('\n')||$t('Additional path records'),x.path,[...x.details].join('\n'),[...x.stages].join('\n')),plumbing:!x.notable.size&&installPath(x.path)}));
      foldLabel=$t('Files created by install');
      if(Array.isArray(d.changed_paths))note=$t('Changed paths alone cannot tell creation from modification or who made the change');
    }else if(id==='network'){
      // One row per destination: what was looked up, connected to, and sent there.
      columns=[$t('Destination'),$t('Sender'),$t('Stage'),$t('request'),$t('Record')];
      const names=new Map();
      list(d.dns_queries).map(object).forEach(x=>{if(x.kind==='reply'&&text(x.address)&&text(x.domain))names.set(x.address,x.domain);});
      for(const key of ['sni_records','sni_mismatches'])list(d[key]).map(object).forEach(x=>{const dst=text(first(x.dst,x.Dst)),sni=text(first(x.sni,x.SNI));if(dst&&sni&&!names.has(dst))names.set(dst,sni);});
      const groups=new Map();
      const put=(name,port,x,kind,{sandbox=false,request=null,captured=false,extra=null}={})=>{
        if(!text(name))return;
        const key=name.toLowerCase();
        if(!groups.has(key))groups.set(key,{name,ports:new Set(),owners:new Set(),stages:new Set(),rank:Infinity,time:null,requests:new Set(),kinds:new Map(),extra:new Set(),sandbox:true,captured:false});
        const g=groups.get(key);
        if(port!==null&&port!==undefined&&port!=='')g.ports.add(String(port));
        const by=ownerLabel(x.owner),stage=stageLabel(x),time=text(first(x.time,x.timestamp));
        if(by)g.owners.add(by);
        if(stage)g.stages.add(stage);
        g.rank=Math.min(g.rank,stageRank(x));
        if(time&&(!g.time||time<g.time))g.time=time;
        if(request)g.requests.add(request);
        if(extra)g.extra.add(extra);
        g.kinds.set(kind,(g.kinds.get(kind)||0)+1);
        g.sandbox=g.sandbox&&sandbox;
        g.captured=g.captured||captured;
      };
      const each=(key,fn)=>{if(Array.isArray(d[key])){known=true;d[key].forEach(x=>fn(object(x)));}};
      each('dns_queries',x=>put(x.domain,null,x,x.kind==='reply'?$t('DNS reply'):$t('DNS query'),{sandbox:loopback(x.domain)}));
      each('raw_connect_targets',x=>put(names.get(x.ip)||x.ip,x.port,x,$t('Connection attempt'),{sandbox:sandboxService(x.ip,x.port)}));
      each('ip_hardcode_bypass_attempts',x=>put(names.get(x.ip)||x.ip,x.port,x,$t('Connected by IP without DNS'),{sandbox:sandboxService(x.ip,x.port)}));
      each('sinkholed_requests',x=>put(first(text(x.host),text(x.sni)),null,x,$t('Collected requests'),{request:[x.method,x.path].filter(Boolean).join(' ')||null,captured:true}));
      for(const [key,label] of [['sni_records',$t('TLS server name')],['sni_mismatches',$t('TLS server name and DNS address mismatch')]])each(key,x=>{const dst=first(x.dst,x.Dst),port=first(x.dst_port,x.DstPort);put(first(text(x.sni),text(x.SNI),names.get(dst),dst),port,x,label,{sandbox:sandboxService(dst,port)});});
      each('destinations',x=>put(names.get(x.dst)||x.dst,x.dst_port,x,$t('Packet traffic'),{sandbox:sandboxService(x.dst,x.dst_port)}));
      each('connection_failures',x=>put(names.get(x.ip)||x.ip,x.port,x,$t('Connection error'),{sandbox:sandboxService(x.ip,x.port)}));
      each('local_listeners',x=>put(x.ip,x.port,x,$t('Local listening socket')));
      each('domain_entropy',x=>put(x.domain,null,x,$t('Domain entropy'),{extra:number(x.entropy)!==null?$t('Domain entropy ')+x.entropy:null}));
      [...groups.values()].sort((a,b)=>a.rank-b.rank||String(a.time||'').localeCompare(String(b.time||''))).forEach(g=>{
        const where=g.ports.size===1?g.name+':'+[...g.ports][0]:g.name;
        const seen=[...g.kinds].map(([kind,count])=>kind+' '+count+'');
        if(g.captured)seen.push($t('Intercepted by sinkhole'));
        rows.push({...row(where,[...g.owners].join(', ')||null,[...g.stages].join(', ')||null,[...g.requests].slice(0,5).join('\n')||null,[...seen,...g.extra].join('\n')),plumbing:g.sandbox});
      });
      note=$t('Requests intercepted by the sinkhole were not forwarded to a real external server. A connection attempt does not mean the connection succeeded');
      foldLabel=$t('Analysis environment traffic (DNS server, dependency relay, loopback)');
    }else if(id==='network_records'){
      columns=[$t('Type'),$t('Time'),$t('Target'),$t('Record')];
      const fields=pairs=>pairs.filter(([,v])=>v!==null&&v!==undefined&&v!=='').map(([label,v])=>label+': '+display(v)).join('\n');
      add('dns_queries',x=>row(x.kind==='reply'?$t('DNS reply'):$t('DNS query'),x.time,x.domain,first(x.address,x.q_type)));
      add('raw_connect_targets',x=>row($t('Connection attempt'),x.time,x.ip,x.port===null||x.port===undefined?null:$t('Port ')+x.port));
      add('ip_hardcode_bypass_attempts',x=>row($t('Connection attempt to an IP not in the DNS responses'),x.time,x.ip,x.port===null||x.port===undefined?null:$t('Port ')+x.port));
      add('sinkholed_requests',x=>row($t('Request collected in the analysis environment'),x.time,first(x.sni,x.path),[x.method,x.path].filter(Boolean).join(' ')));
      for(const [key,label] of [['sni_records',$t('TLS server name')],['sni_mismatches',$t('TLS server name and DNS address mismatch')]])add(key,x=>row(label,x.time,first(x.sni,x.SNI),fields([[$t('Source'),first(x.src,x.Src)],[$t('Destination'),first(x.dst,x.Dst)],[$t('Destination port'),first(x.dst_port,x.DstPort)],[$t('DNS reply address'),first(x.resolved_ips,x.ResolvedIPs)]])));
      add('local_listeners',x=>row($t('Local listening socket record'),x.time,x.ip,fields([[$t('Port'),x.port],['PID',x.pid],[$t('Container'),x.container_id]])));
      add('destinations',x=>row($t('Packet traffic record'),first(x.time,x.timestamp),x.dst,fields([[$t('Source'),x.src],[$t('Destination port'),x.dst_port],[$t('Recorded packets'),x.packets]])));
      add('domain_entropy',x=>row($t('Domain entropy'),null,x.domain,x.entropy));
      add('connection_failures',x=>row($t('Connection error record'),x.time,x.ip,fields([[$t('Port'),x.port],[$t('Error number'),x.exit_errorno]])));
      note=$t('A connection attempt does not mean the connection succeeded. A collected request was not delivered to a real external server');
    }else if(id==='env'){
      columns=[$t('Type'),$t('Variable or stage'),$t('Recorded count')];
      const keys=first(d.key_access_counts,d.keys_accessed);
      if(keys&&typeof keys==='object'&&!Array.isArray(keys)){known=true;Object.entries(keys).forEach(([key,count])=>rows.push(row($t('Variable lookup'),key,number(count))));}
      add('full_enumeration_events',x=>row($t('Variable list lookup'),first(x.time,x.stage),x.count));
      add('bulk_iteration_events',x=>row($t('Variable list lookup'),phase(x.stage),null));
      note=$t('Lookup records alone cannot show whether an environment variable value exists or was sent out');
    }else if(id==='code'){
      columns=[$t('Type'),$t('Target'),$t('Record')];
      for(const [key,label] of [['eval_calls',$t('eval call')],['function_ctor_calls',$t('Function constructor call')],['vm_calls',$t('VM code call')],['eval_exec_calls',$t('Dynamic code compilation')],['requires',$t('Module import request')]])add(key,x=>row(label,first(target(x),x.caller_file),first(x.source_preview,x.source,x.type)));
      const compare=object(d.declared_vs_loaded);
      for(const [key,label] of [['declared',$t('Declared dependencies')],['observed_loaded',$t('Load records')],['declared_not_loaded',$t('Dependencies with no load record')],['loaded_not_declared',$t('Modules not in the dependency declaration')]])if(Array.isArray(compare[key])){known=true;compare[key].forEach(x=>rows.push(row(label,x,null)));}
      add('dynamic_imports_undeclared',(x,raw)=>row($t('Modules not in the dependency declaration'),raw,null));
      add('high_entropy_files',x=>row($t('High-entropy file candidate'),x.path,x.entropy));
      note=$t('A call record does not guarantee the call succeeded. A high-entropy file is not necessarily malicious');
    }else if(id==='timing'){
      columns=[$t('Time or item'),$t('Recorded value')];
      add('pid_count_timeseries',x=>row(x.time,x.pids));
      for(const [key,label] of [['body_sample_count',$t('Samples during run')],['pid_count_at_end',$t('Mean process count in the last sample')],['pid_count_median_during_body',$t('Median process count during run')],['max_processes',$t('Max processes')],['max_rss_kb',$t('Max memory use (KB)')],['cpu_seconds_per_wall_second',$t('CPU time relative to elapsed time')]])metric(label,d[key]);
      if(d.body_sample_count===0)note=$t('There are no samples during the run, so it cannot be compared with the process count at exit');
    }else if(id==='evasion'){
      columns=[$t('Type'),$t('Stage or time'),$t('Target'),$t('Result')];
      for(const [key,label] of [['ci_env_var_checks',$t('CI environment variable lookup')],['ci_env_checks',$t('CI environment variable lookup')],['vm_fingerprint_file_access',$t('Environment check file access')],['virtualization_probes',$t('Environment check file access')],['long_sleep_requests',$t('Long sleep request')],['sleep_completions',$t('Sleep result')]])add(key,x=>row(label,first(x.time,x.stage),first(target(x),number(x.requested_seconds),number(x.duration_s)),key==='sleep_completions'?result(x):$t('Request record')));
      note=$t('Environment checks or sleep records alone cannot confirm analysis evasion');
    }else if(id==='reputation'){
      columns=[$t('Item'),$t('Recorded value')];
      const registry=object(d.registry),downloads=object(d.download_stats),similar=object(d.typosquat);
      for(const [key,label] of [['name',$t('Package name')],['analyzed_version',$t('Analyzed version')],['latest_version',$t('Latest version at lookup time')],['status',$t('Registry lookup status')],['reason',$t('Lookup reason')]])metric(label,registry[key]);
      metric($t('Weekly downloads'),number(downloads.last_week));metric($t('Similarly named package'),similar.closest_match);
      note=$t('Reference information collected during analysis');
    }else if(id==='correlations'){
      columns=[$t('Link'),$t('Time gap (s)'),$t('Actor and order check'),$t('Check basis')];
      add('chains',x=>row(x.title,x.gap_seconds,x.verified===true?$t('Verified'):x.verified===false?$t('Not verified'):$t('No information'),first(x.unverified_reason,x.verification_reason,Array.isArray(x.verified_by)?x.verified_by.join(', '):null)));
      note=$t('Even when the actor and order are verified, a malicious verdict is not confirmed');
    }
    const truncated=list(rec.truncated_paths).length>0;
    const reason=text(rec.reason);
    const folded=rows.filter(x=>x.plumbing).map(x=>({cells:x.cells})),shown=rows.filter(x=>!x.plumbing).map(x=>({cells:x.cells}));
    if(rec.status==='partial'&&!truncated)note=(note?note+'\n':'')+$t('Only part of the analysis result was stored');
    if(truncated)note=(note?note+'\n':'')+$t('Some records were omitted because of the display limit');
    return {id,status:text(rec.status)||(Object.keys(d).length?'available':$t('unknown')),title:titles[id],count:known&&!truncated&&rec.status!=='partial'?rows.length:null,columns,rows:shown,folded:folded.length?{label:foldLabel||$t('Analysis environment records'),rows:folded}:null,note,reason,knownGaps:list(d.known_gaps).filter(x=>typeof x==='string'),truncated};
  }
  function observationOverview(id,record){
    const rec=object(record),d=object(rec.data),partial=rec.status==='partial'||list(rec.truncated_paths).length>0;
    const status=partial?'partial':text(rec.status)||(Object.keys(d).length?'available':$t('unknown'));
    const details=[],unconfirmed=$t('Detail records not confirmed');
    let summary=unconfirmed;
    const examples=values=>[...new Set(values.filter(x=>typeof x==='string'&&x.length))].slice(0,3);
    const finish=()=>({id,title:titles[id],summary,details:partial?[$t('Based on stored records'),...details]:details,status});
    if(!['available','partial'].includes(status))return finish();
    if(id==='process'){
      const commands=array(d.commands),tree=array(d.process_tree);
      if(!commands&&!tree)return finish();
      const rows=[...list(commands),...list(tree)].map(object);
      const own=rows.filter(x=>!plumbingOwner(x.owner)),plumbing=commands?commands.map(object).filter(x=>plumbingOwner(x.owner)).length:0;
      const names=examples(own.map(x=>first(text(x.pathname),text(x.exe),text(x.process_name),text(x.comm))).map(x=>x?x.split(/[\\/]/).filter(Boolean).pop():null));
      const pids=new Set(rows.map(x=>x.pid).filter(x=>typeof x==='number'&&Number.isInteger(x)&&x>=0));
      if(pids.size)details.push($t('Processes with a PID: ')+pids.size+'');
      else if(commands)details.push($t('Execution requests: ')+commands.length+'');
      if(commands&&pids.size&&commands.some(x=>object(x).pid===null||object(x).pid===undefined))details.push($t('Includes execution requests without a PID'));
      if(plumbing)details.push($t('Execution of analysis and install tools ')+plumbing+$t(' included'));
      if(names.length)summary=names.join(', ')+$t(' executables are recorded');
      else if(rows.length)summary=$t('Process records are present');
      else summary=partial?$t('No process records in the stored range'):$t('No processes were recorded');
      if(tree&&!commands&&!rows.length)details.push($t('Process tree entries: 0'));
    }else if(id==='filesystem'){
      const operations=[['created',$t('Created')],['modified',$t('Changed')],['deleted',$t('Deleted')]],recorded=operations.filter(([key])=>Array.isArray(d[key]));
      if(recorded.length){
        const present=recorded.filter(([key])=>d[key].length).map(([,label])=>label);
        summary=present.length?$t('File changes: ')+present.join(', ')+$t(' recorded'):(partial?$t('In the stored range, no '):$t('No recorded '))+recorded.map(([,label])=>label).join(', ')+$t(' paths');
        if(present.length||recorded.length!==operations.length)for(const [key,label] of operations)details.push(Array.isArray(d[key])?label+$t(' paths: ')+d[key].length+'':label+$t(' records not checked'));
      }else if(Array.isArray(d.changed_paths)){
        summary=d.changed_paths.length?$t('Changed paths are recorded'):partial?$t('No changed paths in the stored range'):$t('No recorded changed paths');
        details.push($t('Changed paths: ')+d.changed_paths.length+'',$t('Creation and modification are not distinguished'));
      }
    }else if(id==='network'){
      const dns=array(d.dns_queries),allConnect=array(d.raw_connect_targets),requests=array(d.sinkholed_requests);
      const connect=allConnect&&allConnect.filter(x=>!sandboxService(object(x).ip,object(x).port)),sandboxConnects=allConnect?allConnect.length-connect.length:0;
      const supplemental=[['destinations',$t('Packet traffic')],['sni_records',$t('TLS server name')],['sni_mismatches',$t('TLS server name and DNS address mismatch')],['local_listeners',$t('Local listening socket')],['connection_failures',$t('Connection error')],['domain_entropy',$t('Domain entropy')],['ip_hardcode_bypass_attempts',$t('Connection attempt to an IP not in the DNS responses')]];
      if(!dns&&!connect&&!requests&&!supplemental.some(([key])=>Array.isArray(d[key])))return finish();
      const query=dns?dns.filter(x=>object(x).kind==='query').length:null,reply=dns?dns.filter(x=>object(x).kind==='reply').length:null;
      const categorized=dns&&dns.every(x=>['query','reply'].includes(object(x).kind));
      const present=[];
      if(query)present.push($t('DNS query'));
      if(reply)present.push($t('DNS reply'));
      if(dns?.length&&!categorized)present.push($t('DNS (type not distinguished)'));
      if(connect?.length)present.push($t('Connection attempt'));
      if(requests?.length)present.push($t('Request collected in the analysis environment'));
      for(const [key,label] of supplemental)if(list(d[key]).length)present.push(label);
      summary=present.length?present.slice(0,3).join(', ')+(present.length>3?$t(' and others'):'')+$t(' recorded'):partial?$t('No network records in the stored range'):dns&&connect&&requests?$t('No recorded DNS queries, connection attempts, or collected requests'):$t('No network records in the items checked');
      if(!present.length&&sandboxConnects){summary=$t('Analysis environment traffic ')+sandboxConnects+$t(' only; no other network records');return finish();}
      if(!present.length&&dns&&connect&&requests)return finish();
      details.push(dns?(categorized?$t('DNS queries: ')+query+'':$t('DNS records: ')+dns.length+$t(' (queries and replies not fully distinguished)')):$t('DNS query records not confirmed'));
      if(reply)details.push($t('DNS replies: ')+reply+'');
      details.push(connect?$t('Connection attempts: ')+connect.length+'':$t('Connection attempt records not confirmed'));
      if(sandboxConnects)details.push($t('Analysis environment traffic ')+sandboxConnects+$t(' excluded'));
      details.push(requests?$t('Requests collected in the analysis environment: ')+requests.length+'':$t('Collected requests not verified'));
      for(const [key,label] of supplemental)if(list(d[key]).length)details.push(label+$t(' records: ')+d[key].length+'');
      const extraTargets=supplemental.flatMap(([key])=>list(d[key]).map(object).filter(x=>key==='local_listeners'||!sandboxService(first(x.dst,x.Dst,x.ip),first(x.dst_port,x.DstPort,x.port))).map(x=>first(text(x.sni),text(x.SNI),text(x.dst),text(x.Dst),text(x.ip),text(x.domain))));
      const targets=examples([...list(dns).map(x=>object(x).domain),...list(connect).map(x=>object(x).ip),...list(requests).map(x=>first(text(object(x).sni),text(object(x).path))),...extraTargets]);
      if(targets.length)details.push($t('Example targets: ')+targets.join(', '));
    }
    return finish();
  }
  function describe({execution=null,summary=null,context=null}={}){
    const records=object(object(object(context).snapshot).sections);
    return {coverage:coverage(execution,summary,object(object(records.code).data),records.coverage),sections:Object.keys(titles).map(id=>section(id,records[id==='network_records'?'network':id])),overview:['process','filesystem','network'].map(id=>observationOverview(id,records[id]))};
  }
  const api={describe};
  if(typeof module!=='undefined'&&module.exports)module.exports=api;
  root.HyenaDastResults=api;
})(typeof window!=='undefined'?window:globalThis);
