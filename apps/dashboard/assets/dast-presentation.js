(function (root, factory) {
  'use strict';
  var api = factory();
  if (root) root.HyenaDast = Object.freeze(api);
  if (typeof module === 'object' && module && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : null, function () {
  'use strict';

  var ALLOWED_CATEGORIES = {
    process: true, file: true, env: true, dns: true, network: true,
    module: true, code: true, wait: true, other: true
  };

  function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
  }

  function has(value, key) {
    return Object.prototype.hasOwnProperty.call(value, key);
  }

  function present(value) {
    return value !== undefined && value !== null && (typeof value !== 'string' || value.trim() !== '');
  }

  function text(value) {
    if (typeof value === 'string') return value;
    if (typeof value === 'number') return String(value);
    if (typeof value === 'boolean') return value ? $t('Yes') : $t('No');
    if (value === null || value === undefined) return '';
    try { return JSON.stringify(value); } catch (_) { return String(value); }
  }

  function first(object, keys) {
    for (var i = 0; i < keys.length; i += 1) {
      if (object && has(object, keys[i]) && present(object[keys[i]])) return object[keys[i]];
    }
    return null;
  }

  function parseExcerpt(signal) {
    var evidence = Array.isArray(signal.evidence) ? signal.evidence : [];
    var raw = null;
    for (var i = 0; i < evidence.length; i += 1) {
      var excerpt = evidence[i] && evidence[i].excerpt;
      if (typeof excerpt !== 'string' || !excerpt) continue;
      if (raw === null) raw = excerpt;
      try {
        var parsed = JSON.parse(excerpt);
        if (isObject(parsed)) return { value: parsed, excerpt: excerpt };
      } catch (_) { /* Keep trying later evidence; preserve the first text as fallback. */ }
    }
    return { value: null, excerpt: raw };
  }

  function normalize(signal) {
    signal = isObject(signal) ? signal : {};
    var payload = isObject(signal.payload) ? signal.payload : {};
    var detail = isObject(payload.detail) && Object.keys(payload.detail).length > 0 ? payload.detail : null;
    var evidenceFallback = detail ? { value: null, excerpt: null } : parseExcerpt(signal);
    var event = null;
    var data = null;

    // PyPI raw events wrap the action in detail.data; their process ids and stage
    // live on the outer event. npm detail is already the action itself.
    if (detail && isObject(detail.data) &&
        (typeof detail.type === 'string' || typeof detail.category === 'string')) {
      event = detail;
      data = detail.data;
    } else if (detail) {
      data = detail;
    } else if (evidenceFallback.value) {
      if (isObject(evidenceFallback.value.data) &&
          (typeof evidenceFallback.value.type === 'string' || typeof evidenceFallback.value.category === 'string')) {
        event = evidenceFallback.value;
        data = event.data;
      } else {
        data = evidenceFallback.value;
      }
    }
    data = isObject(data) ? data : {};

    var signalType = typeof signal.signal_type === 'string' ? signal.signal_type : '';
    var type = event && typeof event.type === 'string' ? event.type : '';
    var source = event && typeof event.source === 'string' ? event.source : '';
    var rawCategory = event && typeof event.category === 'string' ? event.category : '';
    if (!type && signalType.indexOf('dast.npm.') === 0) {
      var npmParts = signalType.split('.');
      source = npmParts[2] || '';
      type = [source, npmParts.slice(3).join('.')].filter(Boolean).join('.');
    } else if (!type && signalType.indexOf('dast.pypi.') === 0) {
      var pypiParts = signalType.split('.');
      rawCategory = pypiParts[2] || '';
      type = pypiParts.slice(3).join('.');
    } else if (!type) {
      type = typeof payload.rule_id === 'string' ? payload.rule_id : signalType;
    }
    if (!rawCategory && type.indexOf('.') > 0) rawCategory = type.split('.')[0];

    var phaseRaw = first(payload, ['phase', 'stage']) || first(event, ['stage']) || first(data, ['stage']);
    var timeRaw = first(payload, ['time']) || first(event, ['timestamp', 'time']) || first(data, ['time']);
    return {
      signal: signal,
      payload: payload,
      event: event || {},
      data: data,
      type: type,
      subtype: type.split('.').pop(),
      source: source,
      rawCategory: rawCategory,
      phaseRaw: phaseRaw,
      time: typeof timeRaw === 'string' ? timeRaw : null
    };
  }

  function categoryFor(item) {
    var raw = String(item.rawCategory || '').toLowerCase();
    var type = String(item.type || '').toLowerCase();
    var subtype = String(item.subtype || '').toLowerCase();
    if (/sleep/.test(type) || /sleep/.test(subtype)) return 'wait';
    if (/^gvisor_strace\.chmod_/.test(type)) return 'file';
    if (/^(code|module)\.(require|import)$/.test(type) || /^(require|import)$/.test(subtype)) return 'module';
    if (type === 'python.runtime_install') return 'process';
    if (/^(file|filesystem)\./.test(type) || /^file\./.test(type)) return 'file';
    if (/^(process|privilege)\./.test(type)) return 'process';
    if (/^(env|environment)\./.test(type)) return 'env';
    if (/^dns\./.test(type)) return 'dns';
    if (/^network\./.test(type) || /sinkholed_request|connect_attempt|connect_bypass/.test(type)) return 'network';
    if (/^(code)\./.test(type) || /eval|function_ctor|base64_decode|vm_/.test(type)) return 'code';
    if (has(ALLOWED_CATEGORIES, raw)) return raw;
    if (/^(process|file|network|dns|env|code)$/.test(String(item.source || '').toLowerCase())) {
      return item.source === 'code' ? 'code' : String(item.source).toLowerCase();
    }
    return 'other';
  }

  function titleFor(item, category) {
    var type = String(item.type || '').toLowerCase();
    var map = {
      'process.execve': $t('Process execution request'), 'process.exec': $t('Process execution request'),
      'process.fork': $t('Process creation'), 'process.shell': $t('Shell execution observed'),
      'process.downloader': $t('Downloader execution observed'),
      'process.shell_or_downloader': $t('Shell or downloader execution'),
      'file.read': $t('File read'), 'file.sensitive_read': $t('Sensitive path read'),
      'file.write': $t('File write'), 'file.write_outside_site': $t('File write outside install path'),
      'file.chmod': $t('File permission change'), 'filesystem.created': $t('File created'),
      'filesystem.modified': $t('File changes'), 'filesystem.deleted': $t('File deleted'),
      'env.get': $t('Environment variable read'), 'env.key_access': $t('Environment variable read'),
      'env.enumerate': $t('Environment variable enumeration'), 'env.bulk_access': $t('Bulk environment variable access'),
      'dns.query': $t('DNS lookup'), 'dns.reply': $t('DNS response observed'),
      'dns.domain_resolved': $t('Domain response observed'),
      'network.connect': $t('Network connection observed'), 'network.connect_attempt': $t('IP connection attempt'),
      'network.connect_bypass': $t('IP connection attempt without a DNS response'),
      'network.flow': $t('Network packet flow'),
      'network.sinkholed_request': $t('Request captured in the analysis environment'),
      'network.tls_sni': $t('TLS server name observed'), 'network.metadata_or_blocked': $t('Restricted network request'),
      'code.require': $t('Module load request'), 'code.import': $t('Module load request'),
      'code.function_call': $t('Exported function call'), 'code.eval': $t('Dynamic code generation request'),
      'code.function_ctor': $t('Dynamic function creation request'), 'code.base64_decode': $t('Base64 decode observed'),
      'process.sleep': $t('Sleep request'), 'gvisor_strace.sleep_request': $t('Sleep request'),
      'gvisor_strace.long_sleep_request': $t('Long sleep request'),
      'gvisor_strace.sleep_completed': $t('Sleep result'),
      'gvisor_strace.chmod_attempt': $t('File permission change attempt'),
      'gvisor_strace.chmod_result': $t('File permission change result'),
      'python.runtime_install': $t('Python runtime install'),
      'privilege.change': $t('Privilege change attempt'), 'privilege.change_attempt': $t('Privilege change attempt'),
      'sandbox.escape_syscall': $t('Sandbox escape attempt')
    };
    if (has(map, type)) return map[type];
    if (category === 'process') return $t('Process observation');
    if (category === 'file') return $t('File observation');
    if (category === 'env') return $t('Environment variable observation');
    if (category === 'dns') return $t('DNS observation');
    if (category === 'network') return $t('Network observation');
    if (category === 'module') return $t('Module observation');
    if (category === 'code') return $t('Code behavior observation');
    if (category === 'wait') return $t('Wait behavior observation');
    if (type === 'dast-summary') return $t('Dynamic analysis summary');
    return $t('Dynamic analysis observation');
  }

  function phaseFor(value) {
    if (!present(value)) return null;
    var raw = String(value);
    var exact = {
      install: $t('install'), install_fallback: $t('install'), dependency_install: $t('Dependency install'),
      build: $t('Build'), build_retry: $t('Build retry'), require_probe: $t('Module check'),
      import: $t('Module check'), container_stop: $t('Container stop'), post_stages: $t('Follow-up checks'),
      filesystem: $t('File observation'), network: $t('Network observation'), resource: $t('Resource observation'),
      unknown: '', call_sweep: $t('Function call check')
    };
    if (has(exact, raw)) return exact[raw] || null;
    if (/^import:/.test(raw) || /^probe:/.test(raw)) return $t('Module check');
    if (/^call:/.test(raw)) return $t('Function call check');
    return null;
  }

  function actorFor(data) {
    if (data.harness === true) return $t('Analysis tool');
    if (data.installer_bin_link === true) return $t('install tool');
    if (data.caller_internal === true) return $t('Node.js internal');
    var actor = typeof data.actor === 'string' ? data.actor.toLowerCase() : '';
    if (actor === 'harness') return $t('Analysis tool');
    if (actor === 'installer') return $t('install tool');
    if (actor === 'internal') return $t('Internal runtime');
    return null;
  }

  function formatMode(value) {
    if (typeof value === 'number' && isFinite(value) && value >= 0) {
      return '0' + Math.floor(value).toString(8).padStart(3, '0');
    }
    if (typeof value !== 'string' || !value) return text(value);
    var match = value.match(/^0o([0-7]+)$/i);
    if (match) return '0' + match[1].padStart(3, '0');
    match = value.match(/^0x([0-9a-f]+)$/i);
    if (match) return '0' + parseInt(match[1], 16).toString(8).padStart(3, '0');
    if (/^0[0-7]{3,4}$/.test(value)) return value;
    if (/^\d+$/.test(value)) return '0' + parseInt(value, 10).toString(8).padStart(3, '0');
    return value;
  }


  function commandToken(value) {
    var valueText = typeof value === 'string' ? value : JSON.stringify(value);
    return /^[A-Za-z0-9_@%+=:,./-]+$/.test(valueText) ? valueText : JSON.stringify(valueText);
  }

  function formatArgv(argv) {
    if (!Array.isArray(argv)) return typeof argv === 'string' ? argv : '';
    return argv.map(commandToken).join(' ');
  }

  function processCommand(data) {
    var argv = first(data, ['argv', 'args']);
    if (Array.isArray(argv) && argv.length) return formatArgv(argv);
    if (typeof argv === 'string') return argv;
    var explicitCommand = first(data, ['command', 'cmd', 'pathname', 'exe', 'executable']);
    return present(explicitCommand) ? text(explicitCommand) : null;
  }

  function targetFor(item, category) {
    var data = item.data;
    var event = item.event;
    var value;
    if (category === 'process') {
      value = processCommand(data);
    } else if (category === 'file') {
      value = first(data, ['path', 'pathname', 'filename', 'file']);
    } else if (category === 'env') {
      value = first(data, ['key', 'name', 'variable']);
    } else if (category === 'dns') {
      value = first(data, ['domain', 'hostname', 'name', 'query']);
    } else if (category === 'network') {
      var url = first(data, ['url']);
      var host = first(data, ['host', 'dst_ip', 'ip', 'dst', 'domain', 'hostname', 'sni']);
      var port = first(data, ['dst_port', 'port']);
      value = present(url) ? url : present(host) ? text(host) + (present(port) ? ':' + text(port) : '') : null;
    } else if (category === 'module') {
      value = first(data, ['specifier', 'module', 'module_name', 'name']);
    } else if (category === 'code') {
      value = first(data, ['path', 'source', 'via', 'function', 'expression', 'module']);
    } else if (category === 'wait') {
      value = first(data, ['syscall', 'kind']);
    } else {
      value = first(data, ['path', 'domain', 'module', 'specifier', 'syscall']);
    }
    return present(value) ? text(value) : null;
  }

  function hasRecordedError(data, keys) {
    return keys.some(function (key) {
      var value=data[key];
      return value === true || (typeof value === 'number' && isFinite(value) && value !== 0) ||
        (typeof value === 'string' && value.trim() !== '' && value.trim() !== '0');
    });
  }

  function resultFor(item, category) {
    var data = item.data;
    var type = String(item.type || '').toLowerCase();
    var outcome = first(data, ['outcome']);
    // A sinkhole response or connection to the analysis network is never proof
    // that a remote destination received data, even if a transport flag is set.
    if (type.indexOf('sinkholed_request') >= 0) return { label: $t('Collected in the analysis environment'), tone: 'neutral' };
    if (category === 'network' || category === 'dns') {
      if (outcome === 'exception' || outcome === 'rejected') return { label: $t('Connection failed'), tone: 'failure' };
      if (outcome === 'timeout') return { label: $t('timed out'), tone: 'warning' };
      if (data.failed === true || data.succeeded === false || data.success === false ||
          hasRecordedError(data, ['error', 'error_message', 'errno', 'errorno'])) return { label: $t('Failed'), tone: 'failure' };
      if (/connect(?:_attempt|_bypass)?$/.test(type)) return { label: $t('Connection request'), tone: 'neutral' };
      return null;
    }
    if (outcome === 'returned') return { label: $t('Returned'), tone: $t('success') };
    if (outcome === 'exception') return { label: $t('Exception raised'), tone: 'failure' };
    if (outcome === 'rejected') return { label: $t('Async errors'), tone: 'failure' };
    if (outcome === 'timeout') return { label: $t('timed out'), tone: 'warning' };
    if (outcome === 'skipped_budget') return { label: $t('Skipped (execution limit)'), tone: 'warning' };
    if (outcome === 'not_attempted') return { label: $t('Not executed'), tone: 'neutral' };
    if (outcome === 'advanced') return { label: $t('Returned the next value'), tone: $t('success') };

    // A hook's presence alone proves no result. Only explicit outcome/error fields do.
    if (data.failed === true || data.succeeded === false || data.success === false) {
      return { label: type.indexOf('sleep_completed') >= 0 ? $t('Interrupted or failed') : $t('Failed'), tone: 'failure' };
    }
    if (hasRecordedError(data, ['exit_errorno', 'errorno', 'errno'])) return { label: $t('Failed'), tone: 'failure' };
    if (hasRecordedError(data, ['error', 'error_message'])) return { label: $t('Error recorded'), tone: 'failure' };
    if (data.succeeded === true || data.success === true) {
      return { label: category === 'process' ? $t('Execution request succeeded') : $t('Done'), tone: $t('success') };
    }
    return null;
  }

  function field(fields, label, value, kind) {
    if (!present(value) || fields.length >= 15) return;
    if (Array.isArray(value) && value.length === 0) return;
    if (isObject(value) && Object.keys(value).length === 0) return;
    fields.push({ label: label, value: kind === 'code' && typeof value === 'boolean' ? JSON.stringify(value) : text(value), kind: kind || 'text' });
  }

  function addOne(fields, object, keys, label, kind, formatter) {
    if (!object) return;
    for (var i = 0; i < keys.length; i += 1) {
      if (!has(object, keys[i]) || !present(object[keys[i]])) continue;
      field(fields, label, formatter ? formatter(object[keys[i]]) : object[keys[i]], kind);
      return;
    }
  }

  function buildFields(item, category) {
    var fields = [];
    var event = item.event;
    var data = item.data;
    var pid = first(event, ['pid']);
    var ppid = first(event, ['ppid']);
    if (pid === null) pid = first(data, ['pid']);
    if (ppid === null) ppid = first(data, ['ppid']);
    field(fields, 'PID', pid, 'text');
    field(fields, $t('Parent PID'), ppid, 'text');

    if (category === 'process') {
      addOne(fields, data, ['comm', 'process_name'], $t('Process'), 'code');
      addOne(fields, data, ['syscall'], $t('System call'), 'code');
      addOne(fields, data, ['pathname', 'exe', 'executable'], $t('Executable'), 'code');
      addOne(fields, data, ['argv', 'args'], $t('Arguments'), 'code', formatArgv);
      addOne(fields, data, ['command', 'cmd'], $t('Command'), 'code');
      addOne(fields, data, ['cwd'], $t('Working directory'), 'code');
      addOne(fields, data, ['exit_errorno', 'errorno', 'errno'], $t('Error number'), 'text');
      addOne(fields, data, ['exit_result'], $t('execve result'), 'text');
      addOne(fields, data, ['error', 'error_message'], $t('Error message'), 'text');
    } else if (category === 'file') {
      addOne(fields, data, ['path', 'pathname', 'filename', 'file'], $t('Path'), 'code');
      addOne(fields, data, ['mode'], $t('Permissions'), 'code', formatMode);
      addOne(fields, data, ['flags'], $t('Open flags'), 'text');
      addOne(fields, data, ['syscall'], $t('System call'), 'code');
      addOne(fields, data, ['result'], $t('System call value'), 'text');
      addOne(fields, data, ['errno', 'errorno'], $t('Error number'), 'text');
      addOne(fields, data, ['error', 'error_message'], $t('Error message'), 'text');
    } else if (category === 'env') {
      addOne(fields, data, ['key', 'name', 'variable'], $t('environment variable'), 'code');
      addOne(fields, data, ['count'], $t('Accessed item count'), 'text');
      addOne(fields, data, ['value'], $t('Recorded value'), 'code');
    } else if (category === 'dns') {
      addOne(fields, data, ['domain', 'hostname', 'name', 'query'], $t('Domain'), 'code');
      addOne(fields, data, ['answers', 'addresses', 'ips'], $t('Response addresses'), 'code');
      addOne(fields, data, ['rcode', 'response_code'], $t('Response code'), 'text');
      addOne(fields, data, ['ttl'], 'TTL', 'text');
    } else if (category === 'network') {
      if (String(item.type).indexOf('sinkholed_request') >= 0) {
        addOne(fields, data, ['sni'], $t('TLS name'), 'code');
        addOne(fields, data, ['scheme'], $t('Scheme'), 'text');
        addOne(fields, data, ['method'], $t('Request method'), 'text');
        addOne(fields, data, ['path'], $t('Path'), 'code');
        addOne(fields, data, ['body_preview'], $t('Request body preview'), 'code');
        addOne(fields, data, ['exfil_pattern_hits'], $t('Matched sensitive data patterns'), 'text');
      } else if (String(item.type) === 'network.flow' || (present(data.src) && present(data.dst))) {
        addOne(fields, data, ['src'], $t('Source'), 'code');
        addOne(fields, data, ['dst'], $t('Destination'), 'code');
        addOne(fields, data, ['dst_port'], $t('Destination port'), 'text');
        addOne(fields, data, ['packets'], $t('Packet count'), 'text');
      } else {
        addOne(fields, data, ['url'], $t('URL'), 'code');
        addOne(fields, data, ['host'], $t('Host'), 'code');
        addOne(fields, data, ['http_status', 'status_code'], $t('HTTP status code'), 'text');
        addOne(fields, data, ['errno', 'errorno'], $t('Error number'), 'text');
        addOne(fields, data, ['error', 'error_message'], $t('Error message'), 'text');
        addOne(fields, data, ['failed'], $t('Failed'), 'text');
        addOne(fields, data, ['dst_ip', 'ip'], $t('Destination IP'), 'code');
        addOne(fields, data, ['dst_port', 'port'], $t('Destination port'), 'text');
        addOne(fields, data, ['domain', 'hostname'], $t('Domain'), 'code');
        addOne(fields, data, ['method'], $t('Request method'), 'text');
        addOne(fields, data, ['path', 'pathname'], $t('Path'), 'code');
        addOne(fields, data, ['exfil_pattern_hits'], $t('Matched sensitive data patterns'), 'text');
      }
    } else if (category === 'module') {
      addOne(fields, data, ['specifier', 'module', 'module_name'], $t('Module'), 'code');
      addOne(fields, data, ['parent_module'], $t('Caller'), 'code');
      addOne(fields, data, ['caller_file'], $t('Caller file'), 'code');
      addOne(fields, data, ['caller_line'], $t('Caller line'), 'text');
      addOne(fields, data, ['error_type'], $t('Error type'), 'text');
      addOne(fields, data, ['error', 'error_message'], $t('Error message'), 'text');
    } else if (category === 'code') {
      addOne(fields, data, ['path'], $t('Called function'), 'code');
      addOne(fields, data, ['error_type'], $t('Error type'), 'text');
      addOne(fields, data, ['error', 'error_message'], $t('Error message'), 'text');
      addOne(fields, data, ['source'], $t('Code source'), 'code');
      addOne(fields, data, ['via'], $t('Call method'), 'code');
      addOne(fields, data, ['input'], $t('Input'), 'code');
      addOne(fields, data, ['args'], $t('Arguments'), 'code');
      addOne(fields, data, ['parent_module'], $t('Caller'), 'code');
      addOne(fields, data, ['caller_file'], $t('Caller file'), 'code');
      addOne(fields, data, ['caller_line'], $t('Caller line'), 'text');
      addOne(fields, data, ['advanced'], $t('Generator advance count'), 'text');
      addOne(fields, data, ['duration_ms'], $t('Duration (ms)'), 'text');
    } else if (category === 'wait') {
      addOne(fields, data, ['syscall'], $t('System call'), 'code');
      addOne(fields, data, ['args'], $t('Call arguments'), 'code');
      addOne(fields, data, ['path'], $t('Path'), 'code');
      addOne(fields, data, ['requested_seconds'], $t('Requested time (s)'), 'text');
      addOne(fields, data, ['elapsed_seconds'], $t('Recorded time (s)'), 'text');
      addOne(fields, data, ['absolute'], $t('Absolute time basis'), 'text');
      addOne(fields, data, ['result'], $t('System call result'), 'text');
      addOne(fields, data, ['errno'], $t('Error number'), 'text');
    } else if (item.type === 'dast-summary') {
      addOne(fields, item.payload, ['ecosystem'], $t('Ecosystem'), 'text');
      addOne(fields, item.payload, ['review_required'], $t('Needs further review'), 'text');
    } else {
      addOne(fields, data, ['syscall'], $t('System call'), 'code');
      addOne(fields, data, ['comm', 'process_name'], $t('Process'), 'code');
      addOne(fields, data, ['rule_id'], $t('Rule ID'), 'code');
      addOne(fields, data, ['title'], $t('Record title'), 'text');
    }

    return fields.slice(0, 15);
  }

  function summaryFor(item, category) {
    var data = item.data;
    var type = String(item.type || '').toLowerCase();
    if (type === 'network.sinkholed_request' || type === 'dast.npm.network.sinkholed_request') {
      return $t('The collection server in the analysis environment received the request');
    }
    if (type === 'network.connect_bypass' || type.indexOf('connect_bypass') >= 0) {
      return $t('Attempted an IP connection without a recorded DNS reply');
    }
    if (type === 'privilege.change' || type === 'privilege.change_attempt') return $t('Recorded a privilege change attempt');
    if (type === 'sandbox.escape_syscall') return $t('Recorded a system call related to the sandbox boundary');
    if (category === 'process') return $t('Recorded a process execution request');
    if (type === 'network.flow') return $t('Recorded a network packet flow');
    if (category === 'file') {
      if (/sensitive_read|\.read$/.test(type)) return $t('Recorded a file read');
      if (/\.write/.test(type)) return $t('Recorded a file write');
      if (/chmod/.test(type)) return $t('Recorded a file permission change');
      if (/created$/.test(type)) return $t('Recorded a file creation');
      if (/modified$/.test(type)) return $t('Recorded a file modification');
      if (/deleted$/.test(type)) return $t('Recorded a file deletion');
      return $t('Recorded a file system operation');
    }
    if (category === 'env') return $t('Recorded an environment variable access');
    if (category === 'dns') return $t('Recorded a DNS query or reply');
    if (category === 'network') return type === 'network.flow' ? $t('Recorded a network packet flow') : $t('Recorded a network connection or request attempt');
    if (category === 'module') return $t('Recorded a module load request');
    if (category === 'code') {
      if (type === 'code.function_call') {
        var advanced = first(data, ['advanced']);
        if (typeof advanced === 'number' && advanced > 0) return $t('The analysis tool called a package function and advanced the generator ') + advanced + $t(' time(s)');
        return $t('The analysis tool called a package function');
      }
      if (type === 'code.require' || type === 'code.import') return $t('Recorded a module load request from code');
      if (type === 'code.base64_decode') return $t('Recorded a Base64 decode call');
      if (type === 'code.eval' || type === 'code.function_ctor' || type.indexOf('code.vm_') === 0) return $t('Recorded a dynamic code generation call');
      return $t('Recorded a call related to dynamic code');
    }
    if (category === 'wait') {
      if (type.indexOf('sleep_completed') >= 0) return $t('Recorded a sleep result');
      return $t('Recorded a sleep request');
    }
    if (type === 'dast-summary') return $t('Recorded information aggregated by dynamic analysis');
    return $t('A dynamic analysis observation with no detailed type');
  }

  function describe(rawSignal) {
    var item = normalize(rawSignal);
    var category = categoryFor(item);
    var title = titleFor(item, category);
    var target = targetFor(item, category);
    return {
      category: category,
      title: title,
      summary: summaryFor(item, category),
      target: target,
      time: item.time,
      phase: phaseFor(item.phaseRaw),
      actor: actorFor(item.data),
      result: resultFor(item, category),
      fields: buildFields(item, category)
    };
  }

  return { describe: describe };
});
