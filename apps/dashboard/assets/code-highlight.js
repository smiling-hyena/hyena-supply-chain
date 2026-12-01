(function (global) {
  'use strict';

  const Prism = global.Prism;
  if (Prism) Prism.manual = true;
  const MAX_HIGHLIGHT_LENGTH = 64 * 1024;
  const aliases = {
    js: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript',
    ts: 'typescript', tsx: 'typescript', typescript: 'typescript',
    jsonc: 'json', py: 'python', pyw: 'python'
  };

  function languageOf(value) {
    const name = String(value || '').trim().toLowerCase();
    const extension = name.includes('/') || name.includes('.') ? name.split('.').pop() : name;
    const language = aliases[extension] || aliases[name] || extension;
    return Prism && Prism.languages[language] ? language : null;
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (character) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[character]);
  }

  function tokenTree(code, language) {
    return language ? Prism.tokenize(code, Prism.languages[language]) : [code];
  }

  // Split a token tree without losing token nesting. Tokens that span a newline
  // are reopened on each line, so every returned line is independently balanced.
  function splitTree(nodes) {
    function split(node) {
      if (typeof node === 'string') return node.split('\n').map((part) => part ? [part] : []);
      if (Array.isArray(node)) {
        let result = [[]];
        for (const child of node) {
          const parts = split(child);
          result[result.length - 1].push(...parts[0]);
          for (let index = 1; index < parts.length; index += 1) result.push(parts[index]);
        }
        return result;
      }
      const content = split(node.content);
      const className = `token ${node.type}${node.alias ? ` ${[].concat(node.alias).join(' ')}` : ''}`;
      return content.map((children) => children.length ? [{ wrapper: className, children }] : []);
    }
    return split(nodes);
  }

  function renderNodes(nodes, markRange, cursor) {
    let html = '';
    for (const node of nodes) {
      if (typeof node === 'string') {
        const start = cursor.value;
        const end = start + node.length;
        const from = markRange ? Math.max(0, markRange[0] - start) : node.length;
        const to = markRange ? Math.max(from, Math.min(node.length, markRange[1] - start)) : from;
        if (markRange && to > from) {
          html += escapeHtml(node.slice(0, from)) + '<mark class="source-match">' + escapeHtml(node.slice(from, to)) + '</mark>' + escapeHtml(node.slice(to));
        } else html += escapeHtml(node);
        cursor.value = end;
      } else if (node && node.wrapper) {
        html += `<span class="${escapeHtml(node.wrapper)}">${renderNodes(node.children, markRange, cursor)}</span>`;
      }
    }
    return html;
  }

  function highlightedLines(code, language) {
    if (code.length > MAX_HIGHLIGHT_LENGTH) return code.split('\n').map(escapeHtml);
    try {
      return splitTree(tokenTree(code, language)).map((line) => renderNodes(line, null, { value: 0 }));
    } catch (_) {
      return code.split('\n').map(escapeHtml);
    }
  }

  function render(code, languageOrFilename) {
    const source = String(code ?? '');
    const language = languageOf(languageOrFilename);
    if (!language || source.length > MAX_HIGHLIGHT_LENGTH) return escapeHtml(source);
    return highlightedLines(source, language).join('\n');
  }

  function lines(code, languageOrFilename) {
    return highlightedLines(String(code ?? ''), languageOf(languageOrFilename));
  }

  function markedLine(code, languageOrFilename, start, end) {
    const source = String(code ?? '');
    const from = Math.max(0, Math.min(source.length, Number(start) || 0));
    const to = Math.max(from, Math.min(source.length, Number(end) || 0));
    return markHtml(render(source, languageOrFilename), from, to);
  }

  function markHtml(html, start, end) {
    const source = String(html ?? '');
    const from = Math.max(0, Number(start) || 0);
    const to = Math.max(from, Number(end) || 0);
    let offset = 0;
    const pieces = source.match(/<\/?span\b[^>]*>|&(?:amp|lt|gt|quot|#39);|[^<&]+|[<&]/g) || [];
    return pieces.map((piece) => {
      if (/^<\/?span\b/.test(piece) && /^<\/?span(?: class="[A-Za-z0-9 _-]*")?>$/.test(piece)) return piece;
      const entityText = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'" }[piece];
      const text = entityText ?? piece;
      const length = text.length;
      const a = Math.max(0, from - offset);
      const b = Math.max(a, Math.min(length, to - offset));
      offset += length;
      if (entityText !== undefined) {
        return b > a ? '<mark class="source-match">' + piece + '</mark>' : piece;
      }
      if (b <= a) return escapeHtml(piece);
      const before = escapeHtml(text.slice(0, a));
      const selected = escapeHtml(text.slice(a, b));
      const after = escapeHtml(text.slice(b));
      return before + '<mark class="source-match">' + selected + '</mark>' + after;
    }).join('');
  }

  global.HyenaCode = Object.freeze({ render, lines, markedLine, markHtml, languageOf });
})(window);
