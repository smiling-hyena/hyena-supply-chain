/* Dashboard locale support.
 *
 * English is the source language: every user-visible text in the scripts is written in English and wrapped in
 * $t('text') or $tf('text {0}', field) so a catalog can replace it. A catalog is a plain object
 * { "English text": "translated text" } registered by assets/i18n/<locale>.js, which index.html loads only when
 * that locale is active. Text without a catalog entry shows as written, so a missing translation is never blank.
 * Switching the language stores the choice and reloads the page.
 *
 * Add a language: create assets/i18n/<code>.js that calls HyenaI18n.register('<code>', {...}) and add the code to
 * SUPPORTED below and to the language button in app.js.
 */
(function (root) {
  'use strict';
  var KEY = 'hyena-locale';
  var SUPPORTED = ['en', 'ko'];
  var catalogs = {};

  function pick() {
    try {
      var q = new URLSearchParams(location.search).get('lang');
      if (SUPPORTED.indexOf(q) >= 0) {
        try { localStorage.setItem(KEY, q); } catch (e) { /* private mode */ }
        return q;
      }
    } catch (e) { /* no URL support */ }
    try {
      var s = localStorage.getItem(KEY);
      if (SUPPORTED.indexOf(s) >= 0) return s;
    } catch (e) { /* storage blocked */ }
    return 'en';  // English unless a language was chosen with the button or ?lang=
  }

  var locale = pick();
  var has = Object.prototype.hasOwnProperty;

  function lookup(text) {
    var c = catalogs[locale];
    return c && has.call(c, text) ? c[text] : text;
  }

  function fill(text, fields) {
    return text.replace(/\{([0-9]+)\}/g, function (m, i) {
      return Number(i) < fields.length ? String(fields[Number(i)]) : m;
    });
  }

  function t(text) {
    return lookup(text);
  }

  function tf(text) {
    return fill(lookup(text), Array.prototype.slice.call(arguments, 1));
  }

  /* Text that comes from the server (rule titles, reasons, limits) is looked up as data: an exact catalog entry, or an
     * entry with {0}, {1}... placeholders that matches the text. Anything else is returned unchanged. */
  var patterns = {};

  function buildPatterns(code) {
    var index = {};
    var c = catalogs[code] || {};
    Object.keys(c).forEach(function (key) {
      var first = key.indexOf('{');
      if (first < 3 || key.indexOf('<') >= 0 || !/\{[0-9]+\}/.test(key)) return;
      var parts = key.split(/\{[0-9]+\}/).map(function (part) {
        return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      });
      var bucket = key.slice(0, 3).toLowerCase();
      (index[bucket] = index[bucket] || []).push({ re: new RegExp('^' + parts.join('([\\s\\S]+?)') + '$'), ko: c[key] });
    });
    patterns[code] = index;
  }

  function td(text) {
    var c = catalogs[locale];
    if (!c || typeof text !== 'string') return text;
    if (has.call(c, text)) return c[text];
    if (text.length < 8) return text;
    if (!patterns[locale]) buildPatterns(locale);
    var list = patterns[locale][text.slice(0, 3).toLowerCase()];
    if (!list) return text;
    for (var i = 0; i < list.length; i++) {
      var m = list[i].re.exec(text);
      if (m) return list[i].ko.replace(/\{([0-9]+)\}/g, function (all, n) { return m[Number(n) + 1] !== undefined ? m[Number(n) + 1] : all; });
    }
    return text;
  }

  function register(code, entries) {
    catalogs[code] = Object.assign(catalogs[code] || {}, entries);
    delete patterns[code];
    if (code === locale && root.document && document.readyState !== 'loading') translateDom(document);
  }

  function setLocale(code) {
    if (SUPPORTED.indexOf(code) < 0 || code === locale) return;
    try { localStorage.setItem(KEY, code); } catch (e) { /* private mode */ }
    location.reload();
  }

  var ATTRIBUTES = ['title', 'aria-label', 'placeholder', 'alt', 'content'];

  /* Static markup in index.html: replace text nodes and a few attributes whose whole text is a catalog key. */
  function translateDom(scope) {
    if (locale === 'en' || !catalogs[locale]) return;
    var c = catalogs[locale];
    var walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
    var node;
    while ((node = walker.nextNode())) {
      var parent = node.parentNode && node.parentNode.nodeName;
      if (parent === 'SCRIPT' || parent === 'STYLE') continue;
      var raw = node.nodeValue;
      var key = raw.trim();
      if (key && has.call(c, key)) node.nodeValue = raw.replace(key, c[key]);
    }
    var all = scope.querySelectorAll('[title],[aria-label],[placeholder],[alt],meta[name="description"]');
    for (var i = 0; i < all.length; i++) {
      for (var j = 0; j < ATTRIBUTES.length; j++) {
        var v = all[i].getAttribute(ATTRIBUTES[j]);
        if (v && has.call(c, v)) all[i].setAttribute(ATTRIBUTES[j], c[v]);
      }
    }
    if (document.title && has.call(c, document.title)) document.title = c[document.title];
  }

  root.HyenaI18n = {
    get locale() { return locale; },
    supported: SUPPORTED.slice(),
    t: t,
    tf: tf,
    td: td,
    register: register,
    setLocale: setLocale,
    translateDom: translateDom,
  };
  root.$t = t;
  root.$tf = tf;
  if (root.document) {
    document.documentElement.lang = locale;
    document.addEventListener('DOMContentLoaded', function () { translateDom(document); });
  }
})(typeof window !== 'undefined' ? window : globalThis);
