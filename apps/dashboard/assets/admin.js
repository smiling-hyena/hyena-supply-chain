/* Who is looking at the dashboard, and the write side: login popup, reviews, drafts.
 *
 * With administrator login on the server (/api/me answers with `authenticated`) there are
 * two modes. A visitor sees the whole dashboard read-only -- every package and report, and
 * each review's status -- and signs in from a popup; there is no login page. A signed-in
 * reviewer also records reviews, sees their history, and makes, edits, downloads and
 * submits drafts. With the old shared password, or offline, /api/me does not exist and the
 * screens stay as they were.
 *
 * Reviews live in the database beside the reports, not inside them; they are laid over
 * the report list here (overlay). Drafts are built by the server from the stored report
 * and the reviewer's summary -- no language model -- and nothing is sent to a registry:
 * a person opens the registry's page, submits there, and records that here.
 */
(function (root) {
  'use strict';
  const e = x => String(x ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const STATUS = { pending: $t('Awaiting review'), in_progress: $t('In review'), completed: $t('Review done') };
  const OUTCOME = { confirmed_malicious: $t('Confirm malicious'), false_positive: $t('False positive'), inconclusive: $t('Undecidable') };
  const TARGET = { npm: $t('npm malicious package report'), pypi: $t('PyPI malicious package report'), openssf: 'OpenSSF malicious-packages' };
  const TARGET_NOTE = { npm: $t('Description to paste into the report form on the npm package page'), pypi: $t('Description to paste into the report form on the PyPI project page'), openssf: $t('The details field of the OSV JSON. Download the file and submit it as a PR') };
  const DRAFT_STATE = { draft: $t('Draft'), submitted: $t('Submitted'), blocked: $t('Editing and submitting blocked') };
  const NAME_KEY = 'hyena-reviewer-name';
  const time = x => { if (!x) return $t('No information'); const d = new Date(x); return Number.isFinite(d.getTime()) ? d.toLocaleString('ko-KR', { timeZone: 'Asia/Seoul', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }) : $t('No information'); };

  // mode: 'legacy' (no administrator login on the server), 'visitor', 'signed'.
  const state = { mode: 'loading', me: null, reviews: {} };
  const dialog = () => document.getElementById('dialog');
  let view = null; // what the dialog shows: {kind, reportId, report, draftView?, compare?}

  async function call(method, url, body) {
    const session = state.me;
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET' && state.me) headers['X-CSRF-Token'] = state.me.csrf_token;
    const res = await fetch(url, { method, credentials: 'same-origin', headers, body: body === undefined ? undefined : JSON.stringify(body) });
    if (res.status === 401 && state.mode === 'signed' && state.me === session) { state.mode='visitor';state.reviews={};root.HyenaData?.refreshOverlay?.();loginDialog('login', $t('Your login session has expired. Log in again')); throw new Error($t('Your login session has expired')); }
    let data = null;
    try { data = await res.json(); } catch { data = null; }
    return { status: res.status, data: data || {} };
  }

  function toast(text) {
    const t = document.getElementById('toast'); if (!t) return;
    t.textContent = text; t.classList.add('visible'); setTimeout(() => t.classList.remove('visible'), 2800);
  }

  function changed() { root.HyenaData?.refreshOverlay?.(); }

  async function load({compact=false} = {}) {
    const previousSession=state.me;
    let me;
    try { me = await call('GET', 'api/me'); } catch { if(state.me===previousSession)state.mode='visitor';return; }
    if(state.me!==previousSession)return;
    // No administrator login on this server: every report, read-only, as before.
    if (me.status !== 200 || typeof me.data.authenticated !== 'boolean') {state.mode=me.status===404?'legacy':'visitor';return;}
    state.me = me.data;
    state.reviews = {};
    if (me.data.authenticated && !me.data.password_change_required && me.data.reviewer_name) {
      state.mode = 'signed';
      if (!compact) await loadReviews();
      return;
    }
    state.mode = 'visitor';
    // Status and outcome only; the server leaves out names, notes and drafts.
    if (!compact) await loadReviews();
    // Half-way through signing in (temporary password, no reviewer name yet): carry on.
    if (me.data.authenticated) setTimeout(() => loginDialog(me.data.password_change_required ? 'password' : 'name'), 0);
    else if (location.hash === '#login') setTimeout(() => { history.replaceState(null, '', '#/overview'); loginDialog('login'); }, 0);
  }

  async function loadReviews(reportId, {strict=false} = {}) {
    const id = reportId || view?.reportId || (location.hash.match(/^#\/report\/([^?]+)/)||[])[1];
    if (state.mode !== 'signed' || !id) return;
    const session = state.me;
    const r = await call('GET', 'api/reports/'+encodeURIComponent(id)+'/review');
    if (state.mode !== 'signed' || state.me !== session) return;
    // Background reads report failures; a refresh after a successful write must
    // not change that write's outcome.
    if (strict && r.status !== 200) throw new Error((r.data.message || $t('Could not load the review record'))+' (HTTP '+r.status+')');
    if (r.status === 200) {
      if (r.data.review) state.reviews[id] = {...r.data.review, drafts:r.data.drafts};
      else delete state.reviews[id];
      const entry=root.HyenaModel?.REPORTS.find(x=>x.id===id);
      if(entry&&r.data.review){entry.review=r.data.review.status;entry.reviewOutcome=r.data.review.outcome;}
    }
  }

  function overlay(entry) {
    if (state.mode === 'legacy' || !entry) return entry;
    const rec = state.reviews[entry.id];
    if (rec) { if(!entry.reviewsFromServer){entry.review = rec.status; entry.reviewOutcome = rec.outcome;} entry.reviewRecord = rec; }
    return entry;
  }

  function headerHtml() {
    if (state.mode === 'visitor') return $t('<button class="button small primary admin-login" data-admin="login">Log in</button>');
    if (state.mode !== 'signed') return '';
    return $tf('<button class="button small admin-name" data-admin="rename" title="Change reviewer name">Reviewer {0} ✎</button><button class="button small" data-admin="logout">Log out</button>', e(state.me.reviewer_name));
  }

  function panelHtml(r) {
    const rec = state.reviews[r.id];
    const drafts = rec?.drafts || [];
    const confirmed = rec?.outcome === 'confirmed_malicious';
    const status = rec ? `${e(STATUS[rec.status] || rec.status)}${rec.outcome ? ' · ' + e(OUTCOME[rec.outcome] || rec.outcome) : ''}` : $tf('{0} · no record', e(STATUS[r.review] || $t('Awaiting review')));
    return $tf('<section class="admin-review" aria-label="Review record">\n      <div class="admin-review-head"><h3>Review record</h3><span class="admin-pill {0}">{1}</span></div>\n      {2}\n      {3}\n      <div class="admin-actions">\n        <button class="button" data-admin="review" data-report="{4}">Record review</button>\n        <button class="button {5}" data-admin="new-draft" data-report="{6}" {7}>Create report</button>\n      </div>\n      {8}\n    </section>', confirmed ? 'danger' : rec?.outcome === 'false_positive' ? 'muted' : '', status, rec ? `<p class="admin-meta">${e(rec.reviewer_name)} · ${time(rec.updated_at)}</p>${rec.note ? `<p class="admin-note">${e(rec.note)}</p>` : ''}` : $t('<p class="admin-meta">No review record yet. Review results are saved in a separate review record</p>'), drafts.length ? `<ul class="admin-drafts">${drafts.map(d => `<li><button class="text-link" data-admin="open-draft" data-report="${e(r.id)}" data-draft="${e(d.id)}">${e(TARGET[d.target] || d.target)}</button><span class="admin-pill ${d.state === 'submitted' ? 'danger' : ''}">${e(DRAFT_STATE[d.state] || d.state)}</span></li>`).join('')}</ul>` : '', e(r.id), confirmed ? 'danger' : '', e(r.id), confirmed ? '' : $t('disabled title="Available after the review result is saved as confirmed malicious"'), !confirmed && rec?.outcome ? $tf('<p class="admin-blocked">The review result is "{0}", so a report cannot be created. The analysis verdict is kept and the package is excluded from reporting</p>', e(OUTCOME[rec.outcome] || rec.outcome)) : '');
  }

  function openDialog(title, body, wide = true) {
    const d = dialog();
    d.innerHTML = $tf('<div class="dialog-head"><h2 id="dialog-title">{0}</h2><button class="icon-button" data-action="close-dialog" aria-label="Close dialog">✕</button></div><div class="dialog-body admin-dialog">{1}</div>', e(title), body);
    d.classList.toggle('admin-wide', wide);
    d.classList.toggle('admin-narrow', !wide);
    if (!d.open) d.showModal();
  }
  dialog()?.addEventListener('close', () => { dialog().classList.remove('admin-wide', 'admin-narrow'); view = null; });

  function problemsHtml(data) {
    const list = Array.isArray(data.problems) ? data.problems : [];
    if (!data.message && !list.length) return '';
    const reason = { 'locked line changed': $t('A locked line was changed'), 'private material': $t('Content that must not be published (tokens, internal paths, private addresses, etc.)'), 'control character': $t('Invisible control character'), 'too long': $t('Too long'), 'empty summary': $t('The summary is empty'), 'no cited observation left': $t('All cited observations were deleted'), 'reserved heading': $t('The summary cannot contain heading text') };
    return `<div class="admin-error" role="alert"><strong>${e(data.message || $t('Could not save'))}</strong>${list.length ? `<ul>${list.map(p => `<li>${p.line ? e(p.line) + $t(' (line) · ') : ''}${e(reason[p.reason] || p.reason)}${p.expected ? $tf(' · original: <code>{0}</code>', e(p.expected)) : ''}</li>`).join('')}</ul>` : ''}</div>`;
  }

  // --- Reviewer name, logout ----------------------------------------------------------

  function renameDialog(message) {
    openDialog($t('Reviewer name'), $tf('<p>The admin account is shared by the team. This name is shown on review records and drafts saved from this browser. Names on existing records do not change</p>\n      <label class="admin-field" for="admin-name">Name (2-20 characters)<input id="admin-name" maxlength="20" value="{0}"></label>\n      {1}\n      <div class="admin-actions"><button class="button primary" data-admin="save-name">Save</button></div>', e(state.me.reviewer_name || ''), message ? problemsHtml({ message }) : ''));
    document.getElementById('admin-name')?.focus();
  }

  async function saveName() {
    const name = document.getElementById('admin-name').value.trim();
    const r = await call('PUT', 'api/me/reviewer-name', { name });
    if (r.status !== 200) return renameDialog(r.data.message);
    state.me.reviewer_name = r.data.reviewer_name;
    try { localStorage.setItem(NAME_KEY, r.data.reviewer_name); } catch {}
    dialog().close(); toast($t('Reviewer name changed. It applies to later records')); changed();
  }

  async function logout() {
    await call('POST', 'api/auth/logout').catch(() => null);
    finishSignIn();
  }

  // --- Login popup --------------------------------------------------------------------

  const NAME_KEY_LOGIN = 'hyena-reviewer-name';
  let typedPassword = '';

  function finishSignIn() {
    history.replaceState(null, '', '#/overview');
    location.reload();
  }

  function loginDialog(step, message) {
    view = { kind: 'login', step };
    const min = state.me?.password_min_length || 16;
    const [nameMin, nameMax] = state.me?.reviewer_name_limits || [2, 20];
    const error = message ? problemsHtml({ message }) : '';
    if (step === 'password') {
      openDialog($t('Set a new password'), $tf('<p class="admin-meta">You logged in with a temporary password. Set a new password to continue. Changing the password ends all other sessions logged in to this account</p>\n        <form id="admin-password-form" class="admin-dialog">\n          <label class="admin-field" for="admin-current">Temporary password<input id="admin-current" type="password" autocomplete="current-password" required value="{0}"></label>\n          <label class="admin-field" for="admin-new">New password (at least {1} characters)<input id="admin-new" type="password" autocomplete="new-password" minlength="{2}" required></label>\n          <label class="admin-field" for="admin-confirm">Confirm new password<input id="admin-confirm" type="password" autocomplete="new-password" minlength="{3}" required></label>\n          {4}\n          <div class="admin-actions"><button class="button primary" type="submit">Change password</button></div>\n        </form>', e(typedPassword), min, min, min, error), false);
      document.getElementById(typedPassword ? 'admin-new' : 'admin-current')?.focus();
      return;
    }
    if (step === 'name') {
      let saved = ''; try { saved = localStorage.getItem(NAME_KEY_LOGIN) || ''; } catch {}
      openDialog($t('Reviewer name'), $tf('<p class="admin-meta">The admin account is shared by the team. Enter the name to show on review records. You can change it any time by selecting the name at the top right</p>\n        <form id="admin-name-form" class="admin-dialog">\n          <label class="admin-field" for="admin-reviewer-name">Name to show on review records ({0}-{1} characters)<input id="admin-reviewer-name" maxlength="{2}" required value="{3}"></label>\n          {4}\n          <div class="admin-actions"><button class="button primary" type="submit">Start</button></div>\n        </form>', nameMin, nameMax, nameMax, e(saved), error), false);
      document.getElementById('admin-reviewer-name')?.focus();
      return;
    }
    openDialog($t('Admin login'), $tf('<p class="admin-meta">After logging in, admins can manage review records and report drafts. Accounts are issued by the operator. Sign-up is not supported</p>\n      <form id="admin-login-form" class="admin-dialog">\n        <label class="admin-field" for="admin-username">Username<input id="admin-username" autocomplete="username" required></label>\n        <label class="admin-field" for="admin-password">Password<input id="admin-password" type="password" autocomplete="current-password" required></label>\n        {0}\n        <div class="admin-actions"><button class="button primary" type="submit">Log in</button></div>\n      </form>', error), false);
    document.getElementById('admin-username')?.focus();
  }

  function busy(form, on) { form.querySelectorAll('button,input').forEach(n => { n.disabled = on; }); }

  document.addEventListener('submit', async ev => {
    const form = ev.target;
    if (!(form instanceof HTMLFormElement) || !['admin-login-form', 'admin-password-form', 'admin-name-form'].includes(form.id)) return;
    ev.preventDefault();
    busy(form, true);
    try {
      if (form.id === 'admin-login-form') {
        const password = document.getElementById('admin-password').value;
        const r = await call('POST', 'api/auth/login', { username: document.getElementById('admin-username').value.trim(), password });
        if (r.status !== 200) return loginDialog('login', r.data.message || $t('Could not log in'));
        state.me = { ...(state.me || {}), csrf_token: r.data.csrf_token };
        if (r.data.password_change_required) { typedPassword = password; return loginDialog('password'); }
        const me = await call('GET', 'api/me');
        state.me = { ...state.me, ...me.data };
        if (!me.data.reviewer_name) return loginDialog('name');
        return finishSignIn();
      }
      if (form.id === 'admin-password-form') {
        if (document.getElementById('admin-new').value !== document.getElementById('admin-confirm').value) return loginDialog('password', $t('The new password and the confirmation do not match'));
        const r = await call('POST', 'api/auth/password', { current: document.getElementById('admin-current').value, new: document.getElementById('admin-new').value });
        if (r.status !== 200) return loginDialog('password', r.data.message || $t('Could not change the password'));
        typedPassword = '';
        return loginDialog('name');
      }
      const name = document.getElementById('admin-reviewer-name').value.trim();
      const r = await call('PUT', 'api/me/reviewer-name', { name });
      if (r.status !== 200) return loginDialog('name', r.data.message || $t('Could not save the name'));
      try { localStorage.setItem(NAME_KEY_LOGIN, name); } catch {}
      return finishSignIn();
    } catch (err) {
      toast(String(err && err.message || $t('Could not connect to the server')));
    } finally {
      if (form.isConnected) busy(form, false);
    }
  });

  // --- Review -------------------------------------------------------------------------

  async function reviewDialog(reportId, message) {
    const r = await call('GET', `api/reports/${encodeURIComponent(reportId)}/review`);
    if (r.status !== 200) return toast($t('Could not load the review record'));
    const rec = r.data.review;
    const current = rec?.status || 'in_progress';
    view = { kind: 'review', reportId, version: rec ? rec.version : null };
    openDialog($t('Review record'), $tf('\n      <label class="admin-field" for="admin-status">Review status<select id="admin-status">{0}</select></label>\n      <fieldset class="admin-field admin-outcomes" id="admin-outcomes" {1}><legend>Review result (when review is done)</legend>\n        {2}\n      </fieldset>\n      <label class="admin-field" for="admin-note">Note (internal record, not included in report drafts or the public view)<textarea id="admin-note" rows="3" maxlength="2000">{3}</textarea></label>\n      <p class="admin-meta">Reviewer: <strong>{4}</strong> (change the name at the top right)</p>\n      {5}\n      <div class="admin-actions"><button class="button primary" data-admin="save-review">Save review</button></div>\n      <h3 class="admin-subhead">History</h3>\n      {6}', Object.entries(STATUS).map(([k, v]) => `<option value="${k}" ${k === current ? 'selected' : ''}>${v}</option>`).join(''), current === 'completed' ? '' : 'disabled', Object.entries(OUTCOME).map(([k, v]) => `<label><input type="radio" name="admin-outcome" value="${k}" ${rec?.outcome === k ? 'checked' : ''}> ${v}</label>`).join(''), e(rec?.note || ''), e(state.me.reviewer_name), message ? problemsHtml({ message }) : '', r.data.events.length ? $tf('<ol class="admin-history">{0}</ol><p class="admin-meta">The reviewer name is typed in by the logged-in user and does not vouch for the reviewer\'s identity</p>', r.data.events.map(ev => `<li><time>${time(ev.at)}</time><span>${e(ev.reviewer_name)} · ${ev.action === 'review' ? `${e(STATUS[ev.from_status] || ev.from_status || $t('none recorded'))}${ev.from_outcome ? ' · ' + e(OUTCOME[ev.from_outcome]) : ''} → <b>${e(STATUS[ev.to_status] || ev.to_status)}${ev.to_outcome ? ' · ' + e(OUTCOME[ev.to_outcome]) : ''}</b>` : ev.action === 'hide' ? $t('Unpublished') : $t('Republished')}</span><small>${e(ev.ip || '')}</small></li>`).join('')) : $t('<p class="admin-meta">No history</p>')));
  }

  async function saveReview() {
    const status = document.getElementById('admin-status').value;
    const outcome = status === 'completed' ? (document.querySelector('input[name="admin-outcome"]:checked')?.value || null) : null;
    const note = document.getElementById('admin-note').value;
    const r = await call('PUT', `api/reports/${encodeURIComponent(view.reportId)}/review`, { status, outcome, note, version: view.version });
    if (r.status === 409) return reviewDialog(view.reportId, r.data.message);
    if (r.status !== 200) return reviewDialog(view.reportId, r.data.message || $t('Could not save'));
    await loadReviews(); dialog().close(); toast($t('Review saved')); changed();
  }

  // --- Drafts -------------------------------------------------------------------------

  function targetsFor(report) { return report?.ecosystem === 'pypi' ? ['pypi', 'openssf'] : ['npm', 'openssf']; }

  // "Create report": the draft for the package's registry opens straight away, with a
  // summary the server writes from the cited observations. An open draft is reopened.
  async function startDraft(reportId, target) {
    const report = (root.HyenaModel?.REPORTS || []).find(x => x.id === reportId);
    const chosen = target || targetsFor(report)[0];
    const open = (state.reviews[reportId]?.drafts || []).find(d => d.target === chosen && d.state !== 'submitted');
    if (open) return openDraft(reportId, open.id);
    const r = await call('POST', `api/reports/${encodeURIComponent(reportId)}/drafts`, { target: chosen });
    if (r.status !== 200 && r.status !== 201) {
      openDialog($t('Report'), problemsHtml(r.data.message ? r.data : { message: $t('Could not create the draft') }));
      return;
    }
    await loadReviews(); changed();
    showDraft(reportId, r.data);
  }

  async function openDraft(reportId, draftId) {
    const r = await call('GET', `api/reports/${encodeURIComponent(reportId)}/drafts/${encodeURIComponent(draftId)}`);
    if (r.status !== 200) return toast($t('Could not load the draft'));
    showDraft(reportId, r.data);
  }

  function marksHtml(data) {
    if (!Array.isArray(data.marks)) return $t('<p class="admin-meta">The base template changed, so it cannot be compared with the original</p>');
    const label = { locked: $t('🔒 Locked'), summary: $t('Summary'), changed: $t('Changed'), added: $t('Added'), removed: $t('Deleted'), same: '' };
    return `<div class="admin-marks">${data.marks.map(m => `<div class="mark ${e(m.mark)}"><i>${label[m.mark] ?? ''}</i><span>${e(m.text) || ' '}</span></div>`).join('')}</div>`;
  }

  function showDraft(reportId, data, message) {
    const d = data.draft;
    view = { kind: 'draft', reportId, data, compare: view?.kind === 'draft' ? view.compare : false };
    const counts = Array.isArray(data.marks) ? data.marks.reduce((acc, m) => { acc[m.mark] = (acc[m.mark] || 0) + 1; return acc; }, {}) : null;
    const editable = d.state === 'draft';
    const base = `api/reports/${encodeURIComponent(reportId)}/drafts/${encodeURIComponent(d.id)}`;
    const history = (data.events || []).map(ev => `<li><time>${time(ev.at)}</time><span>${e(ev.actor)} · ${e({ created: $t('Created'), saved: $t('Saved'), reverted: $t('Restored to original'), submitted: $t('Recorded as submitted'), blocked: $t('Editing and submitting blocked'), unblocked: $t('Editing and submission allowed'), follow_up: $t('Follow-up draft') }[ev.action] || ev.action)}${ev.edit_reason ? ' · ' + e(ev.edit_reason) : ''}</span><small>${e(ev.ip || '')}</small></li>`).join('');
    openDialog($tf('{0} · Report', TARGET[d.target] || d.target), $tf('\n      <div class="admin-editor-tabs" role="tablist" aria-label="Report destination">{0}</div>\n      <p class="admin-meta">The draft is generated automatically from the report data and the cited observation records. No language model is used. Check the generated summary and edit what is needed.</p>\n      <div class="admin-draft-head"><span class="admin-pill {1}">{2}</span><span class="admin-meta">Saved {3} · {4}{5}</span>\n        {6}</div>\n      {7}\n      {8}\n      <label class="admin-field" for="admin-draft-summary">Public summary (shown on the public screen)<textarea id="admin-draft-summary" rows="3" maxlength="400" {9}>{10}</textarea></label>\n      <div class="admin-editor-tabs" role="tablist"><button role="tab" aria-selected="{11}" data-admin="editor-mode" data-mode="edit">{12}</button><button role="tab" aria-selected="{13}" data-admin="editor-mode" data-mode="compare">Compare with original</button></div>\n      {14}\n      <p class="admin-meta">🔒 Locked lines: {15} · Package, version, registry, SHA-256{16} items are report data, so a draft that changes them cannot be saved. You can see the locked lines in "Compare with original".</p>\n      {17}\n      {18}\n      <div class="admin-actions">\n        {19}\n        <button class="button" data-admin="copy-draft">Copy</button>\n        <a class="button" href="{20}/download" download>Download file</a>\n        <a class="button" href="{21}" target="_blank" rel="noopener noreferrer">Open report page ↗</a>\n        {22}\n      </div>\n      {23}\n      {24}', targetsFor((root.HyenaModel?.REPORTS || []).find(x => x.id === reportId)).map(t => `<button role="tab" aria-selected="${t === d.target}" data-admin="switch-target" data-target="${t}" title="${e(TARGET_NOTE[t])}" ${t === d.target ? 'disabled' : ''}>${e(TARGET[t])}</button>`).join(''), d.state === 'submitted' ? 'danger' : '', e(DRAFT_STATE[d.state] || d.state), time(d.updated_at), e(d.updated_by), d.follows_draft_id ? $t(' · Follow-up draft') : '', counts ? $tf('<span class="admin-meta">Compare with original: changed {0} · added {1} · removed {2} · locked {3}</span>', counts.changed || 0, counts.added || 0, counts.removed || 0, counts.locked || 0) : '', d.state === 'blocked' ? $t('<p class="admin-blocked">The review outcome changed from confirmed malicious to another state, so this draft cannot be edited or submitted. Save the review outcome as confirmed malicious again to allow editing and submission.</p>') : '', d.state === 'submitted' ? $tf('<p class="admin-submitted"><strong>{0} {1} recorded this as submitted.</strong> A draft recorded as submitted cannot be edited.{2}</p>', time(d.submitted_at), e(d.submitted_by), d.external_ref ? $t(' Reference: ') + e(d.external_ref) : '') : '', editable ? '' : 'readonly', e(d.public_summary), !view.compare, editable ? $t('Changed') : $t('body'), !!view.compare, view.compare ? marksHtml(data) : `<textarea id="admin-draft-body" class="admin-body" rows="18" spellcheck="false" ${editable ? '' : 'readonly'}>${e(d.body)}</textarea>`, data.locked.length, d.target === 'openssf' ? '' : $t(', detector, reporter'), editable ? $tf('<label class="admin-field" for="admin-edit-reason">Edit reason (internal record, not included in the draft)<input id="admin-edit-reason" maxlength="500" value="{0}"></label>', e(d.edit_reason || '')) : '', message ? problemsHtml(message) : '', editable ? $t('<button class="button" data-admin="revert-draft">Revert to original</button><button class="button primary" data-admin="save-draft">Save draft</button>') : '', e(base), e(data.open_url), d.state === 'submitted' ? $t('<button class="button" data-admin="follow-up">Follow-up draft</button>') : '', editable ? $t(`<div class="admin-submit"><label class="admin-field" for="admin-external-ref">Reference number or link at the destination (optional)<input id="admin-external-ref" maxlength="500"></label><button class="button danger" data-admin="submit-draft">Record as submitted</button><p class="admin-meta">Click this after you submit directly on the destination site. This button does not send the report. Once recorded as submitted, the draft can no longer be edited and is published on the public screen.</p></div>`) : '', history ? $tf('<h3 class="admin-subhead">History</h3><ol class="admin-history">{0}</ol>', history) : ''));
  }

  async function saveDraft() {
    const d = view.data.draft;
    const body = document.getElementById('admin-draft-body')?.value ?? d.body;
    const payload = { body, public_summary: document.getElementById('admin-draft-summary').value, edit_reason: document.getElementById('admin-edit-reason')?.value || null, version: d.version };
    const r = await call('PUT', `api/reports/${encodeURIComponent(view.reportId)}/drafts/${encodeURIComponent(d.id)}`, payload);
    if (r.status !== 200) {
      const keep = { ...view.data, draft: { ...d, body, public_summary: payload.public_summary, edit_reason: payload.edit_reason } };
      return showDraft(view.reportId, keep, r.data);
    }
    toast($t('Draft saved')); showDraft(view.reportId, r.data);
  }

  async function draftAction(action, extra) {
    const d = view.data.draft;
    const r = await call('POST', `api/reports/${encodeURIComponent(view.reportId)}/drafts/${encodeURIComponent(d.id)}/${action}`, extra);
    if (r.status !== 200 && r.status !== 201) return showDraft(view.reportId, view.data, r.data);
    await loadReviews(); changed(); showDraft(view.reportId, r.data);
    return r;
  }

  async function copyDraft() {
    const text = document.getElementById('admin-draft-body')?.value ?? view.data.draft.body;
    try { await navigator.clipboard.writeText(text); toast($t('Draft copied')); } catch { toast($t('Copying was not allowed. Select the text and copy it manually')); }
  }

  document.addEventListener('change', ev => {
    if (ev.target instanceof HTMLSelectElement && ev.target.id === 'admin-status') {
      document.getElementById('admin-outcomes').disabled = ev.target.value !== 'completed';
    }
  });

  document.addEventListener('click', ev => {
    const t = ev.target instanceof Element ? ev.target.closest('[data-admin]') : null;
    if (!t || state.mode === 'legacy' || t.disabled) return;
    const report = t.dataset.report;
    const run = {
      login: () => loginDialog('login'),
      rename: () => renameDialog(),
      'save-name': saveName,
      logout,
      review: () => reviewDialog(report),
      'save-review': saveReview,
      'new-draft': () => startDraft(report),
      'switch-target': () => startDraft(view.reportId, t.dataset.target),
      'open-draft': () => openDraft(report, t.dataset.draft),
      'editor-mode': () => {
        if (view?.kind !== 'draft') return;
        const body = document.getElementById('admin-draft-body');
        if (body && view.data.draft.state === 'draft') view.data.draft.body = body.value;
        view.compare = t.dataset.mode === 'compare'; showDraft(view.reportId, view.data);
      },
      'save-draft': saveDraft,
      'revert-draft': () => { if (confirm($t('Discard your edits and revert to the original?'))) draftAction('revert', { version: view.data.draft.version }).then(r => r && toast($t('Reverted to the original'))); },
      'copy-draft': copyDraft,
      'submit-draft': () => {
        if (!confirm($t('Did you submit this draft on the destination site? Once recorded as submitted, the draft can no longer be edited and is published on the public page'))) return;
        const external = document.getElementById('admin-external-ref').value || null;
        draftAction('submit', { body_sha256: view.data.draft.body_sha256, external_ref: external }).then(r => r && toast($t('Recorded as submitted')));
      },
      'follow-up': () => draftAction('follow-up', {}).then(r => r && toast($t('Follow-up draft created'))),
    }[t.dataset.admin];
    if (run) { ev.preventDefault(); Promise.resolve(run()).catch(err => toast(String(err && err.message || err))); }
  });

  root.HyenaAdmin = {
    get enabled() { return state.mode === 'signed'; },
    get visitor() { return state.mode === 'visitor'||state.mode === 'loading'; },
    load, loadReviews, overlay, headerHtml, panelHtml,
    async reviewDetails(id) {
      if(state.mode!=='signed')throw new Error($t('Login required'));
      const result=await call('GET',`api/reports/${encodeURIComponent(id)}/review`);
      if(result.status!==200)throw new Error(result.data.message||$t('Could not load the review record'));
      return result.data;
    },
    async saveWorkspaceReview(id, payload) {
      if(state.mode!=='signed')throw new Error($t('Login required'));
      const result=await call('PUT',`api/reports/${encodeURIComponent(id)}/review`,payload);
      if(result.status===200)await loadReviews(id);
      return result;
    },
  };
})(typeof window !== 'undefined' ? window : globalThis);
