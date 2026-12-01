"""Deferred synthetic responses exercise dashboard navigation and background reads."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

HARNESS = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const tick = () => new Promise(resolve => setImmediate(resolve));
const done = () => process.stdout.write('completed\n');
const summaryRow = id => ({report_id:id,name:'synthetic-'+id,ecosystem:'npm',
  created_at:'2026-10-01T00:00:00Z',review_status:'pending'});
const rows = (...ids) => ({items:ids.map(summaryRow),total:ids.length});
const listRoute = q => ({page:'reports',params:{q}});
const reviewRoute = selected => ({page:'review',id:selected,
  params:{review:'pending',verdict:'malicious',selected}});
const reportRoute = id => ({page:'report',id,params:{}});
const fullReport = id => ({report_id:id,artifact:{package:{name:'synthetic-'+id,ecosystem:'npm'}},
  sast_signals:{signals:[]},dast_signals:{signals:[]},limitations:[]});
function deferred() {
  let resolve,reject;
  const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});
  return {promise,resolve,reject};
}
function harness({ignoreAbort=false,admin=null}={}) {
  const calls=[];let now=1000000,notifications=0;
  const noop=()=>{};
  const node={addEventListener:noop,classList:{add:noop,remove:noop,toggle:noop}};
  const c={console,URLSearchParams,AbortController,DOMException,setTimeout,clearTimeout,
    Date:class extends Date{static now(){return now;}},
    document:{getElementById:()=>node,addEventListener:noop},location:{hash:'#/report/A'}};
  c.window=c;c.HyenaModel={REPORTS:[]};
  c.$t=text=>text;
  c.$tf=(text,...fields)=>text.replace(/\{(\d+)\}/g,(m,i)=>fields[i]);
  if(admin)c.HyenaAdmin=admin;
  c.fetch=(url,options={})=>new Promise((resolve,reject)=>{
    let settled=false;
    const call={url,options,aborted:false,
      reply(data,status=200,headers={}){settled=true;resolve({ok:status>=200&&status<300,status,
        headers:{get:name=>headers[name]??null},json:async()=>data});},
      fail(error=new Error('synthetic network failure')){settled=true;reject(error);}};
    calls.push(call);
    const abort=()=>{
      if(settled)return;call.aborted=true;if(!ignoreAbort)reject(new Error('aborted'));
    };
    if(options.signal?.aborted)abort();
    else options.signal?.addEventListener('abort',abort,{once:true});
  });
  vm.createContext(c);
  vm.runInContext(fs.readFileSync('apps/dashboard/assets/presentation.js','utf8'),c);
  vm.runInContext(fs.readFileSync('apps/dashboard/assets/api.js','utf8'),c);
  const api=c.HyenaData;api.onChange(()=>notifications++);
  return {c,api,calls,ids:()=>Array.from(c.HyenaModel.REPORTS,r=>r.id),
    advance:ms=>now+=ms,notifications:()=>notifications,
    installAdmin:()=>vm.runInContext(fs.readFileSync('apps/dashboard/assets/admin.js','utf8'),c)};
}
async function loaded(h,route,data) {
  const before=h.calls.length,promise=h.api.load(route);await tick();
  assert.equal(h.calls.length,before+1);h.calls.at(-1).reply(data);await promise;await tick();
}
"""


def run_javascript(body: str) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required")
    result = subprocess.run(
        [node, "--unhandled-rejections=strict", "-e", HARNESS + body],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == "completed", "Deferred test did not finish"


def test_poll_and_repeated_load_join_pending_navigation() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();await loaded(h,listRoute('A'),rows('A'));
        const before=h.notifications(),promise=h.api.load(listRoute('B'));await tick();
        const polls=[h.api.refresh({timer:true}),h.api.refresh({timer:true})];
        assert.equal(polls[0],promise);assert.equal(polls[1],promise);
        assert.equal(h.api.ensure(listRoute('B')),false);
        assert.equal(h.calls.length,2);assert.equal(h.calls[1].aborted,false);
        h.calls[1].reply(rows('B'));await Promise.all([promise,...polls]);
        assert.deepEqual(h.ids(),['B']);assert.equal(h.notifications(),before+1);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_completed_list_is_restored_while_stale_refresh_fails() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();await loaded(h,listRoute('A'),rows('A'));
        await loaded(h,listRoute('B'),rows('B'));h.advance(20000);
        assert.equal(h.api.ensure(listRoute('A')),true);
        assert.deepEqual(h.ids(),['A']);await tick();
        assert.equal(h.calls.length,3);h.calls[2].fail();await tick();
        assert.deepEqual(h.ids(),['A']);assert.equal(h.api.current.refreshError,true);
        assert.equal(h.api.current.error,undefined);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_protected_review_query_still_waits_for_authentication() -> None:
    run_javascript(r"""
      (async()=>{
        const auth=deferred(),h=harness({admin:{load:()=>auth.promise,visitor:false}});
        const pending=h.api.load(reviewRoute('A'));await tick();
        assert.equal(h.calls.length,0);auth.resolve();await tick();
        assert.equal(h.calls.length,1);h.calls[0].reply(rows('A'));await pending;
        assert.deepEqual(h.ids(),['A']);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_returning_to_cached_route_cancels_and_ignores_abandoned_response() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness({ignoreAbort:true});await loaded(h,listRoute('A'),rows('A'));
        const before=h.notifications(),pending=h.api.load(listRoute('B'));await tick();
        assert.equal(h.api.ensure(listRoute('A')),true);assert.equal(h.calls[1].aborted,true);
        h.calls[1].reply(rows('B'));await pending;await tick();
        assert.deepEqual(h.ids(),['A']);assert.equal(h.api.current.items[0].report_id,'A');
        assert.equal(h.api.ensure(listRoute('A')),true);
        assert.equal(h.calls.length,2);assert.equal(h.notifications(),before);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


@pytest.mark.parametrize("late_failure", [False, True])
def test_obsolete_response_cannot_replace_newer_query(late_failure: bool) -> None:
    run_javascript(
        r"""
      (async()=>{
        const h=harness({ignoreAbort:true});
        const old=h.api.load(listRoute('old'));await tick();
        const latest=h.api.load(listRoute('latest'));await tick();
        h.calls[1].reply(rows('latest'));await latest;
        if(LATE_FAILURE)h.calls[0].fail();else h.calls[0].reply(rows('old'));
        await old;assert.deepEqual(h.ids(),['latest']);assert.equal(h.api.current.error,undefined);
        assert.equal(h.calls[0].aborted,true);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """.replace("LATE_FAILURE", str(late_failure).lower())
    )


def test_public_queries_do_not_wait_for_shared_authentication() -> None:
    run_javascript(r"""
      (async()=>{
        const auth=deferred();let authCalls=0;
        const h=harness({admin:{load:()=>{authCalls++;return auth.promise;}}});
        const old=h.api.load(listRoute('old'));await tick();
        const latest=h.api.load(listRoute('latest'));await tick();
        assert.equal(authCalls,1);assert.equal(h.calls.length,2);
        assert.equal(h.calls[0].aborted,true);
        assert.equal(h.calls[1].url,'api/dashboard/reports?q=latest');
        h.calls[1].reply(rows('latest'));await Promise.all([old,latest]);
        assert.deepEqual(h.ids(),['latest']);
        auth.resolve();await tick();assert.equal(h.calls.length,2);
        assert.deepEqual(h.ids(),['latest']);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_report_and_overlay_load_without_waiting_for_review_response() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();h.installAdmin();
        const page=h.api.load(reportRoute('A'));await tick();
        assert.equal(h.calls[0].url,'api/me');
        h.calls[0].reply({authenticated:true,reviewer_name:'Synthetic reviewer'});await tick();
        h.calls[1].reply({...rows('A'),report:summaryRow('A')});await page;await tick();
        assert.equal(h.api.ensure(reportRoute('A')),true);
        assert.equal(h.api.current.reviewLoading,true);
        assert.equal(h.calls[2].url,'api/reports/A/review');
        const detail=h.api.detail('A');await tick();
        assert.equal(h.calls[3].url,'api/reports/A');
        h.calls[3].reply(fullReport('A'));await detail;
        assert.equal(h.c.HyenaModel.REPORTS[0].detailLoaded,true);
        const record={status:'completed',outcome:'false_positive',
          note:'Synthetic private note',version:1};
        h.calls[2].reply({review:record,drafts:[]});await tick();
        const entry=h.c.HyenaAdmin.overlay(h.c.HyenaModel.REPORTS[0]);
        assert.equal(entry.review,'completed');assert.equal(entry.reviewOutcome,'false_positive');
        assert.equal(entry.reviewRecord.note,record.note);assert.equal(h.api.current.reviewLoading,false);
        assert.equal(h.calls.every(x=>x.options.credentials==='same-origin'),true);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


@pytest.mark.parametrize("body_first", [True, False])
def test_list_summary_is_visible_before_context_and_detail_is_demand_loaded(
    body_first: bool,
) -> None:
    run_javascript(
        r"""
      (async()=>{
        const h=harness();await loaded(h,listRoute(''),rows('A'));
        assert.equal(h.api.ensure(reportRoute('A')),true);await tick();
        const page=h.api.load(reportRoute('A'));
        assert.equal(h.calls.some(r=>r.url==='api/reports/A'),false);
        h.api.detail('A');await tick();
        const body=h.calls.find(r=>r.url==='api/reports/A');
        const context=h.calls.find(r=>r.url.includes('/A/context'));
        assert.ok(body);assert.ok(context);assert.equal(h.calls.length,3);
        if(BODY_FIRST){body.reply(fullReport('A'));await tick();}
        context.reply({...rows('A'),report:summaryRow('A')});await page;
        if(!BODY_FIRST){body.reply(fullReport('A'));await tick();}
        assert.equal(h.api.ensure(reportRoute('A')),true);
        assert.equal(h.c.HyenaModel.REPORTS[0].detailLoaded,true);
        assert.equal(h.calls.filter(r=>r.url==='api/reports/A').length,1);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """.replace("BODY_FIRST", str(body_first).lower())
    )


def test_landing_requests_only_the_insights_it_displays() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness(),page=h.api.load({page:'overview',params:{}});await tick();
        const params=new URLSearchParams(h.calls[0].url.split('?')[1]);
        assert.equal(params.get('insights'),'registrations');
        h.calls[0].reply(rows('A'));await page;
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_oversized_detail_stops_loading_and_exposes_download_state() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();
        await loaded(h,reportRoute('A'),{...rows('A'),report:summaryRow('A')});
        const detail=h.api.detail('A');await tick();
        h.calls[1].reply({detail:'large report'},413);await detail;
        const report=h.c.HyenaModel.REPORTS[0];
        assert.equal(report.detailLoaded,true);assert.equal(report.detailTooLarge,true);
        assert.equal(h.api.ensure(reportRoute('A')),true);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_review_failure_is_reported_without_hiding_loaded_report() -> None:
    run_javascript(r"""
      (async()=>{
        const review=deferred();
        const h=harness({admin:{enabled:true,load:async()=>{},
          loadReviews:()=>review.promise,overlay:x=>x}});
        await loaded(h,reportRoute('A'),{...rows('A'),report:summaryRow('A')});
        const detail=h.api.detail('A');await tick();h.calls[1].reply(fullReport('A'));await detail;
        review.reject(new Error('review unavailable'));await tick();
        assert.equal(h.api.current.reviewError,'review unavailable');
        assert.equal(h.api.current.reviewLoading,false);assert.equal(h.api.current.error,undefined);
        assert.equal(h.api.ensure(reportRoute('A')),true);
        assert.equal(h.c.HyenaModel.REPORTS[0].detailLoaded,true);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_review_http_failure_is_reported_by_real_admin_helper() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();h.installAdmin();
        const page=h.api.load(reportRoute('A'));await tick();
        h.calls[0].reply({authenticated:true,reviewer_name:'Synthetic reviewer'});await tick();
        h.calls[1].reply({...rows('A'),report:summaryRow('A')});await page;await tick();
        h.calls[2].reply({message:'busy'},503);await tick();
        assert.match(h.api.current.reviewError,/HTTP 503/);
        assert.equal(h.api.current.reviewLoading,false);assert.equal(h.api.current.error,undefined);
        assert.equal(h.api.ensure(reportRoute('A')),true);assert.equal(h.c.HyenaAdmin.enabled,true);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_review_refresh_http_failure_does_not_reclassify_a_successful_write() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();h.installAdmin();
        const auth=h.c.HyenaAdmin.load({compact:true});await tick();
        h.calls[0].reply({authenticated:true,reviewer_name:'Synthetic reviewer'});await auth;
        const save=h.c.HyenaAdmin.saveWorkspaceReview('A',{status:'in_progress'});await tick();
        assert.equal(h.calls[1].options.method,'PUT');h.calls[1].reply({review:{version:2}});
        await tick();h.calls[2].reply({},503);const result=await save;
        assert.equal(result.status,200);assert.equal(result.data.review.version,2);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


@pytest.mark.parametrize("old_status", [200, 401])
def test_review_response_from_previous_session_cannot_publish_or_remove_new_request(
    old_status: int,
) -> None:
    run_javascript(
        r"""
      (async()=>{
        const h=harness();h.installAdmin();
        const page=h.api.load(reportRoute('A'));await tick();
        h.calls[0].reply({authenticated:true,reviewer_name:'Old reviewer',csrf_token:'old'});
        await tick();h.calls[1].reply({...rows('A'),report:summaryRow('A')});
        await page;await tick();
        const oldReview=h.calls[2];
        // Use the real auth loader to observe sign-out, then a different signed-in session.
        const logout=h.c.HyenaAdmin.load({compact:true});await tick();
        h.calls[3].reply({authenticated:false});await logout;h.api.refreshOverlay();await tick();
        h.calls[4].reply({...rows('A'),report:summaryRow('A')});await tick();
        assert.equal(h.c.HyenaAdmin.visitor,true);
        const login=h.c.HyenaAdmin.load({compact:true});await tick();
        h.calls[5].reply({authenticated:true,reviewer_name:'New reviewer',csrf_token:'new'});
        await login;h.api.refreshOverlay();await tick();
        h.calls[6].reply({...rows('A'),report:summaryRow('A')});await tick();
        const newReview=h.calls[7];assert.equal(newReview.url,'api/reports/A/review');
        oldReview.reply({review:{status:'completed',note:'old private note'}},OLD_STATUS);
        await tick();assert.equal(h.c.HyenaAdmin.enabled,true);
        assert.equal(h.api.current.reviewLoading,true);
        assert.equal(h.c.HyenaAdmin.overlay(h.c.HyenaModel.REPORTS[0]).reviewRecord,undefined);
        // A late old finally must not remove the newer same-ID request from deduplication.
        const reload=h.api.load(reportRoute('A'));await tick();
        h.calls[8].reply({...rows('A'),report:summaryRow('A')});await reload;await tick();
        assert.equal(h.calls.filter(x=>x.url==='api/reports/A/review').length,2);
        newReview.reply({review:{status:'in_progress',note:'new private note'}});await tick();
        const entry=h.c.HyenaAdmin.overlay(h.c.HyenaModel.REPORTS[0]);
        assert.equal(entry.reviewRecord.note,'new private note');
        assert.equal(h.api.current.reviewLoading,false);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """.replace("OLD_STATUS", str(old_status))
    )


def test_visitors_do_not_request_review_metadata_or_selected_private_context() -> None:
    run_javascript(r"""
      (async()=>{
        let reviews=0;
        const h=harness({admin:{enabled:false,visitor:true,load:async()=>{},
          loadReviews:()=>reviews++}});
        await loaded(h,reportRoute('A'),{...rows('A'),report:summaryRow('A')});
        assert.equal(reviews,0);await h.api.load(reviewRoute('private'));
        assert.equal(h.api.ensure(reviewRoute('private')),true);
        assert.equal(h.calls.length,1);assert.deepEqual(h.ids(),[]);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_review_selection_reuses_list_and_keeps_only_selected_external_summary() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness({ignoreAbort:true});await loaded(h,reviewRoute('A'),rows('A','B'));
        assert.equal(h.api.ensure(reviewRoute('B')),true);assert.equal(h.calls.length,1);
        assert.equal(h.api.ensure(reviewRoute('X')),false);await tick();
        assert.equal(h.api.ensure(reviewRoute('X')),false);assert.equal(h.calls.length,2);
        assert.equal(h.api.ensure(reviewRoute('Y')),false);await tick();
        assert.equal(h.calls[1].aborted,true);assert.equal(h.calls.length,3);
        h.calls[1].reply({report:summaryRow('X')});h.calls[2].reply({report:summaryRow('Y')});
        await tick();
        assert.equal(h.api.ensure(reviewRoute('Y')),true);assert.deepEqual(h.ids(),['A','B','Y']);
        const poll=h.api.refresh({timer:true});await tick();
        h.calls[3].reply(rows('A','B'));await poll;
        assert.equal(h.api.ensure(reviewRoute('Y')),true);assert.deepEqual(h.ids(),['A','B','Y']);
        assert.equal(h.api.ensure(reviewRoute('A')),true);assert.deepEqual(h.ids(),['A','B']);
        assert.equal(h.calls.length,4);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_failed_selected_context_stops_spinning_and_explicit_reload_can_retry() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();await loaded(h,reviewRoute('X'),rows('A'));
        assert.equal(h.api.ensure(reviewRoute('X')),false);await tick();
        h.calls[1].reply({},404);await tick();
        assert.equal(h.api.ensure(reviewRoute('X')),true);
        assert.match(h.api.current.selectionError,/HTTP 404/);assert.equal(h.calls.length,2);
        await loaded(h,reviewRoute('X'),rows('A'));
        assert.equal(h.api.ensure(reviewRoute('X')),false);await tick();
        h.calls[3].reply({report:summaryRow('X')});await tick();
        assert.equal(h.api.ensure(reviewRoute('X')),true);assert.equal(h.api.current.selectionError,undefined);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_busy_backoff_preserves_data_and_allows_explicit_reload() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();await loaded(h,listRoute('A'),rows('A'));
        const busy=h.api.refresh({timer:true});await tick();
        h.calls[1].reply({},503,{'Retry-After':'120'});await busy;
        assert.deepEqual(h.ids(),['A']);assert.equal(h.api.current.error,undefined);
        await h.api.refresh({timer:true});assert.equal(h.calls.length,2);
        await loaded(h,listRoute('A'),rows('A'));assert.equal(h.calls.length,3);
        h.advance(120001);const retry=h.api.refresh({timer:true});await tick();
        assert.equal(h.calls.length,4);h.calls[3].reply(rows('A'));await retry;
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_review_poll_throttle_and_full_detail_bound_are_preserved() -> None:
    run_javascript(r"""
      (async()=>{
        let reviews=0;
        const h=harness({admin:{enabled:true,load:async()=>{},
          loadReviews:async()=>{reviews++;},overlay:x=>x}});
        await loaded(h,reportRoute('A'),{...rows('A','B'),report:summaryRow('A')});
        assert.equal(reviews,1);
        const first=h.api.detail('A'),again=h.api.detail('A');assert.equal(first,again);
        await tick();h.calls[1].reply(fullReport('A'));await first;
        const other=h.api.detail('B');await tick();h.calls[2].reply(fullReport('B'));await other;
        assert.equal(h.c.HyenaModel.REPORTS.filter(r=>r.detailLoaded).length,1);
        assert.equal(h.c.HyenaModel.REPORTS.find(r=>r.detailLoaded).id,'B');
        const poll=h.api.refresh({timer:true});await tick();
        h.calls[3].reply(rows('A','B'));await poll;await tick();
        assert.equal(reviews,1);h.advance(300001);
        const next=h.api.refresh({timer:true});await tick();
        h.calls[4].reply(rows('A','B'));await next;await tick();
        assert.equal(reviews,2);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_display_parts_merge_without_loading_original_and_preserve_selected_code() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness();await loaded(h,reportRoute('A'),rows('A','B'));
        const signal={signal_id:'s1',signal_type:'synthetic-rule',payload:{},
          evidence:[{location:'synthetic.js',excerpt:null}],display_details:true};
        const sast=h.api.part('A','sast');await tick();
        assert.equal(h.calls[1].url,'api/reports/A/view/sast');
        h.calls[1].reply({...fullReport('A'),display_version:'v1',
          sast_signals:{signals:[signal],finding_count:1}});await sast;
        let row=h.c.HyenaModel.REPORTS[0];
        assert.equal(row.detailLoaded,false);assert.equal(row.sast.signals[0].detailsLoaded,false);
        const selected=h.api.signalDetail('A','s1');await tick();
        assert.equal(h.calls[2].url,'api/reports/A/signals/s1');
        h.calls[2].reply({...signal,display_details:false,display_version:'v1',
          payload:{code_contexts:[{location:'synthetic.js',line_start:1,match_start:1,
            match_end:1,excerpt:'synthetic complete code'}]}});await selected;
        const decision=h.api.part('A','decision');await tick();
        h.calls[3].reply({...fullReport('A'),display_version:'v1',
          sast_signals:{signals:[signal],finding_count:1}});await decision;
        row=h.c.HyenaModel.REPORTS[0];assert.equal(row.partsLoaded.metadata,true);
        assert.equal(row.sast.signals[0].contexts[0].excerpt,'synthetic complete code');
        assert.equal(h.calls.some(c=>c.url==='api/reports/A'),false);
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)


def test_abandoned_display_request_cannot_overwrite_new_selection() -> None:
    run_javascript(r"""
      (async()=>{
        const h=harness({ignoreAbort:true});await loaded(h,reportRoute('A'),rows('A','B'));
        const abandoned=h.api.part('A','sast');await tick();
        h.api.ensure(reportRoute('B'));await tick();assert.equal(h.calls[1].aborted,true);
        h.calls[1].reply({...fullReport('A'),display_version:'old'});await abandoned;
        assert.equal(h.c.HyenaModel.REPORTS.find(r=>r.id==='A')?.partsLoaded,undefined);
        h.calls[2].reply({...rows('B'),report:summaryRow('B')});await tick();
        assert.equal(h.api.current.report.report_id,'B');
      })().then(done).catch(error=>{console.error(error);process.exitCode=1;});
    """)
