"""DAST reason codes and the older free-text errors read as Korean sentences."""

from tests.apps.test_dashboard_client_lifecycle import run_javascript


def test_reason_codes_and_recorded_errors_are_shown_in_korean() -> None:
    run_javascript(
        """
const h=harness();
const report=(dast,extra={})=>h.api.fromReport({...fullReport('A'),...extra,
  dast_signals:{signals:[],...dast}});
const read=dast=>report(dast).dast;
const skipped='DAST eligibility skipped: ';
let b=read({outcome:'skipped',error:skipped+'no_eligible_static_evidence',
  reason_code:'not_eligible',reason_details:['no_eligible_static_evidence']});
assert.equal(b.cause,
  'Not selected for dynamic analysis (No static evidence that calls for dynamic analysis)');
assert.equal(b.causeRecorded,skipped+'no_eligible_static_evidence');
// A report written before reason codes still reads.
b=read({outcome:'skipped',error:skipped+'sast_not_successful'});
assert.equal(b.cause,'Not selected for dynamic analysis (Static analysis incomplete)');
b=read({outcome:'partial',error:'npm_require_probe_failed_or_missing',
  reason_code:'probe_result_missing'});
assert.equal(b.cause,'The load probe ran but no result was recorded');
assert.equal(b.reasonCode,'probe_result_missing');
b=read({outcome:'partial',
  error:'linux: pypi_telemetry_incomplete:pcap:missing; windows: something new'});
assert.equal(b.cause,
  'linux: Some observations, such as packet capture, did not complete · windows: something new');
b=read({outcome:'failed',error:'an error nobody mapped'});
assert.equal(b.cause,'an error nobody mapped');
const limits=report({},{limitations:['dependencies_not_installed: E404(opencv)',
  'registry_requests_not_served: 3','package description']}).limitations;
assert.equal(JSON.stringify(Array.from(limits)),JSON.stringify([
  'Dependency install failed, so only the package was installed (E404(opencv))',
  'The dependency relay could not serve 3 requests',
  'package description']));
done();
"""
    )
