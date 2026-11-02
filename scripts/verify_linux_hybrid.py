#!/usr/bin/env python3
"""Real Linux hybrid workflow, cookie handoff and same-browser recovery verifier."""
import json, os, subprocess, sys, time, uuid
from client import ROOT
from linux_verification import linux_host

def main():
    assert linux_host() and os.environ.get('WORKFLOW_LINUX_CGROUP_ROOT')
    os.umask(0o077)
    root=ROOT/'work'/('hybrid-fixture-'+uuid.uuid4().hex[:10]);root.mkdir()
    cli=os.environ.get('WORKFLOW_LINUX_CUA')
    runtime=os.environ.get('WORKFLOW_LINUX_BROWSER_RUNTIME')
    if not all((cli,runtime)):
        raise RuntimeError('WORKFLOW_LINUX_CUA and WORKFLOW_LINUX_BROWSER_RUNTIME must be configured')
    config=root/'browser-config.json'
    config.write_text(json.dumps({'CLI':cli,'Runtime':runtime}))
    log=(root/'fixture.log').open('w')
    fixture=subprocess.Popen([sys.executable,str(ROOT/'examples/hybridcatalog/server.py')],stdout=log,stderr=log)
    report={'scope':'Controlled Linux Cua preparation and fixed HTTP reads with scoped cookie handoff. Explicit synthetic DOM clicks; no Keyvault or production account proof.','checks':{}}
    checks=report['checks']
    try:
        time.sleep(.3);assert fixture.poll() is None,'Owned fixture failed to start'
        env=dict(os.environ,WORKFLOW_TEST_BINARY=str(ROOT/'workflow'),WORKFLOW_TEST_SPACES_CONFIG=str(config),WORKFLOW_TEST_INPUT_ROUTE='dom_event',WORKFLOW_TEST_SCOPED_COOKIES='1')
        subprocess.run([sys.executable,'scripts/verify_hybrid_product.py'],env=env,check=True,timeout=600)
        result=json.loads((ROOT/'outputs/scoped-hybrid-checks.json').read_text())
        assert result['status']=='passed' and result['credential_mode']=='scoped-cookie' and result['browser_runtime']=='spaces' and result['host_platform']=='linux'
        checks['real_linux_scoped_cookie_hybrid']=True
        for key in ['missing_ui_grant_rejected','missing_http_grant_rejected','foreign_policy_rejected','unvalidated_run_rejected','forged_outcome_rejected','unprepared_http_validation_rejected','agent_control_rejected','concurrent_job_rejected','wrong_identity_rejected','duplicate_cancel_joined','delegated_cli_job_get','delegated_mcp_job_get']:
            assert result[key];checks[key]=True
        assert result['routine_authenticated_job']['state']=='completed'
        assert result['mid_run_expiry']['job']['state']=='needs-sign-in'
        assert result['resumed_job']['state']=='completed'
        assert result['resumed_job']['id']==result['mid_run_expiry']['job']['id']
        assert result['resumed_capture']['process_id']==result['mid_run_expiry']['capture']['process_id']
        checks['expiry_and_same_browser_same_job_recovery']=True
        assert result['exhausted']['job']['state']=='failed' and result['exhausted']['job']['recovery_attempts']==3
        assert result['canceled']['job']['state']=='canceled'
        assert result['revoked']['job']['state']=='canceled' and not result['revoked']['schedule']['enabled']
        checks['bounded_recovery_cancellation_and_revocation']=True
        executions=[c['execution'] for c in result['validation']]
        executions += [result[key]['result']['execution'] for key in ['routine_authenticated_job','resumed_job','delegated_cli_execution','delegated_mcp_execution']]
        for execution in executions:
            assert execution['cgroup_limits_applied'] and execution['limits_applied'] and execution['child_exited'] and len(execution['namespaces'])==6 and not execution.get('monitor_error'),execution
        checks['kernel_limits_and_child_exit']=True
        checks['delegated_cli_and_mcp_execution']=all(result[k]['state']=='completed' for k in ['delegated_cli_execution','delegated_mcp_execution'])
        for key in ['exhausted','canceled','revoked']:
            assert result[key]['capture']['state'] in ('completed','interrupted','failed') and not result[key]['capture'].get('cleanup_error')
        checks['terminal_capture_cleanup']=True
        report.update(passed=all(checks.values()),verified_executions=len(executions),fresh_comparisons=len(result['validation']),state_directory=result['state_directory'])
    finally:
        fixture.terminate();fixture.wait(10);log.close()
        (ROOT/'outputs/linux-hybrid-product.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
