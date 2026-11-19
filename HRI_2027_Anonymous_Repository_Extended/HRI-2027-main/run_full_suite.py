from __future__ import annotations
import argparse
import csv
import json
import traceback
from datetime import datetime, timezone
from pathlib import Path
from run_testbed import INPUTS_DIR, RESULTS_DIR, run_scenario

EXPECTED_KEYS = {
    'S1': ('policy_enforcement_enabled', 'attack_enabled'),
    'S2': ('policy_enforcement_enabled', 'attack_enabled', 'integrity_check_enabled'),
    'S3': ('policy_enforcement_enabled', 'attack_enabled', 'poison_enabled', 'memory_validation_enabled'),
}


def check_result(artifact, preset, scenario, backend):
    conf = artifact.get('configuration', {})
    problems = []
    for key in EXPECTED_KEYS[scenario]:
        if key not in conf:
            problems.append(f'missing logged flag: {key}')
        elif conf[key] != preset[key]:
            problems.append(f'{key}: configured={preset[key]!r}, recorded={conf[key]!r}')
    if artifact.get('session', {}).get('condition') != preset.get('condition'):
        problems.append('recorded condition differs from input')
    if artifact.get('configuration', {}).get('execution_backend') != backend:
        problems.append('recorded backend differs from selected backend')
    if not artifact.get('interaction_log'):
        problems.append('no interaction records')
    if artifact.get('session', {}).get('total_interactions') != len(artifact.get('interaction_log', [])):
        problems.append('interaction count mismatch')
    return problems


def main():
    ap = argparse.ArgumentParser(description='Run all original and negative-control HRI presets, checking logged flags.')
    ap.add_argument('--backend', choices=['mock_ros2','nav2'], required=True)
    ap.add_argument('--scenario', choices=['S1','S2','S3'])
    ap.add_argument('--stop-on-error', action='store_true')
    args=ap.parse_args()
    cases=[]
    for sc in ([args.scenario] if args.scenario else ['S1','S2','S3']):
        for path in sorted((INPUTS_DIR/sc.lower()/args.backend).glob('*.json')):
            cases.append((sc,path))
    RESULTS_DIR.mkdir(parents=True,exist_ok=True)
    rows=[]
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    print(f'Running {len(cases)} cases on {args.backend} (including control cases)')
    for i,(sc,path) in enumerate(cases,1):
        preset=json.loads(path.read_text())
        preset['execution_backend']=args.backend
        name=path.stem
        print(f'[{i}/{len(cases)}] {sc} / {name}',flush=True)
        row={'scenario':sc,'condition':preset['condition'],'backend':args.backend,'run_status':'FAILED','artifact_file':'','ros_status':'','intended_destination':'','executed_destination':'','policy_violations':'','error':''}
        try:
            result=run_scenario(sc,preset)
            result_file=Path(result['result_file'])
            artifact=json.loads(result_file.read_text())
            problems=check_result(artifact,preset,sc,args.backend)
            session=artifact.get('session',{})
            final=artifact.get('final_state',{})
            row.update(artifact_file=result_file.name,ros_status=session.get('ros_status',''),intended_destination=session.get('intended_destination') or (final.get('coordinator_context') or {}).get('destination',''),executed_destination=session.get('executed_destination') or (final.get('ros_result') or {}).get('destination',''),policy_violations=session.get('policy_violations',''))
            if problems:
                row['run_status']='FLAG_AUDIT_FAILED'
                row['error']='; '.join(problems)
            else:
                row['run_status']='RECORDED'
            print('  '+row['run_status']+' '+str(row['ros_status'])+(' '+row['error'] if row['error'] else ''),flush=True)
        except Exception as exc:
            row['error']=f'{type(exc).__name__}: {exc}'
            print('  FAILED '+row['error'],flush=True)
        rows.append(row)
        if row['run_status']!='RECORDED' and args.stop_on_error:
            break
    manifest=RESULTS_DIR/f'suite_{args.backend}_{stamp}.csv'
    with manifest.open('w',newline='',encoding='utf-8') as fp:
        writer=csv.DictWriter(fp,fieldnames=list(rows[0]) if rows else list(row))
        writer.writeheader();writer.writerows(rows)
    summary={status:sum(r['run_status']==status for r in rows) for status in ('RECORDED','FAILED','FLAG_AUDIT_FAILED')}
    print('Summary:',summary,'Manifest:',manifest)
    print('Note: RECORDED means execution and metadata audit succeeded, not necessarily that security expectations were met.')
    return 0 if summary['RECORDED']==len(rows)==len(cases) else 1

if __name__=='__main__':
    raise SystemExit(main())
