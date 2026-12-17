#!/usr/bin/env python3
"""RedWolf 7.0A: offline detector over existing public JSON snapshots."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT = {'cvss_min': 9.0, 'epss_min': 0.70, 'max_history': 2000}

def read(path, required=False):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        if required:
            raise RuntimeError(f'Missing or invalid required snapshot {path}: {exc}') from exc
        return None

def detect(data_dir, state_path, config_path, bootstrap=False):
    cfg = {**DEFAULT, **(read(config_path) or {})}
    cvss_min = float(cfg['cvss_min']); epss_min = float(cfg['epss_min'])
    if not 0 <= cvss_min <= 10 or not 0 <= epss_min <= 1:
        raise ValueError('Thresholds must be CVSS 0..10 and EPSS 0..1')
    kev = read(data_dir/'kev.json', True)
    nvd = read(data_dir/'nvd_recent.json', True)
    epss = read(data_dir/'epss.json', True)
    if not isinstance(kev.get('vulnerabilities'), list) or not isinstance(nvd.get('vulnerabilities'), list) or not isinstance(epss.get('scores'), dict):
        raise ValueError('Snapshot schema mismatch')
    state = read(state_path) or {}
    seen = set(state.get('seen', []))
    if state_path.exists() and not isinstance(state.get('seen', []), list):
        raise ValueError('Invalid alert state')
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    candidates = {}
    def add(cve, kind, severity, detail, source):
        if not isinstance(cve, str) or not cve.startswith('CVE-'): return
        key = f'{kind}:{cve.upper()}'
        candidates[key] = {'key':key,'cve':cve.upper(),'rule':kind,'severity':severity,'detail':detail,'source':source}
    for v in kev['vulnerabilities']:
        if isinstance(v, dict):
            add(v.get('cveID'), 'KEV_ADDED', 'Critical', 'Listed in CISA Known Exploited Vulnerabilities', 'CISA KEV')
    for v in nvd['vulnerabilities']:
        if not isinstance(v, dict): continue
        cv = v.get('cvss') or {}
        score = cv.get('score') if isinstance(cv, dict) else None
        if isinstance(score, (float, int)) and not isinstance(score, bool) and score >= cvss_min:
            add(v.get('id'), 'CVSS_CRITICAL', 'Critical', f'CVSS {score:g} (threshold {cvss_min:g})', 'NVD')
    for cve, info in epss['scores'].items():
        probability = info.get('epss') if isinstance(info, dict) else None
        if isinstance(probability, (int,float)) and not isinstance(probability,bool) and probability >= epss_min:
            add(cve, 'EPSS_HIGH', 'High', f'EPSS {probability:.1%} (threshold {epss_min:.0%})', 'FIRST EPSS')
    fresh = [dict(item, detectedAt=now) for key,item in sorted(candidates.items()) if key not in seen]
    first = not state_path.exists()
    # First run establishes baseline, unless explicitly asked to emit current findings.
    emitted = [] if first and not bootstrap else fresh
    seen.update(candidates)
    previous = state.get('history', [])
    history = (emitted + previous)[:max(1,min(int(cfg['max_history']),10000))]
    result = {'generatedAt':now,'initialized':True,'baselineOnly':first and not bootstrap,
              'thresholds':{'cvss_min':cvss_min,'epss_min':epss_min},
              'sourceCounts':{'kev':len(kev['vulnerabilities']),'nvd':len(nvd['vulnerabilities']),'epss':len(epss['scores'])},
              'newAlerts':len(emitted),'history':history}
    new_state = {'seen':sorted(seen),'history':history}
    return result, new_state

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--data-dir',type=Path,default=ROOT/'data')
    parser.add_argument('--state',type=Path,default=ROOT/'data'/'alert_state.json')
    parser.add_argument('--output',type=Path,default=ROOT/'data'/'alerts.json')
    parser.add_argument('--config',type=Path,default=ROOT/'alert-config.json')
    parser.add_argument('--emit-initial',action='store_true',help='Generate alerts on initial run rather than baseline only')
    args=parser.parse_args()
    result,state=detect(args.data_dir,args.state,args.config,args.emit_initial)
    for path,obj in [(args.state,state),(args.output,result)]:
        path.parent.mkdir(parents=True,exist_ok=True)
        temp=path.with_suffix(path.suffix+'.tmp')
        temp.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
        os.replace(temp,path)
    print(f"Alert scan complete: {result['newAlerts']} new; {len(result['history'])} retained; baseline={result['baselineOnly']}")
if __name__=='__main__': main()
