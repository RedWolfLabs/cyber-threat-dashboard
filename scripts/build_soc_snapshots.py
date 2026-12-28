#!/usr/bin/env python3
"""Convert existing SOC collector outputs into read-only executive snapshots."""
import argparse,datetime as dt,json,re,sys
from pathlib import Path
CVE=re.compile(r'^CVE-\d{4}-\d{4,}$')

def build(source,kind,updated_at):
    items=source.get('vulnerabilities')
    if not isinstance(items,list) or not items:raise ValueError('missing/empty vulnerabilities; preserving existing snapshot')
    seen=set();out=[]
    for r in items:
        if not isinstance(r,dict):raise ValueError('invalid record')
        ident=r.get('cveID' if kind=='kev' else 'id')
        if not isinstance(ident,str) or not CVE.fullmatch(ident) or ident in seen:raise ValueError('invalid/duplicate CVE')
        seen.add(ident)
        if kind=='kev':
            record={'cveID':ident}
            for field in ('vulnerabilityName','vendorProject','product','shortDescription','requiredAction','dueDate','dateAdded','notes'):
                if isinstance(r.get(field),str) and r[field].strip():record[field]=r[field]
            if 'shortDescription' in record:record['description']=record['shortDescription']
            out.append(record)
        else:
            sev=((r.get('cvss') or {}).get('severity') or 'Unscored').upper()
            sev={'UNSCORED':'UNKNOWN'}.get(sev,sev)
            if sev not in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'):raise ValueError('invalid severity')
            record={'cveId':ident,'severity':sev}
            desc=r.get('description')
            if isinstance(desc,list):
                english=next((x.get('value') for x in desc if isinstance(x,dict) and x.get('lang','').lower().startswith('en') and isinstance(x.get('value'),str)),None)
                desc=english
            if isinstance(desc,str) and desc.strip():record['description']=desc
            for field in ('published','lastModified','references'):
                val=r.get(field)
                if field=='references' and isinstance(val,list):
                    record[field]=[x for x in val if isinstance(x,str) and x.startswith('https://') or isinstance(x,dict) and isinstance(x.get('url'),str) and x['url'].startswith('https://')]
                elif isinstance(val,str) and val.strip():record[field]=val
            out.append(record)
    return {'source':kind,'updatedAt':updated_at,'scope':'CISA KEV full catalog' if kind=='kev' else 'NVD recently published CVEs, last 7 days','records':out}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--kev',required=True);ap.add_argument('--nvd',required=True);ap.add_argument('--out',required=True);a=ap.parse_args()
    kevpath=Path(a.kev);nvdpath=Path(a.nvd);out=Path(a.out)
    kev=json.loads(kevpath.read_text());nvd=json.loads(nvdpath.read_text())
    # Existing KEV collector has no fetch timestamp: use source file modification time from this run.
    kev_time=dt.datetime.fromtimestamp(kevpath.stat().st_mtime,dt.timezone.utc).isoformat().replace('+00:00','Z')
    nvd_time=nvd.get('generatedAt')
    if not isinstance(nvd_time,str):raise ValueError('NVD generatedAt missing')
    now=dt.datetime.now(dt.timezone.utc)
    for timestamp in (kev_time,nvd_time):
        t=dt.datetime.fromisoformat(timestamp.replace('Z','+00:00'))
        if t>now+dt.timedelta(minutes=5):raise ValueError('future timestamp')
    outputs={'soc-kev.json':build(kev,'kev',kev_time),'soc-nvd.json':build(nvd,'nvd',nvd_time)}
    out.mkdir(parents=True,exist_ok=True)
    # Validate both before writing either; atomic per file.
    for filename,data in outputs.items():
        temp=out/(filename+'.tmp');temp.write_text(json.dumps(data,separators=(',',':'))+'\n');temp.replace(out/filename)
        print(filename,len(data['records']))
if __name__=='__main__':main()
