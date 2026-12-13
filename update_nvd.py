"""Fetch recently published NVD CVEs into a compact static JSON file."""
import datetime as dt
import json
import os
from pathlib import Path
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'data' / 'nvd_recent.json'
END = dt.datetime.now(dt.timezone.utc)
START = END - dt.timedelta(days=7)
BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0'


def cvss(cve):
    metrics = cve.get('metrics') or {}
    for version, key in [('4.0', 'cvssMetricV40'), ('3.1', 'cvssMetricV31'), ('3.0', 'cvssMetricV30'), ('2.0', 'cvssMetricV2')]:
        for entry in metrics.get(key, []):
            info = entry.get('cvssData') or {}
            if isinstance(info.get('baseScore'), (int, float)):
                score = float(info['baseScore'])
                severity = ('Critical' if score >= 9 else 'High' if score >= 7 else 'Medium' if score >= 4 else 'Low')
                return {'score': score, 'version': version, 'severity': severity}
    return {'score': None, 'version': None, 'severity': 'Unscored'}


def get_page(offset):
    params = {'pubStartDate': START.strftime('%Y-%m-%dT%H:%M:%S.000'), 'pubEndDate': END.strftime('%Y-%m-%dT%H:%M:%S.000'), 'resultsPerPage': 2000, 'startIndex': offset, 'noRejected': ''}
    url = BASE + '?' + urllib.parse.urlencode(params)
    headers = {'User-Agent': 'RedWolfLabsThreatDashboard/3.0'}
    if os.getenv('NVD_API_KEY'):
        headers['apiKey'] = os.environ['NVD_API_KEY']
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=90) as response:
                return json.load(response)
        except Exception:
            if attempt == 3:
                raise
            time.sleep(15 * (attempt + 1))


def main():
    records = []
    offset = 0
    while True:
        payload = get_page(offset)
        entries = payload.get('vulnerabilities')
        if not isinstance(entries, list):
            raise ValueError('NVD API returned an unexpected format')
        for wrapper in entries:
            c = wrapper.get('cve') or {}
            identifier = c.get('id', '')
            if not identifier.startswith('CVE-'):
                continue
            desc = next((d.get('value', '') for d in c.get('descriptions', []) if d.get('lang') == 'en'), '')
            records.append({'id': identifier, 'published': c.get('published'), 'lastModified': c.get('lastModified'), 'description': desc[:1200], 'status': c.get('vulnStatus', ''), 'cvss': cvss(c)})
        offset += len(entries)
        total = int(payload.get('totalResults', offset))
        if not entries or offset >= total:
            break
        time.sleep(7 if os.getenv('NVD_API_KEY') else 8)
    if not records:
        raise RuntimeError('No NVD records returned; retaining prior data')
    records.sort(key=lambda x: x.get('published') or '', reverse=True)
    output = {'generatedAt': END.isoformat(), 'windowStart': START.isoformat(), 'windowEnd': END.isoformat(), 'count': len(records), 'vulnerabilities': records}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(output, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    print(f'Updated {OUT} with {len(records)} recent CVEs')


if __name__ == '__main__':
    main()
