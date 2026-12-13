"""Download the official CISA KEV feed for the public dashboard."""
import json
import pathlib
import urllib.request

URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
request = urllib.request.Request(URL, headers={'User-Agent': 'CyberThreatDashboard/1.0'})
with urllib.request.urlopen(request, timeout=45) as response:
    data = json.load(response)
if not isinstance(data.get('vulnerabilities'), list):
    raise ValueError('CISA feed format was not recognized')
out = pathlib.Path(__file__).resolve().parent / 'data' / 'kev.json'
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
print(f'Wrote {len(data["vulnerabilities"])} entries to {out}')
