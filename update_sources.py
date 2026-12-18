"""RedWolf Labs: extra public sources for the operations dashboard.

Writes data/extra_intelligence.json with four parts. Each is collected on its own,
and a part that fails keeps its previous values, so one outage never blanks the file.

- ransomware: leak-site posts per ransomware group over the last 30 days, from RansomLook
  (CC BY 4.0, credit "RansomLook"). Only counts per group are kept, never victim names.
- vulncheck_kev: VulnCheck KEV entries added in the last 35 days. Needs the free community
  token in the VULNCHECK_TOKEN secret; skipped without it. Credit "VulnCheck KEV" is required.
- breaches: breaches added to Have I Been Pwned in the last 60 days, from its free breach list
  (commercial use allowed with visible credit and a link to haveibeenpwned.com).
- sec_incidents: 8-K filings under Item 1.05 (material cybersecurity incidents) from the last
  30 days, from SEC EDGAR full-text search. SEC asks every client to name itself and a contact:
  set the SEC_USER_AGENT repository variable (for example "RedWolfLabs feeds you@example.com");
  skipped without it.
"""
import datetime as dt
import io
import json
import os
import pathlib
import re
import urllib.parse
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / 'data' / 'extra_intelligence.json'
NOW = dt.datetime.now(dt.timezone.utc)
UA = 'Mozilla/5.0 (compatible; RedWolfLabs/4.1; public-feed-reader)'


def get(url, headers=None, raw=False, timeout=60):
    h = {'User-Agent': UA, 'Accept': 'application/json'}
    h.update(headers or {})
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
        data = r.read()
    return data if raw else json.loads(data)


def day(s):
    """First YYYY-MM-DD in a date string, or ''."""
    m = re.search(r'\d{4}-\d{2}-\d{2}', str(s or ''))
    return m.group(0) if m else ''


def since(days):
    return (NOW - dt.timedelta(days=days)).strftime('%Y-%m-%d')


def ransomware():
    posts = get('https://www.ransomlook.io/api/posts?days=30')
    if isinstance(posts, dict):
        posts = posts.get('posts') or posts.get('data') or []
    groups = {}
    for p in posts:
        g = str(p.get('group_name') or '').strip()
        if not g:
            continue
        d = day(p.get('discovered'))
        e = groups.setdefault(g, {'posts': 0, 'last': ''})
        e['posts'] += 1
        e['last'] = max(e['last'], d)
    if not groups:
        raise ValueError('RansomLook returned no posts')
    return {'days': 30, 'groups': dict(sorted(groups.items(), key=lambda kv: -kv[1]['posts']))}


def vulncheck_kev():
    token = os.getenv('VULNCHECK_TOKEN')
    if not token:
        raise LookupError('VULNCHECK_TOKEN not set; skipped')
    auth = {'Authorization': 'Bearer ' + token}
    backup = get('https://api.vulncheck.com/v3/backup/vulncheck-kev', auth)
    url = next((d.get('url') for d in backup.get('data', []) if d.get('url')), None)
    if not url:
        raise ValueError('VulnCheck backup gave no download link')
    z = zipfile.ZipFile(io.BytesIO(get(url, raw=True, timeout=180)))
    rows = json.loads(z.read(next(n for n in z.namelist() if n.endswith('.json'))))
    cut, out = since(35), []
    for r in rows:
        added = day(r.get('date_added'))
        if added < cut:
            continue
        for c in r.get('cve') or []:
            out.append({'c': c, 'v': r.get('vendorProject', ''), 'p': r.get('product', ''), 'n': r.get('vulnerabilityName', ''),
                        'a': added, 'r': 1 if 'known' in str(r.get('knownRansomwareCampaignUse', '')).lower() else 0,
                        'cisa': day(r.get('cisa_date_added'))})
    return sorted(out, key=lambda x: x['a'], reverse=True)


def breaches():
    rows = get('https://haveibeenpwned.com/api/v3/breaches')
    cut = since(60)
    out = [{'name': b.get('Name'), 'title': b.get('Title'), 'domain': b.get('Domain', ''), 'breachDate': day(b.get('BreachDate')),
            'addedDate': day(b.get('AddedDate')), 'count': b.get('PwnCount', 0), 'data': b.get('DataClasses', [])[:8],
            'verified': bool(b.get('IsVerified'))}
           for b in rows if day(b.get('AddedDate')) >= cut and not b.get('IsSpamList') and not b.get('IsFabricated')]
    return sorted(out, key=lambda x: x['addedDate'], reverse=True)[:40]


def sec_incidents():
    agent = ' '.join(os.getenv('SEC_USER_AGENT', '').split())  # one line: line breaks are not allowed in a header
    if not agent:
        raise LookupError('SEC_USER_AGENT not set; skipped')
    q = urllib.parse.urlencode({'q': '"Item 1.05"', 'forms': '8-K', 'startdt': since(30), 'enddt': NOW.strftime('%Y-%m-%d')})
    res = get('https://efts.sec.gov/LATEST/search-index?' + q, {'User-Agent': agent})
    out, seen = [], set()
    for h in res.get('hits', {}).get('hits', []):
        s = h.get('_source', {})
        if '1.05' not in (s.get('items') or []) or s.get('adsh') in seen:
            continue
        seen.add(s.get('adsh'))
        cik = (s.get('ciks') or [''])[0].lstrip('0')
        fname = str(h.get('_id', '')).split(':', 1)[-1]
        name = re.sub(r'\s+', ' ', re.sub(r'\s*\(CIK[^)]*\)', '', (s.get('display_names') or [''])[0])).strip()
        url = 'https://www.sec.gov/Archives/edgar/data/%s/%s/%s' % (cik, str(s.get('adsh', '')).replace('-', ''), fname)
        out.append({'company': name, 'filed': day(s.get('file_date')), 'form': s.get('form', '8-K'), 'url': url})
    return sorted(out, key=lambda x: x['filed'], reverse=True)


PARTS = {'ransomware': ('RansomLook', 'https://www.ransomlook.io/', ransomware),
         'vulncheck_kev': ('VulnCheck KEV', 'https://vulncheck.com/kev', vulncheck_kev),
         'breaches': ('Have I Been Pwned', 'https://haveibeenpwned.com/', breaches),
         'sec_incidents': ('SEC EDGAR', 'https://www.sec.gov/edgar/search/', sec_incidents)}

if __name__ == '__main__':
    old = {}
    if OUT.exists():
        try:
            old = json.loads(OUT.read_text(encoding='utf-8'))
        except Exception:
            old = {}
    doc = {'generatedAt': NOW.isoformat(), 'sources': {}, 'errors': {}, 'counts': {}}
    worked = 0
    for key, (name, home, fn) in PARTS.items():
        doc['sources'][key] = {'name': name, 'url': home}
        try:
            doc[key] = fn()
            worked += 1
        except Exception as e:
            doc['errors'][key] = str(e)[:300]
            if key in old:
                doc[key] = old[key]
            print('Unavailable:', name, e)
        v = doc.get(key)
        doc['counts'][key] = len(v['groups']) if isinstance(v, dict) and 'groups' in v else len(v or [])
        print(name, doc['counts'][key])
    if not worked:
        raise SystemExit('No extra source answered; existing snapshot preserved')
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
