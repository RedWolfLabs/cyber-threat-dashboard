"""RedWolf Labs: public network indicators for the operations dashboard.

Writes data/indicators.json from three abuse.ch projects. Their data is free to use, including
commercially, under CC0 (https://abuse.ch/terms-of-use/); we credit abuse.ch anyway.

- ThreatFox: indicators shared in the last 7 days (IP addresses, domains and URLs, each with the
  malware family), from its community API. Entries from earlier runs are kept for 30 days.
- URLhaus: the most recent malware distribution URLs that are still online, from its community API.
  Only the host is kept, and hosts on shared platforms (code hosting, file sharing, CDNs) are dropped, because
  matching them would flag normal traffic.
- Feodo Tracker: botnet command-and-control servers (Emotet, QakBot, Pikabot and others).

Only network indicators are kept (IP addresses and domains), because the dashboard matches them
against the remote addresses in alerts and the destinations in firewall rules. File hashes are left out.

ThreatFox and URLhaus need a free abuse.ch Auth-Key (https://auth.abuse.ch/): set it as the ABUSECH_AUTH_KEY
repository secret. Without it those two are skipped and Feodo Tracker, which needs no key, still runs.

Each part is collected on its own, and a part that fails keeps its previous values.
"""
import datetime as dt
import io
import ipaddress
import json
import os
import pathlib
import re
import urllib.parse
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / 'data' / 'indicators.json'
NOW = dt.datetime.now(dt.timezone.utc)
UA = 'RedWolfLabs-feed-builder/1.0'
KEEP_DAYS = 30
CAP = {'threatfox': 6000, 'urlhaus': 4000, 'feodo': 2000}
# Hosts where URLhaus lists one bad file among millions of good ones: never match on these.
SHARED = re.compile(r'(^|\.)(github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|google\.com|googleusercontent\.com|'
                    r'googleapis\.com|gstatic\.com|microsoft\.com|live\.com|sharepoint\.com|onedrive\.com|1drv\.ms|windows\.net|'
                    r'azureedge\.net|cloudfront\.net|amazonaws\.com|dropbox\.com|dropboxusercontent\.com|discord\.com|discordapp\.com|'
                    r'discordapp\.net|telegram\.org|t\.me|mediafire\.com|mega\.nz|wetransfer\.com|we\.tl|box\.com|pastebin\.com|'
                    r'paste\.ee|bitly\.com|bit\.ly|tinyurl\.com|cdn\.jsdelivr\.net|jsdelivr\.net|unpkg\.com|sourceforge\.net|'
                    r'archive\.org|blogspot\.com|wordpress\.com|wixsite\.com|weebly\.com|000webhostapp\.com|ngrok\.io|ngrok-free\.app|'
                    r'trycloudflare\.com|workers\.dev|pages\.dev|r2\.dev|firebaseapp\.com|web\.app|herokuapp\.com|vercel\.app|'
                    r'netlify\.app|glitch\.me|duckdns\.org|ddns\.net|no-ip\.com|apple\.com|icloud\.com|yandex\.ru|yadi\.sk|'
                    r'catbox\.moe|transfer\.sh|filebin\.net|gofile\.io|anonfiles\.com|cloudflare\.com|akamaihd\.net)$', re.I)


KEY = os.environ.get('ABUSECH_AUTH_KEY', '').strip()


def get(url, raw=False, timeout=90, body=None):
    h = {'User-Agent': UA}
    if KEY:
        h['Auth-Key'] = KEY
    if body is not None:
        body = json.dumps(body).encode()
        h['Content-Type'] = 'application/json'
    with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=h), timeout=timeout) as r:
        data = r.read()
    if data[:2] == b'PK':                                   # some exports come zipped
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = z.read(z.namelist()[0])
    return data if raw else json.loads(data)


def day(s):
    m = re.search(r'\d{4}-\d{2}-\d{2}', str(s or ''))
    return m.group(0) if m else ''


def kind(value):
    """'ip' or 'domain' for a public network indicator, else ''."""
    v = value.strip().lower().rstrip('.')
    try:
        ip = ipaddress.ip_address(v)
        return 'ip' if ip.is_global else ''
    except ValueError:
        pass
    if re.fullmatch(r'(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}', v) and not SHARED.search(v):
        return 'domain'
    return ''


def host_of(url):
    try:
        h = urllib.parse.urlsplit(url.strip()).hostname or ''
    except ValueError:
        return ''
    return h.lower().strip('[]')


def item(value, src, malware, seen, ref='', conf=None):
    v = value.strip().lower().rstrip('.')
    t = kind(v)
    if not t:
        return None
    out = {'v': v, 't': t, 's': src, 'm': (malware or '').strip()[:60], 'd': seen}
    if ref:
        out['u'] = ref
    if conf is not None:
        out['c'] = conf
    return out


class NoKey(Exception):
    pass


def threatfox(old):
    if not KEY:
        raise NoKey('needs the free abuse.ch Auth-Key (ABUSECH_AUTH_KEY secret)')
    data = get('https://threatfox-api.abuse.ch/api/v1/', body={'query': 'get_iocs', 'days': 7})
    if data.get('query_status') not in ('ok', 'no_result'):
        raise ValueError('ThreatFox answered ' + str(data.get('query_status')))
    print('ThreatFox status', data.get('query_status'), type(data.get('data')).__name__, len(data.get('data') or []), sorted((data.get('data') or [{}])[0].keys()) if isinstance(data.get('data'), list) and data.get('data') else str(data.get('data'))[:200])  # PROBE
    print('ThreatFox types', __import__('collections').Counter(e.get('ioc_type') for e in (data.get('data') or []) if isinstance(e, dict)))  # PROBE
    rows = []
    for entries in [data.get('data') or []]:
        for e in entries:
            t, val = e.get('ioc_type', ''), e.get('ioc_value', '')
            if t == 'ip:port':
                val = val.rsplit(':', 1)[0]
            elif t == 'url':
                val = host_of(val)
            elif t != 'domain':
                continue
            ioc_id = e.get('id') or e.get('ioc_id') or ''
            ref = 'https://threatfox.abuse.ch/ioc/%s/' % ioc_id if str(ioc_id).isdigit() else ''
            r = item(val, 'ThreatFox', e.get('malware_printable'), day(e.get('first_seen_utc')), ref, e.get('confidence_level'))
            if r:
                rows.append(r)
    cutoff = (NOW - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    rows += [r for r in old if r.get('d', '') >= cutoff]       # the API gives 7 days: keep 30
    return rows


def urlhaus(old):
    if not KEY:
        raise NoKey('needs the free abuse.ch Auth-Key (ABUSECH_AUTH_KEY secret)')
    data = get('https://urlhaus-api.abuse.ch/v1/urls/recent/')
    if data.get('query_status') not in ('ok', 'no_results'):
        raise ValueError('URLhaus answered ' + str(data.get('query_status')))
    rows = []
    for e in data.get('urls') or []:
        if e.get('url_status') != 'online':
            continue
        tags = e.get('tags') or []
        r = item(e.get('host') or host_of(e.get('url', '')), 'URLhaus', tags[0] if tags else e.get('threat', ''), day(e.get('date_added')),
                 e.get('urlhaus_reference', '') if str(e.get('urlhaus_reference', '')).startswith('https://') else '')
        if r:
            rows.append(r)
    cutoff = (NOW - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    return rows + [r for r in old if r.get('d', '') >= cutoff]


def feodo(old):
    data = get('https://feodotracker.abuse.ch/downloads/ipblocklist.json')
    rows = []
    for e in data if isinstance(data, list) else []:
        r = item(e.get('ip_address', ''), 'Feodo Tracker', e.get('malware'), day(e.get('last_online') or e.get('first_seen')),
                 'https://feodotracker.abuse.ch/browse/host/%s/' % e.get('ip_address', ''))
        if r:
            rows.append(r)
    return rows


def dedupe(rows, cap):
    best = {}
    for r in sorted(rows, key=lambda r: r.get('d', ''), reverse=True):  # newest first wins
        best.setdefault(r['v'], r)
    return list(best.values())[:cap]


PARTS = {'threatfox': ('ThreatFox', 'https://threatfox.abuse.ch/', threatfox),
         'urlhaus': ('URLhaus', 'https://urlhaus.abuse.ch/', urlhaus),
         'feodo': ('Feodo Tracker', 'https://feodotracker.abuse.ch/', feodo)}

if __name__ == '__main__':
    old = {}
    if OUT.exists():
        try:
            old = json.loads(OUT.read_text(encoding='utf-8'))
        except Exception:
            old = {}
    doc = {'generatedAt': NOW.isoformat(), 'credit': 'abuse.ch (ThreatFox, URLhaus, Feodo Tracker), CC0',
           'sources': {}, 'errors': {}, 'counts': {}}
    worked = 0
    for key, (name, home, fn) in PARTS.items():
        doc['sources'][key] = {'name': name, 'url': home}
        prev = old.get(key) or []
        try:
            doc[key] = dedupe(fn(prev), CAP[key])
            worked += 1
        except NoKey as e:
            doc[key] = prev
            doc.setdefault('skipped', {})[key] = str(e)
            print('Skipped:', name, e)
        except Exception as e:
            doc['errors'][key] = str(e)[:300]
            doc[key] = prev
            print('Unavailable:', name, e)
        doc['counts'][key] = len(doc[key])
        print(name, doc['counts'][key])
    if not worked:
        raise SystemExit('No indicator source answered; existing snapshot preserved')
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(doc, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    print('Size', OUT.stat().st_size, 'bytes')
