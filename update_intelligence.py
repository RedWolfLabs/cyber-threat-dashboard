"""Fetch four free intelligence sources for RedWolf Labs GitHub Pages."""
import csv
import datetime as dt
import gzip
import io
import json
import pathlib
import re
import urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent
DATA = ROOT / 'data'
DATA.mkdir(exist_ok=True)
FEEDS = {
    'BleepingComputer': 'https://www.bleepingcomputer.com/feed/',
    'SANS Internet Storm Center': 'https://isc.sans.edu/rssfeed.xml',
    'CISA Advisories': 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
}
HEADERS = {'User-Agent': 'RedWolfLabsThreatDashboard/4.0 (public-feed-reader)', 'Accept': 'application/rss+xml, application/xml, text/xml, */*'}


def download(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=HEADERS), timeout=45) as resp:
        return resp.read()


def txt(node, tag):
    return (node.findtext(tag) or '').strip()


def collect_rss():
    output = []
    errors = {}
    for source, url in FEEDS.items():
        try:
            root = ET.fromstring(download(url))
            entries = root.findall('.//item')
            if not entries:
                raise ValueError('No RSS items found')
            for item in entries[:35]:
                title = txt(item, 'title')
                link = txt(item, 'link')
                if not link:
                    link = txt(item, 'guid')
                if not title or not link.startswith('https://'):
                    continue
                description = re.sub(r'<[^>]+>', ' ', txt(item, 'description'))
                description = re.sub(r'\s+', ' ', description).strip()[:400]
                output.append({'source': source, 'title': title[:250], 'url': link, 'published': txt(item, 'pubDate'), 'summary': description, 'cves': sorted(set(re.findall(r'CVE-\d{4}-\d{4,}', title + ' ' + description, re.I)))})
            print(source, 'loaded', len(entries))
        except Exception as exc:
            errors[source] = str(exc)
            print(source, 'unavailable:', exc)
    path = DATA / 'intelligence_news.json'
    if not output:
        raise RuntimeError('No news sources loaded; previous data preserved')
    path.write_text(json.dumps({'generatedAt': dt.datetime.now(dt.timezone.utc).isoformat(), 'items': output, 'errors': errors}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def collect_epss():
    nvd_path = DATA / 'nvd_recent.json'
    if not nvd_path.exists():
        print('NVD data not yet present; skipping EPSS enrichment')
        return
    nvd = json.loads(nvd_path.read_text(encoding='utf-8'))
    cves = {v.get('id') for v in nvd.get('vulnerabilities', []) if v.get('id')}
    kev_path = DATA / 'kev.json'
    if kev_path.exists():
        kev = json.loads(kev_path.read_text(encoding='utf-8'))
        cves.update(v.get('cveID') for v in kev.get('vulnerabilities', []) if v.get('cveID'))
    raw = download('https://epss.empiricalsecurity.com/epss_scores-current.csv.gz')
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as zipped:
        reader = csv.DictReader((line.decode('utf-8-sig') for line in zipped if not line.startswith(b'#')))
        scores = {}
        for row in reader:
            if row.get('cve') in cves:
                scores[row['cve']] = {'epss': float(row['epss']), 'percentile': float(row['percentile'])}
    if not scores:
        raise RuntimeError('No EPSS matches found; previous data preserved')
    (DATA / 'epss.json').write_text(json.dumps({'generatedAt': dt.datetime.now(dt.timezone.utc).isoformat(), 'scores': scores}, separators=(',', ':')) + '\n', encoding='utf-8')
    print('EPSS matched', len(scores), 'CVEs')


if __name__ == '__main__':
    failures = []
    for fn in (collect_rss, collect_epss):
        try:
            fn()
        except Exception as exc:
            failures.append(str(exc))
            print('ERROR:', exc)
    if failures:
        raise SystemExit('; '.join(failures))
