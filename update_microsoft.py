"""Public Microsoft security RSS collector for RedWolf Labs."""
import datetime as dt
import json
import pathlib
import re
import urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent
FEEDS = {
    'Microsoft Security Response Center': 'https://api.msrc.microsoft.com/update-guide/rss',
    'Microsoft Threat Intelligence': 'https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/',
    'Microsoft Security Blog': 'https://www.microsoft.com/en-us/security/blog/feed/',
}

def text(element, name):
    item = element.find(name)
    return ''.join(item.itertext()).strip() if item is not None else ''

def retrieve(url):
    request = urllib.request.Request(url, headers={'User-Agent':'Mozilla/5.0 (compatible; RedWolfLabsPublicFeed/1.0)', 'Accept':'application/rss+xml,application/atom+xml,application/xml,text/xml,*/*'})
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read()

def parse(source, url):
    root = ET.fromstring(retrieve(url))
    items = []
    for el in root.findall('.//item'):
        items.append((text(el,'title'), text(el,'link') or text(el,'guid'), text(el,'description'), text(el,'pubDate')))
    if not items:
        ns = '{http://www.w3.org/2005/Atom}'
        for el in root.findall('.//'+ns+'entry'):
            link = next((x.attrib.get('href','') for x in el.findall(ns+'link') if x.attrib.get('rel','alternate')=='alternate'), '')
            items.append((text(el,ns+'title'),link,text(el,ns+'summary') or text(el,ns+'content'),text(el,ns+'published') or text(el,ns+'updated')))
    records = []
    for title,link,description,published in items[:70]:
        if not title or not link.startswith('https://'):
            continue
        summary = re.sub(r'\s+',' ',re.sub(r'<[^>]+>',' ',description)).strip()[:400]
        cves = sorted(set(re.findall(r'CVE-\d{4}-\d{4,}',title+' '+summary,re.I)))
        records.append({'source':source,'title':title[:250],'url':link,'published':published,'summary':summary,'cves':cves})
    if not records:
        raise ValueError('No usable HTTPS-linked RSS/Atom entries')
    return records

def main():
    output = ROOT/'data'/'microsoft_intelligence.json'
    previous = {}
    if output.exists():
        try:
            old = json.loads(output.read_text(encoding='utf-8'))
            for item in old.get('items',[]):
                previous.setdefault(item.get('source'),[]).append(item)
        except (ValueError,OSError):
            pass
    records,errors,counts = [],{},{}
    for source,url in FEEDS.items():
        try:
            items = parse(source,url)
            records.extend(items)
            counts[source] = len(items)
            print(source, len(items))
        except Exception as exc:
            errors[source] = str(exc)
            records.extend(previous.get(source,[]))
            print('WARN',source,exc)
    if not records:
        raise RuntimeError('No Microsoft feed data available; existing snapshot preserved')
    unique = {}
    for item in records:
        unique.setdefault(item['url'].rstrip('/'),item)
    output.parent.mkdir(parents=True,exist_ok=True)
    payload = {'generatedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'items':list(unique.values()),'sourceCounts':counts,'errors':errors,'sources':FEEDS}
    output.write_text(json.dumps(payload,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('Saved',len(unique),'unique items')

if __name__=='__main__':
    main()
