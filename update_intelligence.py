"""RedWolf Labs: public RSS/Atom intelligence and FIRST EPSS enrichment."""
import csv, datetime as dt, gzip, io, json, pathlib, re, urllib.request, xml.etree.ElementTree as ET
ROOT=pathlib.Path(__file__).resolve().parent
DATA=ROOT/'data'; DATA.mkdir(exist_ok=True)
FEEDS={
 'BleepingComputer':'https://www.bleepingcomputer.com/feed/',
 'SANS Internet Storm Center':'https://isc.sans.edu/rssfeed.xml',
 'CISA Advisories':'https://www.cisa.gov/cybersecurity-advisories/all.xml',
 'The Hacker News':'https://thehackernews.com/feeds/posts/default?alt=rss',
 'SecurityWeek':'https://www.securityweek.com/feed/',
 'Dark Reading':'https://www.darkreading.com/rss.xml',
 'watchTowr Labs':'https://labs.watchtowr.com/rss/',
 'Rapid7':'https://www.rapid7.com/rss.xml',
 'Google Threat Intelligence':'https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/',
 'Help Net Security':'https://www.helpnetsecurity.com/feed/',
 'FortiGuard Labs':'https://feeds.fortinet.com/fortinet/blog/threat-research&x=1',
 'Fortinet PSIRT':'https://filestore.fortinet.com/fortiguard/rss/ir.xml',
 # Added Dec 2026: headline feeds (title, link and short summary only)
 'The DFIR Report':'https://thedfirreport.com/feed/',
 'Zero Day Initiative':'https://www.zerodayinitiative.com/rss/published/',
 'Cisco Talos':'https://blog.talosintelligence.com/rss/',
 'Palo Alto Unit 42':'https://unit42.paloaltonetworks.com/feed/',
 'Securelist':'https://securelist.com/feed/',
 'ESET WeLiveSecurity':'https://www.welivesecurity.com/en/rss/feed/',
 'Cofense':'https://cofense.com/feed/',
 'FBI IC3':'https://www.ic3.gov/PSA/RSS',
 'UK NCSC':'https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml',
 'Canadian Centre for Cyber Security':'https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en',
 'Australian Cyber Security Centre':'https://www.cyber.gov.au/rss/alerts',
 'CERT Coordination Center':'https://www.kb.cert.org/vulfeed',
 'Krebs on Security':'https://krebsonsecurity.com/feed/',
 'The Record':'https://therecord.media/feed/',
 'CyberScoop':'https://cyberscoop.com/feed/',
 'Cybersecurity Dive':'https://www.cybersecuritydive.com/feeds/news/',
 # Added Dec 2026: vendor security advisories for the edge and remote-access products attackers exploit most.
 # They name the product (FortiOS, PAN-OS, NetScaler, Connect Secure, ASA), so the Operations app matches them to
 # a client's technology list before the flaws reach the CISA catalog. Citrix and VMware (Broadcom) publish no
 # usable feed (both portals render in the browser), so their flaws arrive through KEV and the news sources.
 'Cisco Security Advisories':'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml',
 'Palo Alto Networks Security Advisories':'https://security.paloaltonetworks.com/rss.xml',
 'Ivanti Security Advisories':'https://www.ivanti.com/blog/topics/security-advisory/rss',
 # Added Dec 2026: sector feeds. Items carry a sector, so the app can bring them forward for clients in that sector.
 'Health-ISAC':'https://health-isac.org/feed/',
 'HIPAA Journal':'https://www.hipaajournal.com/feed/',
 'Dragos':'https://www.dragos.com/blog.rss',
 'Industrial Cyber':'https://industrialcyber.co/feed/',
 'SecurityWeek ICS/OT':'https://www.securityweek.com/category/ics-ot/feed/',
 # Added Dec 2026: more sector feeds. Banking, channel and accounting trade press also covers non-security news,
 # so CYBER_ONLY keeps just their security stories.
 'BankInfoSecurity':'https://www.bankinfosecurity.com/rss-feeds',
 'American Banker':'https://www.americanbanker.com/feed?rss=true',
 'Banking Dive':'https://www.bankingdive.com/feeds/news/',
 'MS-ISAC Advisories':'https://www.cisecurity.org/feed/advisories',
 'K12 SIX':'https://www.k12six.org/news?format=rss',
 'StateScoop':'https://statescoop.com/feed/',
 'MSSP Alert':'https://www.msspalert.com/feed',
 'ChannelE2E':'https://www.channele2e.com/feed',
 'Huntress':'https://www.huntress.com/blog/rss.xml',
 'Accounting Today':'https://www.accountingtoday.com/feed?rss=true',
}
SECTOR={'Health-ISAC':'healthcare','HIPAA Journal':'healthcare','Dragos':'manufacturing','Industrial Cyber':'manufacturing','SecurityWeek ICS/OT':'manufacturing','CISA ICS Advisories':'manufacturing',
 'BankInfoSecurity':'finance','American Banker':'finance','Banking Dive':'finance',
 'MS-ISAC Advisories':'government','K12 SIX':'government','StateScoop':'government',
 'MSSP Alert':'professional','ChannelE2E':'professional','Huntress':'professional','Accounting Today':'professional'}
CYBER_ONLY={'American Banker','Banking Dive','StateScoop','ChannelE2E','Accounting Today'}
CYBER_RE=re.compile(r'cyber|ransomware|breach|hack|phish|malware|vulnerab|exploit|data security|security incident|fraud|scam|deepfake|zero-day|threat actor|attack',re.I)
# CISA publishes ICS advisories in the same feed: label them so readers can filter them
def relabel(item):
 if item['source']=='CISA Advisories' and re.search(r'/ics-medical-advisories/',item['url']):item['source']='CISA ICS Advisories';item['sector']='healthcare';return item
 if item['source']=='CISA Advisories' and re.search(r'/ics(-medical)?-advisories/',item['url']):item['source']='CISA ICS Advisories'
 if item['source'] in SECTOR:item['sector']=SECTOR[item['source']]
 return item
HEADERS={'User-Agent':'Mozilla/5.0 (compatible; RedWolfLabs/4.1; public-feed-reader)','Accept':'application/rss+xml,application/atom+xml,application/xml,text/xml,*/*'}
def fetch(url):
 with urllib.request.urlopen(urllib.request.Request(url,headers=HEADERS),timeout=45) as r:return r.read()
def field(node,name):
 el=node.find(name)
 return ''.join(el.itertext()).strip() if el is not None else ''
def parse(source,url):
 root=ET.fromstring(fetch(url)); items=[]
 for el in root.findall('.//item'):
  title=field(el,'title'); link=field(el,'link') or field(el,'guid'); summary=field(el,'description'); published=field(el,'pubDate')
  items.append((title,link,summary,published))
 if not items:
  ns={'a':'http://www.w3.org/2005/Atom'}
  for el in root.findall('.//a:entry',ns):
   title=field(el,'{http://www.w3.org/2005/Atom}title'); summary=field(el,'{http://www.w3.org/2005/Atom}summary') or field(el,'{http://www.w3.org/2005/Atom}content')
   published=field(el,'{http://www.w3.org/2005/Atom}published') or field(el,'{http://www.w3.org/2005/Atom}updated')
   link=next((x.attrib.get('href','') for x in el.findall('a:link',ns) if x.attrib.get('rel','alternate')=='alternate'),'')
   items.append((title,link,summary,published))
 if not items:raise ValueError('No RSS/Atom entries')
 output=[]
 for title,link,summary,published in items[:35]:
  link=re.sub(r'^http://(www\.)?zerodayinitiative\.com/','https://www.zerodayinitiative.com/',link.strip())  # ZDI's feed links use http
  if not title or not link.startswith('https://'):continue
  summary=re.sub(r'\s+',' ',re.sub(r'<[^>]+>',' ',summary)).strip()[:400]
  cves=sorted(set(re.findall(r'CVE-\d{4}-\d{4,}',title+' '+summary,re.I)))
  if source in CYBER_ONLY and not CYBER_RE.search(title+' '+summary):continue
  output.append({'source':source,'title':title[:250],'url':link,'published':published,'summary':summary,'cves':cves})
 if not output and source not in CYBER_ONLY:raise ValueError('No usable HTTPS-linked entries')
 return output
def update_news():
 output=[]; errors={}; counts={}
 for source,url in FEEDS.items():
  try:
   records=[relabel(r) for r in parse(source,url)];output.extend(records)
   for r in records:counts[r['source']]=counts.get(r['source'],0)+1
   print(source,len(records))
  except Exception as e:errors[source]=str(e);print('Unavailable:',source,e)
 if not output:raise RuntimeError('No usable news sources; existing snapshot preserved')
 # Preserve records from temporarily unavailable sources where possible.
 path=DATA/'intelligence_news.json'
 if path.exists():
  try:
   previous=json.loads(path.read_text(encoding='utf-8'))
   for item in previous.get('items',[]):
    if item.get('source') in errors or (item.get('source')=='CISA ICS Advisories' and 'CISA Advisories' in errors):output.append(item)
  except Exception:pass
 seen=set();unique=[]
 for item in output:
  key=item['url'].rstrip('/')
  if key not in seen:seen.add(key);unique.append(item)
 path.write_text(json.dumps({'generatedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'items':unique,'sourceCounts':counts,'errors':errors},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def update_epss():
 nvd_path=DATA/'nvd_recent.json'
 if not nvd_path.exists():print('No NVD snapshot; skipping EPSS');return
 nvd=json.loads(nvd_path.read_text(encoding='utf-8'));ids={v.get('id') for v in nvd.get('vulnerabilities',[]) if v.get('id')}
 kev_path=DATA/'kev.json'
 if kev_path.exists():
  kev=json.loads(kev_path.read_text(encoding='utf-8'));ids.update(v.get('cveID') for v in kev.get('vulnerabilities',[]) if v.get('cveID'))
 raw=fetch('https://epss.empiricalsecurity.com/epss_scores-current.csv.gz');scores={}
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:
  reader=csv.DictReader((line.decode('utf-8-sig') for line in z if not line.startswith(b'#')))
  for row in reader:
   if row.get('cve') in ids:scores[row['cve']]={'epss':float(row['epss']),'percentile':float(row['percentile'])}
 if not scores:raise RuntimeError('No matching EPSS scores; prior snapshot preserved')
 (DATA/'epss.json').write_text(json.dumps({'generatedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'scores':scores},separators=(',',':'))+'\n',encoding='utf-8')
if __name__=='__main__':
 failures=[]
 for fn in (update_news,update_epss):
  try:fn()
  except Exception as e:failures.append(str(e));print('ERROR',e)
 if failures:raise SystemExit('; '.join(failures))
