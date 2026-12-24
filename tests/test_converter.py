import importlib.util,datetime as dt
from pathlib import Path
p=Path(__file__).with_name('build_soc_snapshots.py');spec=importlib.util.spec_from_file_location('converter',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
assert m.build({'vulnerabilities':[{'cveID':'CVE-2024-12345'}]},'kev','2026-12-24T00:00:00Z')['records'][0]['cveID']=='CVE-2024-12345'
assert m.build({'vulnerabilities':[{'id':'CVE-2024-12345','cvss':{'severity':'High'}}]},'nvd','2026-12-24T00:00:00Z')['records'][0]['severity']=='HIGH'
for payload in ({'vulnerabilities':[]},{'vulnerabilities':[{'id':'bad'}]}):
 try:m.build(payload,'nvd','2026-12-24T00:00:00Z');raise AssertionError('accepted invalid input')
 except ValueError:pass
print('4 converter tests passed')
