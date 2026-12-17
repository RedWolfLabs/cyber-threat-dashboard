import json
import tempfile
import unittest
from pathlib import Path
from detect_alerts import detect

class DetectionTests(unittest.TestCase):
    def test_baseline_dedupe_and_new_signals(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=root/'data';data.mkdir()
            def put(name,value): (data/name).write_text(json.dumps(value))
            put('kev.json',{'vulnerabilities':[{'cveID':'CVE-2026-1111'}]})
            put('nvd_recent.json',{'vulnerabilities':[{'id':'CVE-2026-2222','cvss':{'score':9.8}}]})
            put('epss.json',{'scores':{'CVE-2026-3333':{'epss':0.81}}})
            config=root/'config.json';config.write_text('{}');state=root/'state.json'
            a,s=detect(data,state,config);self.assertTrue(a['baselineOnly']);self.assertEqual(a['newAlerts'],0)
            state.write_text(json.dumps(s))
            b,s=detect(data,state,config);self.assertEqual(b['newAlerts'],0)
            put('kev.json',{'vulnerabilities':[{'cveID':'CVE-2026-1111'},{'cveID':'CVE-2026-4444'}]})
            state.write_text(json.dumps(s));c,s=detect(data,state,config)
            self.assertEqual(c['newAlerts'],1);self.assertEqual(c['history'][0]['cve'],'CVE-2026-4444')
    def test_missing_data_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            with self.assertRaises(RuntimeError):detect(p,p/'state',p/'config')
if __name__=='__main__':unittest.main()
