"""RedWolf Labs: threat library refresh for the operations dashboard.

Writes data/threat_library.json from MITRE ATT&CK Enterprise (the official STIX 2.1 bundle in
github.com/mitre-attack/attack-stix-data). For every threat group (intrusion set) that is not revoked or
deprecated, it keeps the group's names, aliases, last change and ATT&CK page, and each technique the group
is documented as using: the technique ID, name, tactic, ATT&CK page, and MITRE's procedure example, which
says how the group used it (citations removed, shortened).

The operations dashboard matches these groups to its threat actors by ATT&CK group ID (G0000), adds the
techniques its own library does not already list, and shows the procedures. ATT&CK changes a few times a
year; the job runs daily and only commits when the content changes.

ATT&CK is (c) The MITRE Corporation, used under its terms of use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""
import datetime as dt
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / 'data' / 'threat_library.json'
SRC = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
UA = 'RedWolfLabs-feed-builder/1.0'
PROC_MAX = 320


def ext_id(o):
    for r in o.get('external_references') or []:
        if r.get('source_name') == 'mitre-attack' and r.get('external_id'):
            return r['external_id'], r.get('url', '')
    return '', ''


def live(o):
    return not o.get('revoked') and not o.get('x_mitre_deprecated')


def clean(text, limit=PROC_MAX):
    t = re.sub(r'\(Citation:[^)]*\)', '', text or '')
    t = re.sub(r'\[([^\]]+)\]\(https?://[^)]+\)', r'\1', t)          # [name](link) -> name
    t = re.sub(r'<code>|</code>', '', t)
    t = re.sub(r'\s+', ' ', t).strip().replace(' .', '.').replace(' ,', ',')
    if len(t) > limit:
        cut = t[:limit].rsplit(' ', 1)[0].rstrip(',;:')
        t = cut + '…'
    return t


def first_sentence(text):
    t = clean(text, 600)
    m = re.match(r'(.+?\.)(\s|$)', t)
    return m.group(1) if m else t


def build(bundle):
    objs = bundle['objects']
    coll = next((o for o in objs if o['type'] == 'x-mitre-collection'), {})
    tactic_name = {o['x_mitre_shortname']: o['name'] for o in objs if o['type'] == 'x-mitre-tactic' and live(o)}

    techs = {}
    for o in objs:
        if o['type'] != 'attack-pattern' or not live(o):
            continue
        tid, url = ext_id(o)
        if not tid:
            continue
        phases = [tactic_name.get(p['phase_name'], p['phase_name']) for p in o.get('kill_chain_phases') or [] if p.get('kill_chain_name') == 'mitre-attack']
        techs[o['id']] = {'id': tid, 'name': o['name'], 'tactics': phases, 'url': url}
    # sub-techniques are named "Parent: Sub", as on the ATT&CK site
    by_tid = {t['id']: t for t in techs.values()}
    for t in techs.values():
        if '.' in t['id'] and t['id'].split('.')[0] in by_tid:
            t['parent'] = by_tid[t['id'].split('.')[0]]['name']

    groups = {}
    for o in objs:
        if o['type'] != 'intrusion-set' or not live(o):
            continue
        gid, url = ext_id(o)
        if not gid:
            continue
        groups[o['id']] = {'id': gid, 'name': o['name'], 'aliases': [a for a in o.get('aliases') or [] if a != o['name']],
                           'modified': (o.get('modified') or '')[:10], 'url': url, 'summary': first_sentence(o.get('description')),
                           'techniques': {}}
    for r in objs:
        if r['type'] != 'relationship' or r.get('relationship_type') != 'uses' or not live(r):
            continue
        g, t = groups.get(r['source_ref']), techs.get(r['target_ref'])
        if not g or not t:
            continue
        cur = g['techniques'].get(t['id'])
        proc = clean(r.get('description'))
        if cur and len(cur['procedure']) >= len(proc):
            continue
        g['techniques'][t['id']] = {'id': t['id'], 'name': (t['parent'] + ': ' + t['name']) if t.get('parent') else t['name'],
                                    'tactic': t['tactics'][0] if t['tactics'] else '', 'procedure': proc, 'url': t['url'],
                                    'documented': (r.get('created') or '')[:10]}
    out = {}
    for g in groups.values():
        g['techniques'] = sorted(g['techniques'].values(), key=lambda x: x['id'])
        out[g['id']] = g
    return {
        'source': 'MITRE ATT&CK Enterprise',
        'attack_version': coll.get('x_mitre_version', ''),
        'attack_modified': (coll.get('modified') or '')[:10],
        'generated': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'credit': 'MITRE ATT&CK®, © The MITRE Corporation. Used under the ATT&CK terms of use.',
        'terms': 'https://attack.mitre.org/resources/legal-and-branding/terms-of-use/',
        'groups': dict(sorted(out.items())),
    }


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else SRC
    if src.startswith('http'):
        with urllib.request.urlopen(urllib.request.Request(src, headers={'User-Agent': UA}), timeout=180) as r:
            bundle = json.loads(r.read())
    else:
        bundle = json.loads(pathlib.Path(src).read_text(encoding='utf-8'))
    lib = build(bundle)
    if len(lib['groups']) < 50:
        sys.exit('Too few groups in the ATT&CK bundle (%d); keeping the previous file.' % len(lib['groups']))
    old = json.loads(OUT.read_text(encoding='utf-8')) if OUT.exists() else {}
    same = {k: v for k, v in old.items() if k != 'generated'} == {k: v for k, v in lib.items() if k != 'generated'}
    if same:
        print('No change in ATT&CK v%s.' % lib['attack_version'])
        return
    OUT.write_text(json.dumps(lib, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
    n = sum(len(g['techniques']) for g in lib['groups'].values())
    print('Wrote %s: ATT&CK v%s, %d groups, %d group techniques.' % (OUT.name, lib['attack_version'], len(lib['groups']), n))


if __name__ == '__main__':
    main()
