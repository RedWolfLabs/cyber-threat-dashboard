# cyber-threat-dashboard
Cybersecurity Early-Warning and Vulnerability Intelligence Dashboard

## Threat library (MITRE ATT&CK)

`update_threat_library.py` rebuilds `data/threat_library.json` every day from MITRE ATT&CK Enterprise (the official STIX data in mitre-attack/attack-stix-data): each threat group with its aliases and the techniques it is documented as using, with MITRE's procedure examples. The RPE Operations app reads it with **Check for updates**. ATT&CK® is © The MITRE Corporation, used under its terms of use.
