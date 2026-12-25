#!/usr/bin/env python3
"""Writes sentinelone-v2/playbooks/ingestion.yaml, the Data Ingestion collection. Needs fsr_playbooks (pip install fsr-playbooks).

One run reads every threat that was created or changed since the last run, in one step, and writes it to Alerts under the
threat ID. Threats arrive in floods (1,600 at once is normal), so records are written in batches."""
import json
from pathlib import Path

import yaml
from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, ingestion_template

ROOT = Path(__file__).resolve().parent.parent
VERSION = json.loads((ROOT / 'sentinelone-v2/info.json').read_text())['version']
SAMPLE = {
    'id': '1000000000000000001', 'agentDetectionInfo': {'agentIpV4': '192.0.2.10', 'agentLastLoggedInUserName': 'example.user', 'siteName': 'Default site'},
    'agentRealtimeInfo': {'agentId': '2000000000000000001', 'agentComputerName': 'EXAMPLE-PC', 'agentOsType': 'windows', 'agentNetworkStatus': 'connected'},
    'threatInfo': {'threatName': 'example.exe', 'classification': 'Malware', 'confidenceLevel': 'malicious', 'analystVerdict': 'undefined', 'incidentStatus': 'unresolved',
                   'mitigationStatus': 'not_mitigated', 'filePath': '/example/example.exe', 'sha1': 'da39a3ee5e6b4b0d3255bfef95601890afd80709', 'processUser': 'example.user',
                   'createdAt': '2026-01-01T00:00:00Z', 'updatedAt': '2026-01-01T00:00:00Z'}}
INFO = "(vars.item.threatInfo | default({}, true))"
AGENT = "(vars.item.agentRealtimeInfo | default({}, true))"


def value(where, name):
    return "{{ %s['%s'] | default('unknown', true) | e }}" % (where, name)


spec = IngestionSpec(
    slug='sentinelone-v2', label='SentinelOne v2', module='alerts', source_id_field='id', source_id_prefix='s1-', records_path='data', version=VERSION,
    fetch_connector='sentinelone-v2', fetch_operation='fetch_threats',
    fetch_params={'updatedAt__gt': '{{ vars.window_from }}', 'max_records': '{{ vars.max_items }}'},
    fetch_comment='Reads all pages. The window is on the time of the last change, so a threat that changed comes back and its alert is updated, never doubled.',
    name_template="{{ ((%s['threatName'] | default('Threat', true)) ~ ' on ' ~ (%s['agentComputerName'] | default('unknown computer', true))) | truncate(250) }}" % (INFO, AGENT),
    description_template='SentinelOne found ' + value(INFO, 'threatName') + ' on ' + value(AGENT, 'agentComputerName') + '.<br>File: ' + value(INFO, 'filePath') + '<br>SHA1: ' + value(INFO, 'sha1')
    + '<br>User: ' + value(INFO, 'processUser') + '<br>Mitigation: ' + value(INFO, 'mitigationStatus') + '<br>Status in SentinelOne: ' + value(INFO, 'incidentStatus')
    + '<br>Analyst verdict: ' + value(INFO, 'analystVerdict'),
    severity_expr=INFO + "['confidenceLevel']", severity_map={'malicious': 'High', 'suspicious': 'Medium'}, default_severity='Medium',
    type_expr=INFO + "['classification']", type_map={'malware': 'Malware', 'ransomware': 'Malware', 'trojan': 'Malware'},
    sample_record=SAMPLE, bulk=True, backfill_days=7, max_items=10000, lag_seconds=60, collection='Sample - SentinelOne v2 Ingestion - ' + VERSION)

if __name__ == '__main__':
    out = ROOT / 'sentinelone-v2/playbooks/ingestion.yaml'
    out.write_text('# Written by scripts/ingestion_spec.py. Change that file, not this one.\n\n' + yaml.dump(ingestion_template(spec), Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=110))
    print(out)
