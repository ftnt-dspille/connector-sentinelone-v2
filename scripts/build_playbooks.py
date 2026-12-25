#!/usr/bin/env python3
"""Compiles both YAML files into sentinelone-v2/playbooks/playbooks.json. Needs fsrpb (pip install fsr-playbooks) and pyfsr."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from pyfsr.connector_live import pin_own_connector, strip_box_config_ids

ROOT = Path(__file__).resolve().parent.parent
FOLDER = ROOT / 'sentinelone-v2/playbooks'
info = json.loads((ROOT / 'sentinelone-v2/info.json').read_text())
whole = None
for name in ('playbooks', 'ingestion'):
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / 'out.json'
        done = subprocess.run([os.environ.get('FSRPB', 'fsrpb'), 'compile', '--lax', str(FOLDER / (name + '.yaml')), '-o', str(out)], capture_output=True, text=True)
        # --lax only because the catalog does not know this connector yet. Every other complaint stops the build.
        other = [line for line in (done.stdout + done.stderr).splitlines() if line.startswith('[') and 'unknown_connector' not in line and 'unknown_operation' not in line]
        if done.returncode or other:
            sys.exit(done.stdout + done.stderr)
        part = json.loads(out.read_text())
    if whole:
        whole['data'] += part['data']
    else:
        whole = part


def freeze(node):
    for item in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
        freeze(item)
    if isinstance(node, dict) and 'lastModifyDate' in node:
        node['lastModifyDate'] = 1767225600


freeze(whole)
pin_own_connector(whole, info['name'], info['version'])
strip_box_config_ids(whole)
for collection in whole['data']:                       # the run log prints this name on each step
    for step in (step for playbook in collection['workflows'] for step in playbook['steps']):
        if (step.get('arguments') or {}).get('connector') == info['name']:
            step['arguments']['name'] = info['label']
(FOLDER / 'playbooks.json').write_text(json.dumps(whole, indent=2) + '\n')
print({c['name']: len(c['workflows']) for c in whole['data']})
