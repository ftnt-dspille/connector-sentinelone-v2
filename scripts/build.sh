#!/usr/bin/env bash
# Rebuilds every generated file. PY needs pyfsr, YPY needs fsr_playbooks, FSRPB is the playbook compiler.
set -euo pipefail
cd "$(dirname "$0")/.."
"${YPY:-python3}" scripts/build_info.py
"${YPY:-python3}" scripts/sample_playbooks.py
"${YPY:-python3}" scripts/ingestion_spec.py
"${PY:-python3}" scripts/build_playbooks.py
