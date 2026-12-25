"""The connector against mockpack's stateful SentinelOne, over real HTTPS. Set MOCKPACK_S1_URL to a running pack, for example
https://127.0.0.1:8765/sentinelone (mockpack serve packs/sentinelone --tls). Without it these tests are skipped.

With WRITE_SCHEMAS=1 the answers become the output schemas in scripts/output_schemas.json."""
import importlib
import json
import os

import pytest
from conftest import ROOT, ConnectorError

URL = os.environ.get('MOCKPACK_S1_URL')
pytestmark = pytest.mark.skipif(not URL, reason='MOCKPACK_S1_URL is not set')
THREAT, AGENT, HASH = 's1-ce7f8fbeebef', '1900000000000417', 'e67ff9c4f2031687da7a67283666f2a6bb7b9776'
SEEN = {}
pytest.importorskip('pydantic')
MODELS = importlib.import_module('sentinelone-v2.typed').OPERATION_MODELS


def shape(value):
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    return [shape(value[0])] if isinstance(value, list) and value else [] if isinstance(value, list) else ''


@pytest.fixture(scope='module')
def run():
    connector = importlib.import_module('sentinelone-v2.connector').SentinelOneV2()
    config = {'host_name': URL, 'apiToken': 'demo-api-token', 'verify_ssl': False}
    assert connector.check_health(config)

    def call(operation, **params):
        result = connector.execute(config, operation, params)
        MODELS[operation].model_validate(result)
        kept = SEEN.get(operation)
        if not kept or isinstance(kept, dict) and not kept.get('data', True):                  # an empty list says nothing about its records
            SEEN[operation] = result
        return result
    yield call
    if os.environ.get('WRITE_SCHEMAS'):
        (ROOT / 'scripts/output_schemas.json').write_text(json.dumps({k: shape(v) for k, v in sorted(SEEN.items()) if k not in ('custom_endpoint', 'export_applications_risk')}, indent=1) + '\n')


def test_investigate(run):
    assert run('get_threat_details', ids=THREAT)[0]['threatInfo']['sha1'] == HASH
    assert run('get_threat_events', threat_id=THREAT)['data'][0]['agentName'] == 'WKS-FIN-0417'
    assert run('get_threat_timeline', id=THREAT, sortOrder='Ascending')['data'][0]['activityType'] == 19
    assert run('get_hash_details', hash_id=HASH) == {'verdict': 'malicious'}
    assert {t['id'] for t in run('list_all_threats', fetch_all='true')['data']} >= {THREAT}
    assert run('get_agents', computerName__like='WKS')['data'] and run('get_agent_count', infected='Yes')['total'] >= 1
    assert run('get_agent_application', ids=AGENT) and run('get_applications')['data']
    risk = run('get_cve', endpointName__contains='WKS-FIN', severities=['Critical'])['data'][0]
    assert risk['severity'] == 'CRITICAL'
    assert run('get_application_cve', agent_application_id=risk['applicationId'])['data'][0]['cveId'] == risk['cveId']


def test_contain_and_release(run):
    def network():
        return run('get_agents', ids=AGENT)['data'][0]['networkStatus']
    assert run('agent_action', action='Isolate Agent Network', ids=AGENT) == {'affected': 1} and network() == 'disconnected'
    assert run('reconnect_agent', target='Agent IDs', ids=AGENT) == {'affected': 1} and network() == 'connected'
    for name in ('initiate_agent_scan', 'abort_agent_scan', 'fetch_agent_logs'):
        assert run(name, ids=AGENT) == {'affected': 1}
    assert run('broadcast_message_to_agent', ids=AGENT, message='Please call the service desk') == {'affected': 1}
    assert run('mitigate_threats', action='Quarantine', ids=THREAT) == {'affected': 1}
    run('set_analyst_verdict', ids=THREAT, analystVerdict='True Positive')
    run('change_incident_status', threatID=THREAT, incidentStatus='Resolved')
    info = run('get_threat_details', ids=THREAT)[0]['threatInfo']
    assert (info['analystVerdict'], info['incidentStatus'], info['mitigationStatus']) == ('true_positive', 'resolved', 'mitigated')
    assert run('fetch_threat_file', ids=THREAT, password='open-sesame') == {'affected': 1}


def test_notes_and_blocklist(run):
    run('add_note_to_a_threat', threatID=THREAT, note='Seen')
    note = run('get_threat_notes', id=THREAT)['data'][0]
    assert run('update_threat_note', id=THREAT, note_id=note['id'], text='Changed')['text'] == 'Changed'
    run('delete_threat_note', id=THREAT, note_id=note['id'])
    fresh = os.urandom(20).hex()
    assert run('create_blacklist_item', osType='Windows', hashValue=fresh, tenant=True, description='test')[0]['value'] == fresh
    assert run('get_blocklist', value=fresh)['data'][0]['value'] == fresh
    with pytest.raises(ConnectorError, match='Already Exists'):
        run('create_blacklist_item', osType='Windows', hashValue=fresh, tenant=True)


def test_hunt(run):
    query = "tgt.file.sha1='%s' | group hits=count() by endpoint.name" % HASH
    assert {'endpoint.name': 'WKS-FIN-0417', 'hits': 2} in run('run_query', query=query, tenant=True, hours=720)['data']
    assert run('run_query', query_type='Event Search', query="tgt.file.sha1='%s'" % HASH, tenant=True, hours=720, limit=1)['truncated']


def test_a_wrong_id_is_an_error(run):
    for name, params in (('get_threat_details', {'ids': 'nope'}), ('agent_action', {'action': 'Isolate Agent Network', 'ids': 'nope'}), ('get_threat_notes', {'id': 'nope'})):
        with pytest.raises(ConnectorError):
            run(name, **params)


def test_ingestion_pull(run):
    got = run('fetch_threats', updatedAt__gt='2020-01-01T00:00:00Z')
    times = [t['threatInfo']['updatedAt'] for t in got['data']]
    assert times == sorted(times) and got['pagination']['totalItems'] == len(times)
    assert not run('fetch_threats', updatedAt__gt='2090-01-01T00:00:00Z')['data']


def test_any_other_call(run):
    assert run('custom_endpoint', method='GET', endpoint='/web/api/v2.1/agents/count')['data']['total'] >= 1
    assert run('get_alerts')['data'] == []
    assert 'attachment' in run('export_applications_risk', severities=['Critical'])
