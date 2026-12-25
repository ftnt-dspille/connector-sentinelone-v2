import ast
import importlib
import json
import re

import pytest
import requests
from conftest import CONFIG, ROOT, ConnectorError

INFO = json.loads((ROOT / 'sentinelone-v2/info.json').read_text())
OPS = {op['operation']: op for op in INFO['operations']}
SHA1, SHA256 = 'a' * 40, 'b' * 64
VALUES = {'ids': '11, 22', 'threatID': '11,22', 'id': '11', 'threat_id': '11', 'note_id': '5', 'note': 'Seen', 'text': 'Seen', 'password': 'open-sesame', 'hash_id': SHA1, 'hashValue': SHA1,
          'sha256Value': SHA256, 'message': 'Hello', 'agent_application_id': '9', 'endpoint': '/web/api/v2.1/sites', 'method': 'GET', 'additional_fields': {}, 'query': 'text', 'tenant': False, 'cursor': '',
          'query_params': {'limit': 1}, 'body': '', 'limit': 10, 'max_records': 10, 'hours': 24, 'max_wait': 30, 'sortBy': 'createdAt', 'accountIds': '1', 'siteIds': '2, 3', 'groupIds': 4, 'toDate': '2026-02-02T03:04:05Z'}
CHANGES = [name for name, op in OPS.items() if op['category'] in ('containment', 'remediation') or name in ('initiate_agent_scan', 'abort_agent_scan', 'broadcast_message_to_agent', 'fetch_agent_logs', 'fetch_threat_file', 'add_note_to_a_threat')]


def form(name):
    """One complete form of an action."""
    return {**variants(OPS[name]['parameters'])[0], 'tenant': False, **({'ids': '11'} if name == 'fetch_threat_file' else {})}


def variants(fields):
    """Every form a person can fill in: one per choice that shows other fields, with every field set."""
    made = [{}]
    for f in fields:
        if f.get('onchange'):
            made = [{**one, f['name']: option, **more} for one in made for option in f['options'] for more in variants(f['onchange'].get(option, []))]
        else:
            value = VALUES.get(f['name'])
            if value is None:
                value = f['options'] if f['type'] == 'multiselect' else f['options'][1] if f['type'] == 'select' else '2026-01-02T03:04:05Z' if f['type'] == 'datetime' else f.get('value') or '1'
            made = [{**one, f['name']: value} for one in made]
    return made


def answer_for(call):
    if call.path.startswith('/sdl/'):
        return {'id': 'q1', 'stepsCompleted': 1, 'stepsTotal': 1, 'data': {'columns': [{'name': 'a'}], 'values': [['1']], 'matches': [{'a': 1}]}}
    if call.method == 'GET':
        return {'data': [{'id': '11'}, {'id': '22'}], 'pagination': {'nextCursor': None, 'totalItems': 2}}
    return {'data': [{'id': '1'}]} if call.path.endswith('restrictions') else {'data': {'affected': 1}}


@pytest.mark.parametrize('name', OPS)
def test_every_field_of_every_action_is_known_to_the_api(console, run, name):
    for params in variants(OPS[name]['parameters']):
        console.answers = [(200, answer_for, {})]
        console.strict = name != 'custom_endpoint'
        if params.get('target') == 'Every Agent in a Scope' or name in ('create_blacklist_item', 'run_query'):
            params['tenant'] = False
        if name == 'fetch_threat_file':
            params['ids'] = '11'
        run(name, **params)
    assert console.calls


def test_actions_and_definitions_match():
    assert set(importlib.import_module('sentinelone-v2.operations').operations) == set(OPS)


def test_sources_are_latin1_ascii_and_dash_free():
    for file in ROOT.glob('sentinelone-v2/**/*.py'):
        assert file.read_text().isascii()
        ast.parse(file.read_text())


# ---------------------------------------------------------------- 1. failures are failures
@pytest.mark.parametrize('name', [n for n in OPS if n != 'custom_endpoint'])
@pytest.mark.parametrize('status', [400, 401, 403, 404])
def test_a_refusal_is_an_error(console, run, name, status):
    console.answer(status, {'errors': [{'title': 'Refused', 'detail': 'because'}]})
    with pytest.raises(ConnectorError, match='%d.*Refused: because' % status):
        run(name, **form(name))


@pytest.mark.parametrize('name', CHANGES)
def test_nothing_changed_is_an_error(console, run, name):
    if name == 'create_blacklist_item':
        console.answer(200, {'data': []})
    else:
        console.answer(200, {'data': {'affected': 0}})
    with pytest.raises(ConnectorError, match='changed nothing|did not create'):
        run(name, **form(name))


def test_a_missing_threat_is_named(console, run):
    console.answer(200, {'data': [{'id': '11'}], 'pagination': {}})
    with pytest.raises(ConnectorError, match='22'):
        run('get_threat_details', ids='11,22')


def test_a_login_page_is_not_a_result(console, run):
    console.answer(200, '<html>Sign in</html>')
    with pytest.raises(ConnectorError, match='did not answer with JSON'):
        run('list_all_threats')


# ---------------------------------------------------------------- 2. only what was set is a filter
@pytest.mark.parametrize('name', ['get_agents', 'get_agent_count', 'list_all_threats', 'fetch_threats', 'get_applications', 'get_cve', 'get_alerts', 'get_blocklist'])
def test_defaults_do_not_filter(console, run, name):
    defaults = {f['name']: f.get('value', '') for f in OPS[name]['parameters']}
    run(name, **defaults)
    allowed = {'limit', 'sortBy', 'sortOrder'} | ({'type', 'includeParents', 'includeChildren'} if name == 'get_blocklist' else set())
    assert set(console.calls[-1].query) <= allowed


def test_yes_and_no_are_sent(console, run):
    run('get_agents', isActive='No', infected='Yes', isDecommissioned='Any')
    assert console.calls[-1].query['isActive'] == 'false' and console.calls[-1].query['infected'] == 'true'
    assert 'isDecommissioned' not in console.calls[-1].query


# ---------------------------------------------------------------- 3. never every agent by accident
WIDE = ['reconnect_agent', 'initiate_agent_scan', 'abort_agent_scan', 'broadcast_message_to_agent', 'fetch_agent_logs']


@pytest.mark.parametrize('name', WIDE + ['agent_action'])
@pytest.mark.parametrize('params', [{}, {'ids': ''}, {'ids': ' , '}, {'ids': []}, {'ids': None, 'isActive': 'Yes'}, {'target': 'Agents That Match'}, {'target': 'Agents That Match', 'isActive': 'Any', 'siteIds': '1'},
                                    {'target': 'Every Agent in a Scope'}, {'target': 'Every Agent in a Scope', 'siteIds': ''}, {'target': 'Every Agent in a Scope', 'tenant': True}, {'target': 'something else', 'ids': '1'}])
def test_no_target_is_refused_before_anything_is_sent(console, run, name, params):
    if name == 'agent_action' and params.get('ids') == '1':
        pytest.skip('has no target field')
    with pytest.raises(ConnectorError):
        run(name, message='Hello', action='Isolate Agent Network', **params)
    assert not console.calls


@pytest.mark.parametrize('params, sent', [({'ids': '1, 2'}, {'ids': ['1', '2']}), ({'ids': ['1', 2]}, {'ids': ['1', '2']}), ({'ids': 1}, {'ids': ['1']}),
                                          ({'target': 'Agents That Match', 'osTypes': ['Windows Legacy'], 'networkStatuses': ['Connected'], 'isActive': 'Yes'}, {'osTypes': ['windows_legacy'], 'networkStatuses': ['connected'], 'isActive': True}),
                                          ({'target': 'Every Agent in a Scope', 'siteIds': '7,8'}, {'siteIds': ['7', '8']})])
def test_the_target_is_sent_as_written(console, run, params, sent):
    console.answer(200, {'data': {'affected': 1}})
    run('initiate_agent_scan', **params)
    assert console.calls[-1].body['filter'] == sent


# ---------------------------------------------------------------- 4. inputs arrive as they were meant
def test_blocklist_scopes_are_lists(console, run):
    run('create_blacklist_item', osType='Windows', hashValue=SHA1.upper(), siteIds='11, 22', accountIds=3)
    assert console.calls[-1].body == {'data': {'type': 'black_hash', 'osType': 'windows', 'source': 'FortiSOAR', 'description': '', 'value': SHA1}, 'filter': {'accountIds': ['3'], 'siteIds': ['11', '22']}}


def test_several_threats_get_a_note(console, run):
    console.answer(200, {'data': {'affected': 2}})
    run('add_note_to_a_threat', threatID='1,2', note='x')
    assert console.calls[-1].body['filter'] == {'ids': ['1', '2']}


def test_a_note_is_updated_in_the_shape_the_api_reads(console, run):
    run('update_threat_note', id='1', note_id='2', text='new')
    assert (console.calls[-1].path, console.calls[-1].body) == ('/web/api/v2.1/threats/1/notes/2', {'data': {'text': 'new'}})


def test_an_id_cannot_change_the_path(console, run):
    console.strict = False
    run('get_threat_notes', id='../../users?x=1')
    assert '..%2F..%2Fusers%3Fx%3D1' in console.calls[-1].path


@pytest.mark.parametrize('given', ['2026-01-02T03:04:05Z', '2026-01-02T03:04:05.000+00:00', '2026-01-02T04:04:05+01:00', 1767323045, 1767323045000, '1767323045'])
def test_times_are_utc(console, run, given):
    run('fetch_threats', createdAt__gt=given)
    assert console.calls[-1].query['createdAt__gt'] == '2026-01-02T03:04:05.000000Z'


@pytest.mark.parametrize('name, params', [('create_blacklist_item', {'osType': 'Windows', 'hashValue': 'abc', 'siteIds': '1'}), ('create_blacklist_item', {'osType': 'Windows', 'siteIds': '1'}),
                                          ('create_blacklist_item', {'osType': 'Windows', 'hashValue': SHA1}), ('list_all_threats', {'limit': 5000}), ('list_all_threats', {'limit': 'many'}),
                                          ('fetch_threats', {'createdAt__gt': 'yesterday'}), ('set_analyst_verdict', {'ids': '1', 'analystVerdict': 'Benign'}), ('broadcast_message_to_agent', {'ids': '1', 'message': 'x' * 141}),
                                          ('fetch_threat_file', {'ids': '1,2', 'password': 'p'}), ('get_agents', {'additional_fields': '{bad'}), ('run_query', {'query': 'x'}), ('run_query', {'query': 'x', 'accountIds': '1', 'tenant': True})])
def test_wrong_input_is_refused_before_anything_is_sent(console, run, name, params):
    with pytest.raises(ConnectorError):
        run(name, **params)
    assert not console.calls


# ---------------------------------------------------------------- 5. the token stays on the console
@pytest.mark.parametrize('endpoint', ['https://other.example.net/web/api/v2.1/sites', 'http://sentinelone.example.com/web/api/v2.1/sites', '//other.example.net/web/api/v2.1/sites', '/other', '/web/api/../../x',
                                      'https://sentinelone.example.com@other.example.net/web/api/v2.1/sites', '@other.example.net/web/api/'])
def test_another_address_is_refused(console, run, endpoint):
    with pytest.raises(ConnectorError):
        run('custom_endpoint', method='GET', endpoint=endpoint)
    assert not console.calls


@pytest.mark.parametrize('endpoint', ['/web/api/v2.1/sites', 'web/api/v2.1/sites', 'https://sentinelone.example.com/web/api/v2.1/sites'])
@pytest.mark.parametrize('body', ['', None, {}, '{}'])
def test_an_empty_body_is_fine(console, run, endpoint, body):
    console.strict = False
    run('custom_endpoint', method='GET', endpoint=endpoint, body=body)
    assert (console.calls[-1].host, console.calls[-1].path, console.calls[-1].body) == ('sentinelone.example.com', '/web/api/v2.1/sites', None)


def test_patch_works_and_redirects_are_not_followed(console, run):
    console.strict = False
    run('custom_endpoint', method='PATCH', endpoint='/web/api/v2.1/x', body='{"a": 1}')
    assert (console.calls[-1].method, console.calls[-1].body) == ('PATCH', {'a': 1})
    console.answers = [(302, '', {'Location': 'https://other.example.net/'})]
    with pytest.raises(ConnectorError, match='redirected'):
        run('custom_endpoint', method='GET', endpoint='/web/api/v2.1/x')


# ---------------------------------------------------------------- 6. a busy console
def test_a_read_waits_as_told_and_goes_on(console, run):
    console.answer(429, {}, {'Retry-After': '7'}).answer(503, {}).answer(200, {'data': [{'id': '1'}], 'pagination': {}})
    assert len(run('list_all_threats')['data']) == 1
    assert console.waits == [7, 2]


def test_it_gives_up_with_a_reason(console, run):
    console.answer(429, {'errors': [{'title': 'Rate limit exceeded'}]})
    with pytest.raises(ConnectorError, match='Rate limit exceeded.*5 attempts'):
        run('list_all_threats')
    assert len(console.calls) == 5


def test_a_change_is_never_sent_twice_after_an_unclear_answer(console, run):
    for made in ((503, {'message': 'x'}, {}), (200, requests.exceptions.ReadTimeout(), {}), (200, requests.exceptions.ConnectionError(), {})):
        console.calls, console.answers = [], [made]
        with pytest.raises(ConnectorError):
            run('agent_action', action='Isolate Agent Network', ids='1')
        assert len(console.calls) == 1
    console.calls, console.answers = [], [(429, {}, {}), (200, {'data': {'affected': 1}}, {})]
    assert run('agent_action', action='Isolate Agent Network', ids='1') == {'affected': 1}


# ---------------------------------------------------------------- paging
def pager(total):
    rows = [{'id': str(n)} for n in range(total)]

    def page(call):
        start, size = int(call.query.get('cursor', 0)), int(call.query['limit'])
        return {'data': rows[start:start + size], 'pagination': {'nextCursor': str(start + size) if start + size < total else None, 'totalItems': total}}
    return page


@pytest.mark.parametrize('total, pages', [(0, 1), (1000, 1), (1001, 2), (1640, 2), (3500, 4)])
def test_every_threat_is_fetched(console, run, total, pages):
    console.answers = [(200, pager(total), {})]
    got = run('fetch_threats', updatedAt__gt='2026-01-01T00:00:00Z')
    assert [row['id'] for row in got['data']] == [str(n) for n in range(total)] and not got['truncated']
    assert len(console.calls) == pages and all(c.query['sortBy'] == 'updatedAt' and c.query['sortOrder'] == 'asc' and 'updatedAt__gt' in c.query for c in console.calls)


def test_a_cap_is_said(console, run):
    console.answers = [(200, pager(3500), {})]
    got = run('fetch_threats', max_records=1200)
    assert len(got['data']) == 1200 and got['truncated'] and got['pagination']['totalItems'] == 3500


def test_a_marker_that_repeats_is_an_error(console, run):
    console.answer(200, {'data': [{'id': '1'}], 'pagination': {'nextCursor': 'same'}})
    with pytest.raises(ConnectorError, match='twice'):
        run('fetch_threats')


# ---------------------------------------------------------------- 7. queries
def test_a_query_is_launched_polled_and_removed(console, run):
    console.answer(200, {'id': 'q/1', 'stepsCompleted': 0, 'stepsTotal': 0, 'data': None}, {'X-Dataset-Query-Forward-Tag': 'shard-7'})
    console.answer(200, {'id': 'q/1', 'stepsCompleted': 1, 'stepsTotal': 3})
    console.answer(200, {'id': 'q/1', 'stepsCompleted': 3, 'stepsTotal': 3, 'data': {'columns': [{'name': 'host'}, {'name': 'n'}], 'values': [['a', 1], ['b', 2]], 'matchCount': 3}})
    console.answer(204, '')
    got = run('run_query', query='x | group n=count() by host', accountIds='1', fromDate='2026-01-01T00:00:00Z', toDate='2026-01-02T00:00:00Z')
    assert got['data'] == [{'host': 'a', 'n': 1}, {'host': 'b', 'n': 2}] and got['matchCount'] == 3
    launch, first, second, removed = console.calls
    assert launch.body == {'queryType': 'PQ', 'tenant': False, 'accountIds': ['1'], 'queryPriority': 'HIGH', 'startTime': '2026-01-01T00:00:00.000000Z', 'endTime': '2026-01-02T00:00:00.000000Z',
                           'pq': {'query': 'x | group n=count() by host', 'resultType': 'TABLE'}}
    assert [c.headers['Authorization'] for c in console.calls] == ['Bearer test-token'] * 4
    assert [c.headers['X-Dataset-Query-Forward-Tag'] for c in (first, second, removed)] == ['shard-7'] * 3
    assert (second.query, removed.method, removed.path) == ({'lastStepSeen': '1'}, 'DELETE', '/sdl/v2/api/queries/q%2F1')


def test_a_query_that_takes_too_long_is_removed(console, run, monkeypatch):
    ticks = iter(range(0, 1000, 4))
    monkeypatch.setattr(importlib.import_module('sentinelone-v2.client').time, 'monotonic', lambda: next(ticks))
    console.answer(200, {'id': 'q1', 'stepsCompleted': 0, 'stepsTotal': 3})
    with pytest.raises(ConnectorError, match='did not finish within 5 seconds'):
        run('run_query', query='x', tenant=True, max_wait=5)
    assert console.calls[-1].method == 'DELETE'


# ---------------------------------------------------------------- configuration, health, package
def test_health_needs_a_token_that_can_read_threats(console):
    connector = importlib.import_module('sentinelone-v2.connector').SentinelOneV2()
    assert connector.check_health(CONFIG)
    assert console.calls[-1].headers['Authorization'] == 'apiToken test-token' and console.calls[-1].timeout == 60
    console.answers = [(401, {'errors': [{'title': 'Authentication Failed'}]}, {})]
    for wrong in (CONFIG, {**CONFIG, 'host_name': ''}, {**CONFIG, 'host_name': 'http://x'}, {**CONFIG, 'apiToken': ''}):
        with pytest.raises(ConnectorError):
            connector.check_health(wrong)


def test_release_notes_are_for_this_version():
    assert re.search(r'^#+ .*%s' % re.escape(INFO['version']), (ROOT / 'sentinelone-v2/release_notes.md').read_text(), re.M)


def test_every_action_has_an_output_model():
    pytest.importorskip('pydantic')
    assert set(importlib.import_module('sentinelone-v2.typed').OPERATION_MODELS) == set(OPS)
