"""The actions of the SentinelOne v2 connector. Every filter name is a field of the management API v2.1."""
import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from connectors.core.connector import ConnectorError

from .client import API, PAGE, SentinelOne, path

YES_NO = {'yes': 'true', 'no': 'false', 'true': 'true', 'false': 'false'}
FLAGS = ('isActive', 'infected', 'isDecommissioned', 'agentIsActive')
OS_TYPES = {'macos': 'macos', 'windows': 'windows', 'linux': 'linux', 'windows legacy': 'windows_legacy', 'windows_legacy': 'windows_legacy'}
SCOPES = ('accountIds', 'siteIds', 'groupIds')
SELECTORS = ('computerName__like', 'query', 'osTypes', 'networkStatuses', 'agentVersions', 'infected', 'isActive', 'isDecommissioned')
VERDICTS = {'true positive': 'true_positive', 'false positive': 'false_positive', 'suspicious': 'suspicious', 'undefined': 'undefined'}
STATUSES = {'unresolved': 'unresolved', 'in progress': 'in_progress', 'resolved': 'resolved'}
MOST = 10000


# ---------------------------------------------------------------- reading what a playbook hands over
def empty(value):
    return value is None or value == '' or value == [] or value == {}


def items(value):
    """A list, whatever a playbook gives: a list, one number, or text separated by commas or line breaks."""
    if empty(value) or isinstance(value, bool):
        return []
    if isinstance(value, str) and value.strip().startswith('['):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    parts = value if isinstance(value, (list, tuple, set)) else re.split(r'[,\n]', str(value))
    return list(dict.fromkeys(str(part).strip() for part in parts if not empty(part) and str(part).strip()))


def need(params, name, title):
    found = items(params.get(name))
    if not found:
        raise ConnectorError('%s is empty.' % title)
    return found


def one(params, name, title):
    found = need(params, name, title)
    if len(found) > 1:
        raise ConnectorError('%s takes one value, not %d.' % (title, len(found)))
    return found[0]


def text(params, name, title):
    value = params.get(name)
    if empty(value) or not str(value).strip():
        raise ConnectorError('%s is empty.' % title)
    return str(value)


def number(params, name, title, default, least, most):
    value = params.get(name)
    if empty(value):
        return default
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ConnectorError('%s must be a whole number.' % title)
    if not least <= value <= most:
        raise ConnectorError('%s must be between %d and %d.' % (title, least, most))
    return value


def choice(params, name, title, known, default=None):
    value = params.get(name)
    if empty(value) and default is not None:
        return default
    key = str(value or '').strip().lower().replace('_', ' ')
    if key not in known:
        raise ConnectorError('%s must be one of: %s.' % (title, ', '.join(word.title() for word in known)))
    return known[key]


def extra(params):
    more = params.get('additional_fields')
    if isinstance(more, str) and more.strip():
        try:
            more = json.loads(more)
        except ValueError:
            raise ConnectorError('Additional Fields is not valid JSON.')
    if empty(more):
        return {}
    if not isinstance(more, dict):
        raise ConnectorError('Additional Fields must be a JSON object, for example {"classifications": "Malware"}.')
    return {key: value for key, value in more.items() if not empty(value)}


def moment(value, title):
    """Text or a FortiSOAR date as the UTC time the API reads."""
    if isinstance(value, (int, float)) or re.fullmatch(r'\d{9,13}(\.\d+)?', str(value).strip()):
        value = float(value)
        when = datetime.fromtimestamp(value / 1000 if value > 1e11 else value, timezone.utc)
    else:
        try:
            when = datetime.fromisoformat(re.sub(r'\.(\d{1,6})\d*', lambda m: '.' + m.group(1).ljust(6, '0'), str(value).strip().replace('Z', '+00:00')))
        except ValueError:
            raise ConnectorError('%s is not a date and time: %s' % (title, value))
        when = when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)
    return when.strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def fields(params, names):
    """The filters a playbook has set. Lists stay lists; an empty or "Any" value is no filter."""
    found = {}
    for name in names:
        value = params.get(name)
        if name in FLAGS:
            word = str(value).strip().lower() if not empty(value) else 'any'
            if word != 'any':
                if word not in YES_NO:
                    raise ConnectorError('%s must be Any, Yes or No.' % name)
                found[name] = YES_NO[word]
        elif empty(value):
            continue
        elif '__' in name and name.split('__')[1] in ('gt', 'gte', 'lt', 'lte') and 'At__' in name:
            found[name] = moment(value, name)
        elif name == 'osTypes':
            unknown = [word for word in items(value) if word.lower() not in OS_TYPES]
            if unknown:
                raise ConnectorError('OS Types has an unknown value: %s' % ', '.join(unknown))
            found[name] = [OS_TYPES[word.lower()] for word in items(value)]
        elif name in ('networkStatuses', 'incidentStatuses', 'analystVerdicts', 'severities', 'riskLevels'):
            words = [word.lower().replace(' ', '_') for word in items(value)]
            found[name] = [word.upper() for word in words] if name == 'severities' else words
        elif name.endswith(('Ids', 'Hashes', 'Versions', '__contains')) or name in ('ids', 'classifications'):
            found[name] = items(value)
        else:
            found[name] = str(value).strip()
    return found


def as_query(found):
    return {name: ','.join(value) if isinstance(value, list) else value for name, value in found.items()}


def as_filter(found):
    """The same filters for the body of a change, where yes and no are booleans."""
    return {name: value == 'true' if name in FLAGS else value for name, value in found.items()}


def listing(client, target, params, names, sort=None):
    """A list action: one page, or every page when Fetch All Pages is set."""
    query = {**as_query(fields(params, names)), **as_query({k: items(v) if isinstance(v, list) else v for k, v in extra(params).items()})}
    order = str(params.get('sortOrder') or '').strip().lower()
    if order:
        query['sortOrder'] = {'ascending': 'asc', 'descending': 'desc'}.get(order, order)
    if not empty(params.get('sortBy') or sort):
        query['sortBy'] = params.get('sortBy') or sort
    if str(params.get('fetch_all')).lower() == 'true':
        return client.every(target, query, number(params, 'max_records', 'Maximum Records', MOST, 1, 100000))
    query['limit'] = number(params, 'limit', 'Limit', 50, 1, PAGE)
    if not empty(params.get('cursor')):
        query['cursor'] = str(params['cursor'])
    elif not empty(params.get('skip')):
        query['skip'] = number(params, 'skip', 'Skip', 0, 0, 1000)
    return client.page(target, query)


# ---------------------------------------------------------------- threats
WINDOW = ('createdAt__gt', 'createdAt__lt', 'updatedAt__gt', 'updatedAt__lt')
THREATS = WINDOW + ('ids', 'agentIds', 'contentHashes', 'displayName', 'query', 'incidentStatuses', 'analystVerdicts', *SCOPES)


def fetch_threats(client, params):
    """Every matching threat. Sorted by the time the window is on, oldest first, so new threats land on the last page."""
    by_update = not empty(params.get('updatedAt__gt')) or not empty(params.get('updatedAt__lt'))
    return listing(client, 'threats', {'sortOrder': 'asc', **params, 'fetch_all': True}, THREATS, 'updatedAt' if by_update else 'createdAt')


def list_all_threats(client, params):
    return listing(client, 'threats', params, THREATS)


def get_threat_details(client, params):
    ids = need(params, 'ids', 'Threat IDs')
    found = client.every('threats', {'ids': ','.join(ids)}, len(ids))['data']
    missing = sorted(set(ids) - {str(row.get('id')) for row in found})
    if missing:
        raise ConnectorError('SentinelOne has no threat with this ID, or the API token cannot see it: %s' % ', '.join(missing))
    return found


def get_threat_events(client, params):
    return listing(client, path('threats/{id}/explore/events', id=one(params, 'threat_id', 'Threat ID')), params, ('eventId', 'processName__like'))


def get_threat_timeline(client, params):
    return listing(client, path('threats/{id}/timeline', id=one(params, 'id', 'Threat ID')), params, ('query',))


def threat_change(client, target, params, data, name='ids', title='Threat IDs'):
    ids = need(params, name, title)
    return client.change('POST', target, {'data': data, 'filter': {'ids': ids}}, 'threat ' + ', '.join(ids))


def set_analyst_verdict(client, params):
    return threat_change(client, 'threats/analyst-verdict', params, {'analystVerdict': choice(params, 'analystVerdict', 'Analyst Verdict', VERDICTS)})


def change_incident_status(client, params):
    return threat_change(client, 'threats/incident', params, {'incidentStatus': choice(params, 'incidentStatus', 'Incident Status', STATUSES)}, 'threatID')


def mitigate_threats(client, params):
    known = {'kill': 'kill', 'quarantine': 'quarantine', 'un-quarantine': 'un-quarantine', 'remediate': 'remediate', 'rollback-remediation': 'rollback-remediation'}
    return threat_change(client, 'threats/mitigate/' + choice(params, 'action', 'Action', known), params, {})


def fetch_threat_file(client, params):
    return threat_change(client, 'threats/fetch-file', {'ids': one(params, 'ids', 'Threat ID')}, {'password': text(params, 'password', 'Password')})


def add_note_to_a_threat(client, params):
    return threat_change(client, 'threats/notes', params, {'text': text(params, 'note', 'Note')}, 'threatID')


def get_threat_notes(client, params):
    return listing(client, path('threats/{id}/notes', id=one(params, 'id', 'Threat ID')), params, ('creatorId', 'creator__like'))


def update_threat_note(client, params):
    target = path('threats/{id}/notes/{note}', id=one(params, 'id', 'Threat ID'), note=one(params, 'note_id', 'Note ID'))
    return client.send('PUT', target, {'data': {'text': text(params, 'text', 'Note')}}).get('data') or {}


def delete_threat_note(client, params):
    target = path('threats/{id}/notes/{note}', id=one(params, 'id', 'Threat ID'), note=one(params, 'note_id', 'Note ID'))
    return client.send('DELETE', target).get('data') or {}


# ---------------------------------------------------------------- hashes and the blocklist
def sha(value, length, title):
    value = str(value or '').strip().lower()
    if value and not re.fullmatch('[0-9a-f]{%d}' % length, value):
        raise ConnectorError('%s must have %d hexadecimal characters.' % (title, length))
    return value


def get_hash_details(client, params):
    value = sha(one(params, 'hash_id', 'SHA1 Hash'), 40, 'SHA1 Hash')
    data = client.get(path('hashes/{hash}/verdict', hash=value)).get('data')
    return data if isinstance(data, dict) else {'verdict': data}


def scope(params, must=True):
    found = {name: items(params.get(name)) for name in SCOPES if items(params.get(name))}
    if str(params.get('tenant')).lower() == 'true':
        if found:
            raise ConnectorError('Choose either Whole Tenant, or accounts, sites or groups.')
        return {'tenant': True}
    if must and not found:
        raise ConnectorError('Enter at least one account, site or group ID, or select Whole Tenant.')
    return found


def create_blacklist_item(client, params):
    sha1, sha256 = sha(params.get('hashValue'), 40, 'SHA1 Hash'), sha(params.get('sha256Value'), 64, 'SHA256 Hash')
    if not (sha1 or sha256):
        raise ConnectorError('Enter a SHA1 hash, a SHA256 hash, or both.')
    data = {'type': 'black_hash', 'osType': choice(params, 'osType', 'OS Type', {k: v for k, v in OS_TYPES.items() if '_' not in k}),
            'source': 'FortiSOAR', 'description': str(params.get('description') or '')}
    data.update({name: value for name, value in (('value', sha1), ('sha256Value', sha256)) if value})
    created = client.send('POST', 'restrictions', {'data': data, 'filter': scope(params)}).get('data')
    if not created:
        raise ConnectorError('SentinelOne did not create a blocklist item.')
    return created


def get_blocklist(client, params):
    fixed = {'type': 'black_hash', 'includeParents': 'true', 'includeChildren': 'true'}
    if 'tenant' in scope(params, must=False):
        fixed['tenant'] = 'true'
    return listing(client, 'restrictions', {**params, 'additional_fields': {**fixed, **extra(params)}}, ('ids', 'value', 'osTypes', 'query', *SCOPES))


# ---------------------------------------------------------------- agents
AGENTS = ('ids', *SELECTORS, 'lastLoggedInUserName__contains', 'networkInterfaceInet__contains', 'externalIp__contains', *SCOPES)


def get_agents(client, params):
    return listing(client, 'agents', params, AGENTS)


def get_agent_count(client, params):
    return client.get('agents/count', {**as_query(fields(params, AGENTS)), **extra(params)}).get('data') or {}


def get_agent_application(client, params):
    return client.get('agents/applications', {'ids': ','.join(need(params, 'ids', 'Agent IDs'))}).get('data') or []


def get_agent_passphrase(client, params):
    return listing(client, 'agents/passphrases', {**params, 'ids': need(params, 'ids', 'Agent IDs')}, ('ids',))


def agents_by_id(client, action, params, data=None):
    ids = need(params, 'ids', 'Agent IDs')
    return client.change('POST', 'agents/actions/' + action, {'filter': {'ids': ids}, 'data': data or {}}, 'agent ' + ', '.join(ids))


def agent_action(client, params):
    known = {'isolate agent network': 'disconnect', 'decommission agent': 'decommission', 'uninstall agent': 'uninstall',
             'shutdown agent': 'shutdown', 'restart agent': 'restart-machine'}
    return agents_by_id(client, choice(params, 'action', 'Action', known), params)


def targets(params):
    """Which agents a wider action reaches. Nothing is ever sent to every agent because a field was left empty."""
    kind = choice(params, 'target', 'Target', {'agent ids': 'ids', 'agents that match': 'match', 'every agent in a scope': 'scope'}, 'ids')
    if kind == 'ids':
        return {'ids': need(params, 'ids', 'Agent IDs')}
    where = {name: items(params.get(name)) for name in SCOPES if items(params.get(name))}
    if kind == 'scope':
        if not where:
            raise ConnectorError('Enter at least one account, site or group ID.')
        return where
    found = as_filter(fields(params, SELECTORS))
    if not found:
        raise ConnectorError('Set at least one filter, for example Computer Name Contains. To reach every agent, choose "Every Agent in a Scope".')
    return {**found, **where}


def wider(action, data=None):
    def run(client, params):
        return client.change('POST', 'agents/actions/' + action, {'filter': targets(params), 'data': data(params) if data else {}}, 'these agents')
    return run


def message(params):
    said = text(params, 'message', 'Message')
    if len(said) > 140:
        raise ConnectorError('The message has %d characters. SentinelOne shows 140 at most.' % len(said))
    return {'message': said}


def logs(params):
    chosen = {name: str(params.get(name, default)).lower() == 'true' for name, default in
              (('agentLogs', True), ('customerFacingLogs', True), ('platformLogs', False))}
    if not any(chosen.values()):
        raise ConnectorError('Select at least one kind of log.')
    return chosen


# ---------------------------------------------------------------- applications and their CVEs
def get_applications(client, params):
    return listing(client, 'application-management/inventory', params, ('name__contains', 'vendor__contains', 'endpointName__contains', 'osTypes', *SCOPES))


def get_cve(client, params):
    return listing(client, 'application-management/risks', params, ('cveId__contains', 'application__contains', 'endpointName__contains', 'severities', 'osTypes', *SCOPES))


def get_application_cve(client, params):
    return listing(client, 'application-management/risks/cves', {**params, 'applicationIds': one(params, 'agent_application_id', 'Application ID')}, ('applicationIds', 'severities'))


def export_applications_risk(client, params):
    from connectors.cyops_utilities.builtins import upload_file_to_cyops
    from django.conf import settings
    query = {**as_query(fields(params, ('application__contains', 'endpointName__contains', 'severities', 'osTypes', *SCOPES))), **extra(params)}
    response = client.call('GET', API + 'application-management/risks/export/csv', params=query, headers={'Accept': 'text/csv, application/json'})
    name = 'sentinelone-application-risks-%s.csv' % datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')
    full = os.path.join(settings.TMP_FILE_ROOT, name)
    with open(full, 'wb') as file:
        file.write(response.content)
    try:
        return upload_file_to_cyops(file_path=name, filename=name, name=name, create_attachment=True)
    finally:
        if os.path.exists(full):
            os.remove(full)


# ---------------------------------------------------------------- alerts of custom detection rules, and hunting
def get_alerts(client, params):
    names = ('ids', 'createdAt__gt', 'createdAt__lt', 'ruleName__contains', 'origAgentName__contains', 'query', *SCOPES)
    return listing(client, 'cloud-detection/alerts', params, names)


def run_query(client, params):
    kind = choice(params, 'query_type', 'Query Type', {'powerquery': 'PQ', 'event search': 'LOG'}, 'PQ')
    said = text(params, 'query', 'Query')
    until = datetime.now(timezone.utc)
    hours = number(params, 'hours', 'Hours Back', 24, 1, 8760)
    end = moment(params['toDate'], 'To') if not empty(params.get('toDate')) else moment(until.isoformat(), 'To')
    start = moment(params['fromDate'], 'From') if not empty(params.get('fromDate')) else \
        moment((datetime.strptime(end, '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=timezone.utc) - timedelta(hours=hours)).isoformat(), 'From')
    if start >= end:
        raise ConnectorError('From must be before To.')
    accounts = items(params.get('accountIds'))
    if not accounts and str(params.get('tenant')).lower() != 'true':
        raise ConnectorError('Enter at least one account ID, or select Every Account. Without either, SentinelOne searches almost nothing and finds nothing.')
    if accounts and str(params.get('tenant')).lower() == 'true':
        raise ConnectorError('Choose either Every Account or account IDs, not both.')
    body = {'queryType': kind, 'startTime': start, 'endTime': end, 'queryPriority': 'HIGH', 'tenant': not accounts, **({'accountIds': accounts} if accounts else {})}
    limit = number(params, 'limit', 'Limit', 1000, 1, 5000)
    if kind == 'PQ':
        body['pq'] = {'query': said, 'resultType': 'TABLE'}
    else:
        body['log'] = {'filter': said, 'limit': limit}
    answer = client.query(body, number(params, 'max_wait', 'Maximum Wait', 120, 5, 300))
    data = answer.get('data') or {}
    if kind == 'PQ':
        names = [str(column.get('name')) for column in data.get('columns') or []]
        rows = [dict(zip(names, row)) for row in data.get('values') or []]
        more = {'columns': names}
    else:
        rows, more = data.get('matches') or [], {'truncated': len(data.get('matches') or []) >= limit}
    return {'data': rows, 'count': len(rows), 'matchCount': data.get('matchCount', answer.get('matchCount')), 'startTime': start, 'endTime': end, **more}


# ---------------------------------------------------------------- anything else
def custom_endpoint(client, params):
    """Any other call of the API. Only a path is accepted, so the token never leaves the configured console."""
    target = text(params, 'endpoint', 'Endpoint').strip()
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        if (parts.scheme, parts.netloc) != urlsplit(client.base)[:2]:
            raise ConnectorError('The endpoint must be on the console of this configuration. Enter only the path, for example /web/api/v2.1/sites.')
        target = parts.path + ('?' + parts.query if parts.query else '')
        prefix = urlsplit(client.base).path
        target = target[len(prefix):] if prefix and target.startswith(prefix) else target
    target = target if target.startswith('/') else '/' + target
    if not target.startswith('/web/api/') or '..' in target or '\\' in target:
        raise ConnectorError('The endpoint must start with /web/api/, for example /web/api/v2.1/sites.')
    known = {word.lower(): word for word in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')}
    method = choice(params, 'method', 'Method', known, 'GET')
    values = {}
    for name, title in (('query_params', 'Query Parameters'), ('body', 'Body')):
        value = params.get(name)
        if isinstance(value, str) and value.strip():
            try:
                value = json.loads(value)
            except ValueError:
                raise ConnectorError('%s is not valid JSON.' % title)
        values[name] = None if empty(value) else value
    return client.json(client.call(method, target, params=values['query_params'], body=values['body']))


def check(client):
    """The token is valid, and may read threats, which every use of this connector needs."""
    client.page('threats', {'limit': 1})
    return True


operations = {
    'fetch_threats': fetch_threats, 'list_all_threats': list_all_threats, 'get_threat_details': get_threat_details,
    'get_threat_events': get_threat_events, 'get_threat_timeline': get_threat_timeline,
    'set_analyst_verdict': set_analyst_verdict, 'change_incident_status': change_incident_status, 'mitigate_threats': mitigate_threats,
    'fetch_threat_file': fetch_threat_file, 'add_note_to_a_threat': add_note_to_a_threat, 'get_threat_notes': get_threat_notes,
    'update_threat_note': update_threat_note, 'delete_threat_note': delete_threat_note,
    'get_hash_details': get_hash_details, 'create_blacklist_item': create_blacklist_item, 'get_blocklist': get_blocklist,
    'get_agents': get_agents, 'get_agent_count': get_agent_count, 'get_agent_application': get_agent_application,
    'get_agent_passphrase': get_agent_passphrase, 'agent_action': agent_action, 'reconnect_agent': wider('connect'),
    'initiate_agent_scan': wider('initiate-scan'), 'abort_agent_scan': wider('abort-scan'),
    'broadcast_message_to_agent': wider('broadcast', message), 'fetch_agent_logs': wider('fetch-logs', logs),
    'get_applications': get_applications, 'get_cve': get_cve, 'get_application_cve': get_application_cve,
    'export_applications_risk': export_applications_risk, 'get_alerts': get_alerts, 'run_query': run_query,
    'custom_endpoint': custom_endpoint,
}


def run(config, operation, params):
    if operation not in operations:
        raise ConnectorError('This connector has no action named %s.' % operation)
    return operations[operation](SentinelOne(config), dict(params or {}))
