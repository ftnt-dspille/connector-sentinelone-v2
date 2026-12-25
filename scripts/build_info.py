#!/usr/bin/env python3
"""Writes sentinelone-v2/info.json and docs/permissions.md. Edit the definitions here, never the generated files.

Each action names the API calls it makes and the SentinelOne permission each call needs, as printed in the API reference
that SentinelOne publishes (github.com/Sentinel-One/ai-siem). scripts/output_schemas.json comes from the test run."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = '1.0.4'
SCHEMAS = ROOT / 'scripts/output_schemas.json'
SCHEMAS = json.loads(SCHEMAS.read_text()) if SCHEMAS.exists() else {}


def field(name, title, kind='text', help='', need=False, **more):
    return {'name': name, 'title': title, 'type': kind, 'required': need, 'editable': True, 'visible': True,
            'description': help, 'tooltip': help, **more}


def flag(name, title, help, value=False):
    return field(name, title, 'checkbox', help, value=value)


def pick(name, title, options, help, value='', need=False, onchange=None):
    return field(name, title, 'select', help, need, options=options, value=value, **({'onchange': onchange} if onchange else {}))


def many(name, title, options, help):
    return field(name, title, 'multiselect', '(Optional) ' + help, options=options)


def yes_no(name, title, help):
    return pick(name, title, ['Any', 'Yes', 'No'], help, 'Any')


OS = ['Windows', 'MacOS', 'Linux', 'Windows Legacy']
THREAT_IDS = field('ids', 'Threat IDs', 'text', 'One or more threat IDs, separated by commas.', True)
THREAT_ID = field('threatID', 'Threat IDs', 'text', 'One or more threat IDs, separated by commas.', True)
ONE_THREAT = field('id', 'Threat ID', 'text', 'The ID of the threat.', True)
AGENT_IDS = field('ids', 'Agent IDs', 'text', 'One or more agent IDs, separated by commas. Get Agents returns them.', True)
NOTE_ID = field('note_id', 'Note ID', 'text', 'The ID of the note. Get Threat Notes returns it.', True)
MORE = field('additional_fields', 'Additional Fields', 'json', '(Optional) More filters of the SentinelOne API, as a JSON object.')
SCOPE = [field('accountIds', 'Account IDs', 'text', '(Optional) Account IDs, separated by commas.'),
         field('siteIds', 'Site IDs', 'text', '(Optional) Site IDs, separated by commas.'),
         field('groupIds', 'Group IDs', 'text', '(Optional) Group IDs, separated by commas.')]
OS_TYPES = many('osTypes', 'OS Types', OS, 'Only these operating systems.')
WINDOW = [field('createdAt__gt', 'Created After', 'datetime', '(Optional) Only what was created after this time.'),
          field('createdAt__lt', 'Created Before', 'datetime', '(Optional) Only what was created before this time.')]
CHANGED = [field('updatedAt__gt', 'Updated After', 'datetime', '(Optional) Only threats changed after this time. New threats count as changed.'),
           field('updatedAt__lt', 'Updated Before', 'datetime', '(Optional) Only threats changed before this time.')]
STATUSES = ['Unresolved', 'In Progress', 'Resolved']
VERDICTS = ['True Positive', 'False Positive', 'Suspicious', 'Undefined']
SEVERITIES = many('severities', 'Severities', ['Critical', 'High', 'Medium', 'Low'], 'Only these severities.')
THREATS = [field('agentIds', 'Agent IDs', 'text', '(Optional) Only threats on these agents.'),
           field('contentHashes', 'File SHA1 Hashes', 'text', '(Optional) Only threats of files with these SHA1 hashes.'),
           field('query', 'Search Text', 'text', '(Optional) Text to find in the computer name, file path, hash, command line and other details.'),
           many('incidentStatuses', 'Incident Statuses', STATUSES, 'Only these statuses.'),
           many('analystVerdicts', 'Analyst Verdicts', VERDICTS, 'Only these verdicts.')]
SELECTORS = [field('computerName__like', 'Computer Name Contains', 'text', '(Optional) Part of the computer name.'),
             field('query', 'Search Text', 'text', '(Optional) Text to find in any detail of the agent.'), OS_TYPES,
             many('networkStatuses', 'Network Statuses', ['Connected', 'Connecting', 'Disconnected', 'Disconnecting'], 'Only agents in these states. An isolated agent is Disconnected.'),
             field('agentVersions', 'Agent Versions', 'text', '(Optional) Exact agent versions, separated by commas.'),
             yes_no('isActive', 'Online', 'Whether the agent is connected to the console now. Any does not filter.'),
             yes_no('infected', 'Infected', 'Whether the agent has an active threat. Any does not filter.'),
             yes_no('isDecommissioned', 'Decommissioned', 'Whether the agent is decommissioned. Any does not filter.')]


def pages(sort=None):
    paged = [field('limit', 'Limit', 'integer', 'How many to return, 1 to 1000.', value=50),
             field('cursor', 'Cursor', 'text', '(Optional) nextCursor of an earlier answer, to go on where it stopped.')]
    most = [field('max_records', 'Maximum Records', 'integer', 'Stops here. The answer then says truncated: true.', value=10000)]
    return [pick('fetch_all', 'Fetch All Pages', ['false', 'true'], 'true returns every match, false returns one page.', 'false', onchange={'false': paged, 'true': most}),
            *([field('sortBy', 'Sort By', 'text', '(Optional) A field to sort by, for example %s.' % sort)] if sort else []),
            pick('sortOrder', 'Sort Order', ['Ascending', 'Descending'], '(Optional) The order of the results.')]


def target(what):
    matching = [{**item} for item in SELECTORS] + SCOPE
    return pick('target', 'Target', ['Agent IDs', 'Agents That Match', 'Every Agent in a Scope'], 'Which agents to %s. A field that is left empty never means every agent.' % what,
                'Agent IDs', True, {'Agent IDs': [AGENT_IDS], 'Agents That Match': matching, 'Every Agent in a Scope': SCOPE})


V = '/web/api/v2.1/'
# action: title, what it does, category, [(method, path, permission)], fields
OPERATIONS = {
    'fetch_threats': ('Fetch Threats', 'Returns every threat that matches, across all pages, oldest first. Data ingestion uses this action.', 'investigation',
                      [('GET', V + 'threats', 'Threats.view')], [*WINDOW, *CHANGED, *THREATS, *SCOPE, field('max_records', 'Maximum Records', 'integer', 'Stops here. The answer then says truncated: true.', value=10000), MORE]),
    'list_all_threats': ('List Threats', 'Returns threats that match the filters, one page or all pages.', 'investigation',
                         [('GET', V + 'threats', 'Threats.view')], [*WINDOW, *CHANGED, *THREATS, *SCOPE, *pages('createdAt'), MORE]),
    'get_threat_details': ('Get Threat Details', 'Returns the full record of one or more threats. Fails when a threat does not exist.', 'investigation', [('GET', V + 'threats', 'Threats.view')], [THREAT_IDS]),
    'get_threat_events': ('Get Threat Events', 'Returns the processes, files, network connections and other events recorded for a threat.', 'investigation',
                          [('GET', V + 'threats/{threat_id}/explore/events', 'Threats.view')], [
        {**ONE_THREAT, 'name': 'threat_id'}, field('eventId', 'Event ID', 'text', '(Optional) Only this process and its children.'),
        field('processName__like', 'Process Name Contains', 'text', '(Optional) Part of a process name.'), *pages()[:1], MORE]),
    'get_threat_timeline': ('Get Threat Timeline', 'Returns what happened to a threat: detection, mitigation, status changes and who made them.', 'investigation',
                            [('GET', V + 'threats/{threat_id}/timeline', 'Threats.view')], [ONE_THREAT, field('query', 'Search Text', 'text', '(Optional) Text to find in the entries.'), *pages('createdAt'), MORE]),
    'set_analyst_verdict': ('Set Analyst Verdict', 'Records whether threats are real. False Positive replaces the old Mark Threat as Benign action.', 'remediation',
                            [('POST', V + 'threats/analyst-verdict', 'Threats.updateAnalystVerdict')], [THREAT_IDS, pick('analystVerdict', 'Analyst Verdict', VERDICTS, 'The verdict to record.', 'True Positive', True)]),
    'change_incident_status': ('Change Incident Status', 'Sets the incident status of threats.', 'remediation',
                               [('POST', V + 'threats/incident', 'Threats.updateIncidentStatus')], [THREAT_ID, pick('incidentStatus', 'Incident Status', STATUSES, 'The new status.', 'In Progress', True)]),
    'mitigate_threats': ('Mitigate Threats', 'Kills, quarantines, remediates or rolls back threats. Remediate works on Windows and macOS, rollback only on Windows.', 'remediation',
                         [('POST', V + 'threats/mitigate/{action}', 'Threats.kill, Threats.quarantine, Threats.unquarantine, Threats.remediate or Threats.rollback, whichever matches the action')],
                         [THREAT_IDS, pick('action', 'Action', ['Kill', 'Quarantine', 'Un-Quarantine', 'Remediate', 'Rollback-Remediation'], 'What to do with the threats.', 'Quarantine', True)]),
    'fetch_threat_file': ('Fetch Threat File', 'Asks the agent to upload the file of a threat to the SentinelOne console, encrypted with a password. The file itself stays in the console.', 'investigation',
                          [('POST', V + 'threats/fetch-file', 'Threats.fetchThreatFile')], [{**THREAT_IDS, 'title': 'Threat ID', 'description': 'The ID of one threat.', 'tooltip': 'The ID of one threat.'},
                          field('password', 'Password', 'password', 'The password that will open the file. It stays readable in the playbook run log, so use it only for this file.', True)]),
    'add_note_to_a_threat': ('Add Note to Threats', 'Adds the same note to one or more threats.', 'investigation', [('POST', V + 'threats/notes', 'Threats.view')], [THREAT_ID, field('note', 'Note', 'textarea', 'The text of the note.', True)]),
    'get_threat_notes': ('Get Threat Notes', 'Returns the notes of a threat.', 'investigation', [('GET', V + 'threats/{threat_id}/notes', 'Threats.view')],
                         [ONE_THREAT, field('creator__like', 'Written By', 'text', '(Optional) Part of the name of the author.'), *pages('createdAt')]),
    'update_threat_note': ('Update Threat Note', 'Replaces the text of a note.', 'investigation', [('PUT', V + 'threats/{threat_id}/notes/{note_id}', 'Threats.view')], [ONE_THREAT, NOTE_ID, field('text', 'Note', 'textarea', 'The new text.', True)]),
    'delete_threat_note': ('Delete Threat Note', 'Deletes a note.', 'investigation', [('DELETE', V + 'threats/{threat_id}/notes/{note_id}', 'Threats.view')], [ONE_THREAT, NOTE_ID]),
    'get_hash_details': ('Get Hash Verdict', 'Returns whether SentinelOne knows a SHA1 hash as malicious. SentinelOne marks this call as deprecated and offers no replacement.', 'investigation',
                         [('GET', V + 'hashes/{hash}/verdict', 'Blacklist.view')], [field('hash_id', 'SHA1 Hash', 'text', 'One SHA1 hash.', True)]),
    'create_blacklist_item': ('Create Blocklist Item', 'Blocks a file by its hash, for the whole tenant or for accounts, sites or groups.', 'containment', [('POST', V + 'restrictions', 'Blacklist.create')], [
        pick('osType', 'OS Type', OS, 'The operating system the file runs on.', 'Windows', True), field('hashValue', 'SHA1 Hash', 'text', 'Enter a SHA1 hash, a SHA256 hash, or both.'),
        field('sha256Value', 'SHA256 Hash', 'text', 'Enter a SHA1 hash, a SHA256 hash, or both.'), field('description', 'Description', 'text', '(Optional) Why the file is blocked.'),
        flag('tenant', 'Whole Tenant', 'Block it everywhere. Otherwise enter accounts, sites or groups.'), *SCOPE]),
    'get_blocklist': ('Get Blocklist', 'Returns the hashes on the blocklist, those inherited from a wider scope included.', 'investigation', [('GET', V + 'restrictions', 'Blacklist.view')], [
        field('value', 'Hash', 'text', '(Optional) Only this hash.'), field('query', 'Search Text', 'text', '(Optional) Text to find in the items.'), OS_TYPES,
        flag('tenant', 'Whole Tenant', 'Only the list of the whole tenant.'), *SCOPE, *pages('createdAt'), MORE]),
    'get_agents': ('Get Agents', 'Returns agents and the computers they run on. Without filters it returns all of them, online or not.', 'investigation', [('GET', V + 'agents', 'Endpoints.view')], [
        {**AGENT_IDS, 'required': False, 'description': '(Optional) Only these agents.', 'tooltip': '(Optional) Only these agents.'}, *SELECTORS,
        field('lastLoggedInUserName__contains', 'Last User Contains', 'text', '(Optional) Part of the name of the last user.'),
        field('networkInterfaceInet__contains', 'Local IP Contains', 'text', '(Optional) A local IP address, or its first part.'), *SCOPE, *pages('computerName'), MORE]),
    'get_agent_count': ('Get Agent Count', 'Returns how many agents match.', 'investigation', [('GET', V + 'agents/count', 'Endpoints.view')], [*SELECTORS, *SCOPE, MORE]),
    'get_agent_application': ('Get Agent Applications', 'Returns the applications installed on agents.', 'investigation', [('GET', V + 'agents/applications', 'Endpoints.view')], [AGENT_IDS]),
    'get_agent_passphrase': ('Get Agent Passphrase', 'Returns the passphrase that local agent commands ask for. The answer is a secret, so keep it out of comments and logs.', 'miscellaneous', [('GET', V + 'agents/passphrases', 'Endpoints.showPassphrase')], [AGENT_IDS]),
    'agent_action': ('Agent Action', 'Isolates, restarts, shuts down, uninstalls or decommissions agents. It only accepts agent IDs, never a filter.', 'containment', [
        ('POST', V + 'agents/actions/disconnect', 'Endpoints.disconnectFromNetwork'), ('POST', V + 'agents/actions/restart-machine', 'Endpoints.reboot'), ('POST', V + 'agents/actions/shutdown', 'Endpoints.shutDown'),
        ('POST', V + 'agents/actions/uninstall', 'Endpoints.uninstall'), ('POST', V + 'agents/actions/decommission', 'Endpoints.decommission')],
        [pick('action', 'Action', ['Isolate Agent Network', 'Restart Agent', 'Shutdown Agent', 'Uninstall Agent', 'Decommission Agent'], 'What to do.', 'Isolate Agent Network', True), AGENT_IDS]),
    'reconnect_agent': ('Reconnect Agent', 'Ends the network isolation of agents.', 'remediation', [('POST', V + 'agents/actions/connect', 'Endpoints.reconnectToNetwork')], [target('reconnect')]),
    'initiate_agent_scan': ('Initiate Agent Scan', 'Starts a full disk scan.', 'investigation', [('POST', V + 'agents/actions/initiate-scan', 'Endpoints.initiateScan')], [target('scan')]),
    'abort_agent_scan': ('Abort Agent Scan', 'Stops a running full disk scan.', 'miscellaneous', [('POST', V + 'agents/actions/abort-scan', 'Endpoints.abortScan')], [target('stop scanning')]),
    'broadcast_message_to_agent': ('Broadcast Message to Agents', 'Shows a message to the people at the computers. Windows and macOS only.', 'miscellaneous', [('POST', V + 'agents/actions/broadcast', 'Endpoints.sendMessage')],
                                   [field('message', 'Message', 'text', 'Up to 140 characters.', True), target('write to')]),
    'fetch_agent_logs': ('Fetch Agent Logs', 'Asks agents to upload their logs to the SentinelOne console.', 'investigation', [('POST', V + 'agents/actions/fetch-logs', 'Endpoints.FetchLogs')], [target('collect logs from'),
                         flag('agentLogs', 'Agent Logs', 'Logs of the agent, which only SentinelOne support can read.', True), flag('customerFacingLogs', 'Endpoint Logs', 'Readable logs of the computer. Windows only.', True),
                         flag('platformLogs', 'Platform Logs', 'Logs of the operating system.')]),
    'get_applications': ('Get Applications', 'Returns the applications found on your computers, by name and vendor.', 'investigation', [('GET', V + 'application-management/inventory', 'Applications Page.view')], [
        field('name__contains', 'Name Contains', 'text', '(Optional) Part of the application name.'), field('vendor__contains', 'Vendor Contains', 'text', '(Optional) Part of the vendor name.'),
        field('endpointName__contains', 'Computer Name Contains', 'text', '(Optional) Part of a computer name.'), OS_TYPES, *SCOPE, *pages('endpointsCount'), MORE]),
    'get_cve': ('Get CVEs', 'Returns the vulnerabilities found on your computers.', 'investigation', [('GET', V + 'application-management/risks', 'Applications Page.viewRisks')], [
        field('cveId__contains', 'CVE IDs', 'text', '(Optional) CVE IDs, separated by commas.'), field('application__contains', 'Application Contains', 'text', '(Optional) Part of the application name.'),
        field('endpointName__contains', 'Computer Name Contains', 'text', '(Optional) Part of a computer name.'), SEVERITIES, OS_TYPES, *SCOPE, *pages('detectionDate'), MORE]),
    'get_application_cve': ('Get Application CVEs', 'Returns the vulnerabilities of one application.', 'investigation', [('GET', V + 'application-management/risks/cves', 'Applications Page.viewRisks')],
                            [field('agent_application_id', 'Application ID', 'text', 'The ID of the application.', True), SEVERITIES, *pages('publishedDate'), MORE]),
    'export_applications_risk': ('Export Application Risks', 'Saves the vulnerabilities as a CSV file in Attachments.', 'investigation', [('GET', V + 'application-management/risks/export/csv', 'Applications Page.viewRisks')], [
        field('application__contains', 'Application Contains', 'text', '(Optional) Part of the application name.'), field('endpointName__contains', 'Computer Name Contains', 'text', '(Optional) Part of a computer name.'),
        SEVERITIES, OS_TYPES, *SCOPE, MORE]),
    'get_alerts': ('Get Custom Rule Alerts', 'Returns the alerts of your own detection rules. Alerts of the newer unified alerts view are not included.', 'investigation', [('GET', V + 'cloud-detection/alerts', 'Custom Alerts.view')], [
        field('ids', 'Alert IDs', 'text', '(Optional) Only these alerts.'), *WINDOW, field('ruleName__contains', 'Rule Name Contains', 'text', '(Optional) Part of the rule name.'),
        field('origAgentName__contains', 'Computer Name Contains', 'text', '(Optional) Part of a computer name.'), *SCOPE, *pages('createdAt'), MORE]),
    'run_query': ('Run Query', 'Searches the events of your computers and returns the result in one step. Replaces the Deep Visibility actions, whose API SentinelOne turns off on 15 February 2027.', 'investigation', [
        ('POST', '/sdl/v2/api/queries', 'Skylight Query API.view'), ('GET', '/sdl/v2/api/queries/{id}', 'Skylight Query API.view'), ('DELETE', '/sdl/v2/api/queries/{id}', 'Skylight Query API.view')], [
        pick('query_type', 'Query Type', ['PowerQuery', 'Event Search'], 'PowerQuery returns a table and can count and group. Event Search returns whole events.', 'PowerQuery', True,
             {'PowerQuery': [], 'Event Search': [field('limit', 'Limit', 'integer', 'How many events to return, 1 to 5000.', value=1000)]}),
        field('query', 'Query', 'textarea', "For example: dataSource.name='SentinelOne' event.type='Process Creation' tgt.process.image.sha1='<sha1>' | group count() by endpoint.name. Event Search takes only the part before the first |.", True),
        field('hours', 'Hours Back', 'integer', 'How far to look back when From is empty.', value=24), field('fromDate', 'From', 'datetime', '(Optional) Start of the search.'), field('toDate', 'To', 'datetime', '(Optional) End of the search. Empty: now.'),
        field('accountIds', 'Account IDs', 'text', 'The accounts to search. Required unless Every Account is selected.'), flag('tenant', 'Every Account', 'Search every account the API token can reach.'),
        field('max_wait', 'Maximum Wait', 'integer', 'Seconds to wait for the result, 5 to 300.', value=120)]),
    'custom_endpoint': ('Execute an API Request', 'Calls any other part of the SentinelOne API with the token of this configuration.', 'miscellaneous', [], [
        pick('method', 'Method', ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], 'The HTTP method.', 'GET', True),
        field('endpoint', 'Endpoint', 'text', 'The path, for example /web/api/v2.1/sites. Another server is refused.', True, placeholder='/web/api/v2.1/sites'),
        field('query_params', 'Query Parameters', 'json', '(Optional) A JSON object.'), field('body', 'Body', 'json', '(Optional) A JSON object.')]),
}

CONFIG = [field('host_name', 'Server URL', 'text', 'The address of your SentinelOne console, for example https://example.sentinelone.net.', True, placeholder='https://example.sentinelone.net'),
          field('apiToken', 'API Token', 'password', 'The API token of a service user. In the console: Settings, Users, Service Users.', True),
          field('timeout', 'Timeout', 'integer', 'Seconds to wait for each answer.', value=60),
          flag('verify_ssl', 'Verify SSL', 'Check the certificate of the console.', True)]


def build():
    operations = [{'operation': name, 'title': title, 'description': about, 'annotation': name, 'category': kind, 'enabled': True,
                   'parameters': fields, 'output_schema': SCHEMAS.get(name, {})} for name, (title, about, kind, _, fields) in OPERATIONS.items()]
    return {'name': 'sentinelone-v2', 'label': 'SentinelOne v2', 'version': VERSION, 'publisher': 'Community', 'cs_approved': False, 'cs_compatible': True,
            'description': 'Investigates and responds to SentinelOne threats: fetches threats in any number, records verdicts, isolates and scans computers, blocks hashes, and searches events. '
                           'Tested against a mock of the SentinelOne API, not yet against a live console.',
            'category': 'Endpoint Security', 'icon_small_name': 'sentinelone-v2_small.png', 'icon_large_name': 'sentinelone-v2_large.png', 'help_online': 'https://github.com/ftnt-dspille/connector-sentinelone-v2',
            'ingestion_supported': True, 'ingestion_modes': ['scheduled'], 'tags': ['EDR', 'Endpoint'], 'configuration': {'fields': CONFIG}, 'operations': operations}


def permissions():
    lines = ['# Permissions', '', 'Generated by `scripts/build_info.py`. The names are those in the API reference that SentinelOne publishes. They are taken from that reference, not tested',
             'with a token that has only one of them.', '', '| Action | Changes something | Permission |', '|---|---|---|']
    for name, (title, _, _, calls, _) in OPERATIONS.items():
        needs = '; '.join(dict.fromkeys(need for _, _, need in calls)) or 'Depends on the call'
        changes = 'Depends on the call' if not calls else 'yes' if any(m != 'GET' and '/sdl/' not in p for m, p, _ in calls) else 'no'
        lines.append('| %s | %s | %s |' % (title, changes, needs))
    return '\n'.join(lines + ['', 'The health check needs `Threats.view`.', ''])


if __name__ == '__main__':
    (ROOT / 'sentinelone-v2/info.json').write_text(json.dumps(build(), indent=2) + '\n')
    (ROOT / 'docs/permissions.md').write_text(permissions())
    print(len(OPERATIONS), 'actions')
