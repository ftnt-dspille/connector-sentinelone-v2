#!/usr/bin/env python3
"""Writes sentinelone-v2/playbooks/playbooks.yaml, the sample playbooks. Each does one whole job, reads back what it changed
and ends with a sentence in the variable summary."""
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
VERSION = json.loads((ROOT / 'sentinelone-v2/info.json').read_text())['version']


def call(name, operation, next=None, quiet=False, **params):
    return {'name': name, 'type': 'connector', 'connector': 'sentinelone-v2', 'operation': operation, 'params': params,
            **({'ignore_errors': True} if quiet else {}), **({'next': next} if next else {})}


def say(name, summary, next=None):
    return {'name': name, 'type': 'set_variable', 'vars': {'summary': summary}, **({'next': next} if next else {})}


def when(name, test, yes, no, label='yes'):
    return {'name': name, 'type': 'decision', 'conditions': [{'display': label, 'when': '{{ %s }}' % test, 'next': yes}], 'default': no}


def ask(name, title, text, yes, yes_next, no_next):
    return {'name': name, 'type': 'manual_input', 'title': title, 'description': text,
            'options': [{'display': yes, 'primary': True, 'next': yes_next}, {'display': 'Stop, change nothing', 'next': no_next}]}


def playbook(title, about, inputs, first, *steps):
    form = [{'name': name, 'label': label, 'formType': 'password' if name == 'password' else 'text'} for name, label in inputs.items()]
    start = {'name': 'Start', 'type': 'start', 'module': 'alerts', 'button_label': title, 'requires_record': False, 'next': first, **({'inputVariables': form} if form else {})}
    return {'name': title, 'description': about, 'tag': '#SentinelOne v2', 'steps': [start, *steps]}


def p(name):
    return '{{ vars.input.params.%s | string | trim }}' % name


THREAT = "vars.steps.Get_Threat.data.data[0]"
AGENT_ID, COMPUTER = '{{ %s.agentRealtimeInfo.agentId }}' % THREAT, '{{ %s.agentRealtimeInfo.agentComputerName }}' % THREAT
FOUND = "vars.steps.Get_Threat.data.data | length > 0"
NO_THREAT = 'SentinelOne has no threat with the ID %s. Nothing was changed.' % p('threat_id')
# A list, not Get Threat Details: an unknown ID is then an answer to report and not a failed step.
GET_THREAT = call('Get Threat', 'list_all_threats', 'Threat Found', additional_fields={'ids': p('threat_id')}, limit=1)
THREAT_ID = {'threat_id': 'SentinelOne threat ID'}
SHA1 = '{{ %s.threatInfo.sha1 }}' % THREAT

PLAYBOOKS = [
    playbook('Investigate: Explain a Threat', 'Reads a threat, what it did, what happened to it since, whether its file is known, and which other computers have the file. Writes the result as a note on the threat.', THREAT_ID, 'Get Threat',
             GET_THREAT, when('Threat Found', FOUND, 'Get Events', 'No Such Threat', 'threat exists'),
             call('Get Events', 'get_threat_events', 'Get Timeline', threat_id=p('threat_id'), fetch_all='true', max_records=1000),
             call('Get Timeline', 'get_threat_timeline', 'Check File', id=p('threat_id'), sortOrder='Ascending', limit=100),
             call('Check File', 'get_hash_details', 'Find Same File', quiet=True, hash_id=SHA1),
             call('Find Same File', 'list_all_threats', 'Get Notes', contentHashes=SHA1, fetch_all='true', max_records=1000),
             call('Get Notes', 'get_threat_notes', 'Explained', id=p('threat_id'), limit=100),
             say('Explained', "{{ %s.threatInfo.threatName }} on %s: {{ vars.steps.Get_Events.data.data | length }} events and {{ vars.steps.Get_Timeline.data.data | length }} timeline entries. SentinelOne rates the file {{ vars.steps.Check_File.data.verdict | default('unknown', true) }} and has {{ vars.steps.Find_Same_File.data.data | length }} threats with it. Mitigation: {{ %s.threatInfo.mitigationStatus }}. The threat had {{ vars.steps.Get_Notes.data.data | length }} notes." % (THREAT, COMPUTER, THREAT), 'Write Note'),
             call('Write Note', 'add_note_to_a_threat', threatID=p('threat_id'), note='{{ vars.summary }}'),
             say('No Such Threat', NO_THREAT)),

    playbook('Contain: Isolate a Computer', 'After a person agrees: isolates the computer of a threat, quarantines the file, starts a full scan and marks the threat as in progress. Then reads the computer and the threat again.', THREAT_ID, 'Get Threat',
             GET_THREAT, when('Threat Found', FOUND, 'Agree', 'No Such Threat', 'threat exists'),
             ask('Agree', 'Isolate %s?' % COMPUTER, 'The computer loses its network, except to SentinelOne. {{ %s.threatInfo.threatName }} is quarantined on it.' % THREAT, 'Isolate the computer', 'Isolate', 'Stopped'),
             call('Isolate', 'agent_action', 'Quarantine', action='Isolate Agent Network', ids=AGENT_ID),
             call('Quarantine', 'mitigate_threats', 'Scan', ids=p('threat_id'), action='Quarantine'),
             call('Scan', 'initiate_agent_scan', 'Mark In Progress', target='Agent IDs', ids=AGENT_ID),
             call('Mark In Progress', 'change_incident_status', 'Read Computer', threatID=p('threat_id'), incidentStatus='In Progress'),
             call('Read Computer', 'get_agents', 'Read Threat', ids=AGENT_ID),
             call('Read Threat', 'get_threat_details', 'Contained', ids=p('threat_id')),
             say('Contained', '%s is now {{ vars.steps.Read_Computer.data.data[0].networkStatus }}. The threat is {{ vars.steps.Read_Threat.data[0].threatInfo.mitigationStatus }} and {{ vars.steps.Read_Threat.data[0].threatInfo.incidentStatus }}. A full scan was started.' % COMPUTER),
             say('Stopped', 'A person chose not to isolate %s. Nothing was changed.' % COMPUTER), say('No Such Threat', NO_THREAT)),

    playbook('Release: Reconnect and Close', 'After a person agrees: stops a scan that still runs, reconnects the computer, records the verdict and resolves the threat. Verdict is True Positive, False Positive, Suspicious or Undefined.',
             {**THREAT_ID, 'verdict': 'Verdict (for example True Positive)'}, 'Get Threat',
             GET_THREAT, when('Threat Found', FOUND, 'Agree', 'No Such Threat', 'threat exists'),
             ask('Agree', 'Reconnect %s?' % COMPUTER, 'The computer gets its network back, and the threat is closed as %s.' % p('verdict'), 'Reconnect and close', 'Set Verdict', 'Stopped'),
             call('Set Verdict', 'set_analyst_verdict', 'Stop Scan', ids=p('threat_id'), analystVerdict=p('verdict')),
             call('Stop Scan', 'abort_agent_scan', 'Reconnect', quiet=True, target='Agent IDs', ids=AGENT_ID),
             call('Reconnect', 'reconnect_agent', 'Resolve', target='Agent IDs', ids=AGENT_ID),
             call('Resolve', 'change_incident_status', 'Read Computer', threatID=p('threat_id'), incidentStatus='Resolved'),
             call('Read Computer', 'get_agents', 'Read Threat', ids=AGENT_ID),
             call('Read Threat', 'get_threat_details', 'Released', ids=p('threat_id')),
             say('Released', '%s is now {{ vars.steps.Read_Computer.data.data[0].networkStatus }}. The threat is {{ vars.steps.Read_Threat.data[0].threatInfo.incidentStatus }} with the verdict {{ vars.steps.Read_Threat.data[0].threatInfo.analystVerdict }}.' % COMPUTER),
             say('Stopped', 'A person chose not to reconnect %s. Nothing was changed.' % COMPUTER), say('No Such Threat', NO_THREAT)),

    playbook('Hunt and Block: One File Everywhere', 'Searches the events of the last 14 days for a SHA1 hash, lists the computers that had it, and after a person agrees puts it on the blocklist of the whole tenant. A hash that is already blocked is left as it is.',
             {'sha1': 'SHA1 hash of the file', 'reason': 'Why it is blocked'}, 'Search Events',
             call('Search Events', 'run_query', 'Read Blocklist', query_type='PowerQuery', query="tgt.file.sha1='%s' | group hits=count() by endpoint.name" % p('sha1'), hours=336, tenant=True, max_wait=120),
             call('Read Blocklist', 'get_blocklist', 'Already Blocked', value=p('sha1'), limit=10),
             when('Already Blocked', 'vars.steps.Read_Blocklist.data.data | length > 0', 'Was Blocked', 'Agree', 'already blocked'),
             ask('Agree', 'Block this file for the whole tenant?', "It was seen on {{ vars.steps.Search_Events.data.count }} computers: {% for row in vars.steps.Search_Events.data.data %}{{ row['endpoint.name'] }} {% endfor %}", 'Block it', 'Block', 'Stopped'),
             call('Block', 'create_blacklist_item', 'Read Again', osType='Windows', hashValue=p('sha1'), tenant=True, description=p('reason')),
             call('Read Again', 'get_blocklist', 'Blocked', value=p('sha1'), limit=10),
             say('Blocked', 'The file is blocked for the whole tenant ({{ vars.steps.Read_Again.data.data | length }} blocklist item read back). It was seen on {{ vars.steps.Search_Events.data.count }} computers in 14 days.'),
             say('Was Blocked', 'The file is already on the blocklist. It was seen on {{ vars.steps.Search_Events.data.count }} computers in 14 days. Nothing was changed.'),
             say('Stopped', 'A person chose not to block the file. It was seen on {{ vars.steps.Search_Events.data.count }} computers in 14 days. Nothing was changed.')),

    playbook('Evidence: Collect from a Computer', 'Tells the person at the computer, lists the installed applications, and asks the agent to upload its logs and the threat file to the SentinelOne console. The file is encrypted with the password you enter. FortiSOAR keeps that password readable in the run log, so choose one you use only for this file.',
             {**THREAT_ID, 'password': 'Password for the file'}, 'Get Threat',
             GET_THREAT, when('Threat Found', FOUND, 'List Applications', 'No Such Threat', 'threat exists'),
             call('List Applications', 'get_agent_application', 'Tell User', ids=AGENT_ID),
             call('Tell User', 'broadcast_message_to_agent', 'Collect Logs', quiet=True, target='Agent IDs', ids=AGENT_ID, message='The security team is collecting logs from this computer. Please leave it on.'),
             call('Collect Logs', 'fetch_agent_logs', 'Collect File', target='Agent IDs', ids=AGENT_ID, agentLogs=True, customerFacingLogs=True, platformLogs=False),
             call('Collect File', 'fetch_threat_file', 'Collected', ids=p('threat_id'), password=p('password')),
             say('Collected', 'SentinelOne asked %s for its logs and for {{ %s.threatInfo.threatName }}. Both appear in the console, under Activity. The computer has {{ vars.steps.List_Applications.data | length }} applications.' % (COMPUTER, THREAT)),
             say('No Such Threat', NO_THREAT)),

    playbook('Notes: Correct the Newest Note', 'Replaces the text of the newest note of a threat. With an empty text it deletes the note.', {**THREAT_ID, 'text': 'New text (empty deletes the note)'}, 'Get Threat',
             GET_THREAT, when('Threat Found', FOUND, 'Get Notes', 'No Such Threat', 'threat exists'),
             call('Get Notes', 'get_threat_notes', 'Has a Note', id=p('threat_id'), sortBy='createdAt', sortOrder='Descending', limit=1),
             when('Has a Note', 'vars.steps.Get_Notes.data.data | length > 0', 'Has Text', 'No Note', 'has a note'),
             when('Has Text', "vars.input.params.text | default('', true) | string | trim | length > 0", 'Update', 'Delete', 'new text'),
             call('Update', 'update_threat_note', 'Updated', id=p('threat_id'), note_id='{{ vars.steps.Get_Notes.data.data[0].id }}', text=p('text')),
             say('Updated', 'The newest note now reads: {{ vars.steps.Update.data.text }}'),
             call('Delete', 'delete_threat_note', 'Deleted', id=p('threat_id'), note_id='{{ vars.steps.Get_Notes.data.data[0].id }}'),
             say('Deleted', 'The newest note was deleted.'), say('No Note', 'This threat has no note. Nothing was changed.'), say('No Such Threat', NO_THREAT)),

    playbook('Report: Vulnerable Applications', 'Counts the critical and high vulnerabilities, reads the details of the first application, and saves the full list as a CSV file in Attachments.', {}, 'Get Risks',
             call('Get Risks', 'get_cve', 'Any Risk', severities=['Critical', 'High'], fetch_all='true', max_records=5000),
             when('Any Risk', 'vars.steps.Get_Risks.data.data | length > 0', 'Get Application', 'Nothing Found', 'risks found'),
             call('Get Application', 'get_application_cve', 'Get Inventory', agent_application_id='{{ vars.steps.Get_Risks.data.data[0].applicationId }}', limit=100),
             call('Get Inventory', 'get_applications', 'Save CSV', fetch_all='true', max_records=5000),
             call('Save CSV', 'export_applications_risk', 'Reported', severities=['Critical', 'High']),
             say('Reported', '{{ vars.steps.Get_Risks.data.data | length }} critical and high risks in {{ vars.steps.Get_Inventory.data.data | length }} applications. {{ vars.steps.Get_Risks.data.data[0].application }} has {{ vars.steps.Get_Application.data.data | length }} of them. The full list is in Attachments.'),
             say('Nothing Found', 'SentinelOne reports no critical or high vulnerabilities. No file was saved.')),

    playbook('Report: State of All Computers', 'Counts all computers, those with an active threat and those that are isolated, and the alerts of your own detection rules.', {}, 'Count All',
             call('Count All', 'get_agent_count', 'Count Infected'), call('Count Infected', 'get_agent_count', 'List Isolated', infected='Yes'),
             call('List Isolated', 'get_agents', 'Get Alerts', networkStatuses=['Disconnected'], fetch_all='true', max_records=1000),
             call('Get Alerts', 'get_alerts', 'Reported', quiet=True, limit=100),
             say('Reported', "{{ vars.steps.Count_All.data.total }} computers, {{ vars.steps.Count_Infected.data.total }} with an active threat, {{ vars.steps.List_Isolated.data.data | length }} isolated. Alerts of your own rules: {{ vars.steps.Get_Alerts.data.data | length if vars.steps.Get_Alerts.data.data is defined else 'could not be read' }}.")),
]

if __name__ == '__main__':
    text = yaml.safe_dump({'collection': 'Sample - SentinelOne v2 - ' + VERSION, 'description': 'Sample playbooks of the SentinelOne v2 connector.', 'visible': True, 'playbooks': PLAYBOOKS}, sort_keys=False, width=1000, allow_unicode=True)
    (ROOT / 'sentinelone-v2/playbooks/playbooks.yaml').write_text('# Written by scripts/sample_playbooks.py. Change that file, not this one.\n\n' + text)
