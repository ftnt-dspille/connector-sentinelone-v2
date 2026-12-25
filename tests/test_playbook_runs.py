"""Runs the sample playbooks from start to end against mockpack (MOCKPACK_S1_URL, see test_mock.py). A small stand-in for the
FortiSOAR workflow engine: it renders each step's Jinja, calls the real connector and follows the branches."""
import ast
import importlib
import os

import pytest
from conftest import ROOT, ConnectorError

URL = os.environ.get('MOCKPACK_S1_URL')
pytestmark = pytest.mark.skipif(not URL, reason='MOCKPACK_S1_URL is not set')
yaml, jinja2 = pytest.importorskip('yaml'), pytest.importorskip('jinja2')
BOOKS = {b['name']: b for b in yaml.safe_load((ROOT / 'sentinelone-v2/playbooks/playbooks.yaml').read_text())['playbooks']}
JINJA = jinja2.Environment(undefined=jinja2.StrictUndefined)
THREAT, SHA1 = 's1-ee9c66dd01d5', '467bbe5c444bade507727cc3c591061194f570d2'


def render(value, given):
    if isinstance(value, dict):
        return {key: render(item, given) for key, item in value.items()}
    if isinstance(value, list):
        return [render(item, given) for item in value]
    if not isinstance(value, str) or '{' not in value:
        return value
    text = JINJA.from_string(value).render(vars=given)
    try:
        return ast.literal_eval(text)          # FortiSOAR turns "123" into a number too
    except (ValueError, SyntaxError):
        return text


def play(name, agree=True, **inputs):
    name = next(title for title in BOOKS if title.startswith(name))
    connector = importlib.import_module('sentinelone-v2.connector').SentinelOneV2()
    config = {'host_name': URL, 'apiToken': 'demo-api-token', 'verify_ssl': False}
    steps, given, path = {s['name']: s for s in BOOKS[name]['steps']}, {'input': {'params': inputs}, 'steps': {}}, []
    step = steps['Start']
    while step:
        path.append(step['name'])
        following = step.get('next')
        if step['type'] == 'connector':
            try:
                data = connector.execute(config, step['operation'], render(step['params'], given))
            except ConnectorError:
                if not step.get('ignore_errors'):
                    raise
                data = {}
            given['steps'][step['name'].replace(' ', '_')] = {'data': data}
        elif step['type'] == 'set_variable':
            given.update(render(step['vars'], given))
        elif step['type'] == 'decision':
            following = next((c['next'] for c in step['conditions'] if render(c['when'], given) is True), step['default'])
        elif step['type'] == 'manual_input':
            render([step['title'], step['description']], given)
            following = step['options'][0 if agree else 1]['next']
        step = steps[following] if following else None
    return given['summary'], path


def test_a_threat_from_first_look_to_closed():
    said, path = play('Investigate', threat_id=THREAT)
    assert 'Invoice_785050.iso' in said and 'suspicious' in said and path[-1] == 'Write Note'
    assert 'Nothing was changed' in play('Contain', agree=False, threat_id=THREAT)[0]
    said, _ = play('Contain', threat_id=THREAT)
    assert 'is now disconnected' in said and 'mitigated and in_progress' in said
    assert 'Both appear in the console' in play('Evidence', threat_id=THREAT, password='open-sesame')[0]
    assert 'Nothing was changed' in play('Release', agree=False, threat_id=THREAT, verdict='True Positive')[0]
    said, _ = play('Release', threat_id=THREAT, verdict='True Positive')
    assert 'is now connected' in said and 'resolved with the verdict true_positive' in said


def test_notes():
    play('Investigate', threat_id=THREAT)
    assert play('Notes', threat_id=THREAT, text='Corrected')[0] == 'The newest note now reads: Corrected'
    while (said := play('Notes', threat_id=THREAT, text='')[0]) == 'The newest note was deleted.':
        pass
    assert said == 'This threat has no note. Nothing was changed.'


def test_hunt_and_block():
    assert 'chose not to block' in play('Hunt and Block', agree=False, sha1=SHA1, reason='test')[0]
    said, path = play('Hunt and Block', sha1=SHA1, reason='test')
    if 'Block' in path:
        assert '1 blocklist item read back' in said and 'seen on 1 computers' in said
    assert 'already on the blocklist' in play('Hunt and Block', sha1=SHA1, reason='test')[0]


@pytest.mark.parametrize('name', ['Investigate', 'Contain', 'Release', 'Evidence', 'Notes'])
def test_an_unknown_threat_ends_with_a_sentence(name):
    said, path = play(name, threat_id='nope', verdict='Suspicious', text='x', password='x')
    assert said == 'SentinelOne has no threat with the ID nope. Nothing was changed.' and path[-1] == 'No Such Threat'


@pytest.mark.parametrize('title, words', [('Report: Vulnerable Applications', 'critical and high risks in 3 applications'), ('Report: State of All Computers', '4 computers')])
def test_reports(title, words):
    assert words in play(title)[0]
