import json

from conftest import ROOT

INFO = json.loads((ROOT / 'sentinelone-v2/info.json').read_text())
BOOK = json.loads((ROOT / 'sentinelone-v2/playbooks/playbooks.json').read_text())
NOT_IN_A_SAMPLE = {'get_agent_passphrase', 'custom_endpoint'}    # a secret that would land in the run log; and any other call


def names(fields):
    for field in fields:
        yield field['name']
        for more in (field.get('onchange') or {}).values():
            yield from names(more)


def steps():
    for collection in BOOK['data']:
        for playbook in collection['workflows']:
            for step in playbook['steps']:
                if (step.get('arguments') or {}).get('connector') == INFO['name']:
                    yield playbook['name'], step['arguments']


def test_every_step_calls_an_action_with_its_own_fields():
    known = {op['operation']: op for op in INFO['operations']}
    for playbook, step in steps():
        op = known[step['operation']]
        assert set(step['params']) <= set(names(op['parameters'])), (playbook, step['operation'])
        needed = {f['name'] for f in op['parameters'] if f['required']}
        assert needed <= set(step['params']), (playbook, step['operation'])
        assert step['version'] == INFO['version'] and not step.get('config') and step['name'] == INFO['label']


def test_every_action_is_used_in_a_sample():
    assert {op['operation'] for op in INFO['operations']} - {step['operation'] for _, step in steps()} == NOT_IN_A_SAMPLE


def test_names_carry_the_version():
    assert all(c['name'].endswith(' - ' + INFO['version']) for c in BOOK['data'])
