"""Runs the connector without a FortiSOAR box and without a console. The stand-in console refuses every parameter or body
field that is not in api_names.json, the names in the API reference that SentinelOne publishes."""
import importlib
import json
import logging
import re
import sys
import types
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
NAMES = json.loads((ROOT / 'tests/api_names.json').read_text())


def _module(name, **attributes):
    module = types.ModuleType(name)
    module.__dict__.update(attributes)
    sys.modules[name] = module


class ConnectorError(Exception):
    pass


for _name in ('connectors', 'connectors.core', 'connectors.cyops_utilities', 'django'):
    _module(_name)
_module('connectors.core.connector', ConnectorError=ConnectorError, Connector=object, get_logger=logging.getLogger)
_module('connectors.cyops_utilities.builtins', upload_file_to_cyops=lambda **kw: {'attachment': kw['filename']})
_module('django.conf', settings=types.SimpleNamespace(TMP_FILE_ROOT='/tmp'))

CONFIG = {'host_name': 'https://sentinelone.example.com', 'apiToken': 'test-token', 'verify_ssl': True}


def names(body, prefix=''):
    for key, value in (body or {}).items():
        yield prefix + key
        if isinstance(value, dict):
            yield from names(value, prefix + key + '.')


class Console:
    def __init__(self):
        self.calls, self.answers, self.strict = [], [], True

    def answer(self, status=200, body=None, headers=None):
        """Queues an answer. The last one stays."""
        self.answers.append((status, body if body is not None else {'data': []}, headers or {}))
        return self

    def send(self, adapter, request, **kwargs):
        url = urlsplit(request.url)
        query = {key: value[-1] for key, value in parse_qs(url.query, keep_blank_values=True).items()}
        body = json.loads(request.body) if request.body else None
        call = types.SimpleNamespace(method=request.method, host=url.netloc, path=url.path, query=query, body=body, headers=request.headers, **kwargs)
        self.calls.append(call)
        if self.strict:
            for known, allowed in NAMES.items():
                method, path = known.split(' ')
                if method == request.method and re.fullmatch(re.sub(r'\\?\{\w+\\?\}', '[^/]+', path), url.path):
                    assert set(query) <= set(allowed['query']), 'unknown parameter for %s: %s' % (known, set(query) - set(allowed['query']))
                    if 'filter' in (body or {}) or 'data' in (body or {}):
                        assert set(names(body)) <= set(allowed['body']), 'unknown field for %s: %s' % (known, set(names(body)) - set(allowed['body']))
                    break
            else:
                raise AssertionError('not in the published API: %s %s' % (request.method, url.path))
        made = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0] if self.answers else (200, {'data': [{'id': '1'}], 'pagination': {}}, {})
        if callable(made[1]):
            made = (made[0], made[1](call), made[2])
        if isinstance(made[1], Exception):
            raise made[1]
        response = requests.Response()
        response.status_code, response.url, response.request = made[0], request.url, request
        response.headers.update({'Content-Type': 'application/json', **made[2]})
        response._content = made[1].encode() if isinstance(made[1], str) else json.dumps(made[1]).encode()
        return response


@pytest.fixture
def console(monkeypatch):
    fake = Console()
    monkeypatch.setattr(requests.adapters.HTTPAdapter, 'send', lambda adapter, request, **kw: fake.send(adapter, request, **kw))
    fake.waits = []
    monkeypatch.setattr(importlib.import_module('sentinelone-v2.client').time, 'sleep', fake.waits.append)
    return fake


@pytest.fixture
def run():
    connector = importlib.import_module('sentinelone-v2.connector').SentinelOneV2()
    return lambda operation, **params: connector.execute(dict(CONFIG), operation, params)
