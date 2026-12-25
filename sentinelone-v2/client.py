"""HTTP access to one SentinelOne console: authentication, retries, errors and paging."""
import time
from urllib.parse import quote, urlsplit

import requests

from connectors.core.connector import ConnectorError, get_logger

logger = get_logger('sentinelone-v2')

API = '/web/api/v2.1/'
QUERIES = '/sdl/v2/api/queries'
PAGE = 1000
ATTEMPTS = 5
LONGEST_WAIT = 60
BUSY = (429, 502, 503, 504)


def path(template, **parts):
    """Fills a path with values from a playbook, escaped so that a value cannot change the path."""
    return template.format(**{name: quote(str(value), safe='') for name, value in parts.items()})


class SentinelOne:
    def __init__(self, config):
        address = str(config.get('host_name') or '').strip().rstrip('/')
        if not address:
            raise ConnectorError('Server URL is empty. Enter the address of your SentinelOne console.')
        if '://' not in address:
            address = 'https://' + address
        if urlsplit(address).scheme != 'https' or not urlsplit(address).netloc:
            raise ConnectorError('Server URL must be an https address, for example https://example.sentinelone.net.')
        self.base = address
        self.token = str(config.get('apiToken') or '').strip()
        if not self.token:
            raise ConnectorError('API Token is empty.')
        self.verify = config.get('verify_ssl', True)
        self.timeout = int(config.get('timeout') or 60)

    def call(self, method, target, params=None, body=None, scheme='apiToken', headers=None):
        """One request, repeated while the console is busy. Returns the response of a success, raises on anything else.

        A change is repeated only after a 429, which says that nothing was done. A read is also repeated after a gateway
        error or a lost connection."""
        reading = method == 'GET'
        for attempt in range(1, ATTEMPTS + 1):
            last = attempt == ATTEMPTS
            try:
                response = requests.request(
                    method, self.base + target, params=params, json=body, timeout=self.timeout, verify=self.verify,
                    allow_redirects=False, headers={'Authorization': '%s %s' % (scheme, self.token), 'Accept': 'application/json', **(headers or {})})
            except requests.exceptions.SSLError as error:
                raise ConnectorError('The certificate of %s could not be verified: %s' % (self.base, error))
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as error:
                if reading and not last:
                    time.sleep(2 ** (attempt - 1))
                    continue
                after = '' if reading else ' SentinelOne may still have carried out the change, so check before you repeat it.'
                raise ConnectorError('No answer from %s for %s %s: %s.%s' % (self.base, method, target, type(error).__name__, after))
            if 200 <= response.status_code < 300:
                return response
            if not last and (response.status_code == 429 or (reading and response.status_code in BUSY)):
                time.sleep(self._pause(response, attempt))
                continue
            raise ConnectorError(self._explain(response, method, target))

    @staticmethod
    def _pause(response, attempt):
        try:
            return min(max(float(response.headers.get('Retry-After')), 0), LONGEST_WAIT)
        except (TypeError, ValueError):
            return 2 ** (attempt - 1)

    @staticmethod
    def _explain(response, method, target):
        try:
            answer = response.json()
        except ValueError:
            answer = None
        errors = answer.get('errors') if isinstance(answer, dict) else None
        said = []
        for item in errors if isinstance(errors, list) else []:
            if isinstance(item, dict):
                said.append(': '.join(str(item[key]) for key in ('title', 'detail') if item.get(key)))
        if not said and isinstance(answer, dict) and answer.get('message'):
            said.append(str(answer['message']))
        text = '; '.join(filter(None, said)) or (response.text or '').strip()[:300] or response.reason or 'no details'
        hint = {401: ' Check that the API token is right and has not expired.',
                403: ' The role of the API token lacks the permission for this action, or its scope does not cover the target.',
                429: ' SentinelOne is limiting requests, and it still did after %d attempts.' % ATTEMPTS}.get(response.status_code, '')
        if 300 <= response.status_code < 400:
            hint = ' The console redirected the request, so check the Server URL.'
        return 'SentinelOne answered %d to %s %s: %s.%s' % (response.status_code, method, target, text.rstrip('.'), hint)

    @staticmethod
    def json(response):
        if response.status_code == 204 or not response.content:
            return {}
        try:
            return response.json()
        except ValueError:
            raise ConnectorError('SentinelOne did not answer with JSON. Check that the Server URL is the address of the console.')

    def get(self, target, params=None):
        return self.json(self.call('GET', API + target, params=params))

    def send(self, method, target, body=None):
        return self.json(self.call(method, API + target, body=body))

    def page(self, target, params=None):
        """One page of a list, always as {data, pagination}."""
        answer = self.get(target, params)
        if not isinstance(answer, dict) or not isinstance(answer.get('data'), list):
            raise ConnectorError('SentinelOne answered %s without a list of results.' % target)
        return {'data': answer['data'], 'pagination': answer.get('pagination') or {}}

    def every(self, target, params, most):
        """All pages of a list, up to `most` records. `truncated` says whether more records matched."""
        params = {key: value for key, value in (params or {}).items() if key not in ('skip', 'cursor', 'limit')}
        rows, total, cursor, seen = [], None, None, set()
        while True:
            answer = self.page(target, {**params, 'limit': min(PAGE, most - len(rows)), **({'cursor': cursor} if cursor else {})})
            rows += answer['data']
            total = answer['pagination'].get('totalItems') if total is None else total
            cursor = answer['pagination'].get('nextCursor')
            if not cursor or len(rows) >= most:
                break
            if cursor in seen:
                raise ConnectorError('SentinelOne returned the same page marker twice, so the list cannot be completed.')
            seen.add(cursor)
        return {'data': rows, 'pagination': {'nextCursor': cursor or None, 'totalItems': total if total is not None else len(rows)},
                'truncated': bool(cursor)}

    def change(self, method, target, body, asked=None):
        """A change that answers with the number of affected items. None affected is an error, never a silent success."""
        data = self.send(method, target, body).get('data')
        affected = data.get('affected') if isinstance(data, dict) else None
        if affected == 0:
            raise ConnectorError('SentinelOne changed nothing%s. Check the IDs, that the item is not already in that state, and that the '
                                 'scope and role of the API token cover it.' % (' for ' + asked if asked else ''))
        return data if isinstance(data, dict) else {'data': data}

    def query(self, body, wait):
        """Runs one Singularity Data Lake query to its end: launch, poll, and always remove it again."""
        launched = self.call('POST', QUERIES, body=body, scheme='Bearer')
        answer = self.json(launched)
        tag = {'X-Dataset-Query-Forward-Tag': launched.headers.get('X-Dataset-Query-Forward-Tag') or ''}
        target = QUERIES + '/' + quote(str(answer.get('id') or ''), safe='')
        end = time.monotonic() + wait
        try:
            while not (answer.get('stepsTotal') and (answer.get('stepsCompleted') or 0) >= answer['stepsTotal']):
                if not answer.get('id'):
                    raise ConnectorError('SentinelOne did not return an ID for the query.')
                if time.monotonic() >= end:
                    raise ConnectorError('The query did not finish within %d seconds. Shorten the time range, or raise Maximum Wait.' % wait)
                time.sleep(1)
                answer = {'id': answer['id'], **self.json(self.call('GET', target, scheme='Bearer', headers=tag, params={'lastStepSeen': answer.get('stepsCompleted') or 0}))}
        finally:
            if answer.get('id'):
                try:
                    self.call('DELETE', target, scheme='Bearer', headers=tag)
                except ConnectorError as error:
                    logger.warning('The finished query could not be removed: %s', error)
        return answer
