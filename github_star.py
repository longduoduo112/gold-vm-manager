"""Opt-in GitHub App device authorization for starring this project only.

No credentials are persisted or returned to the WebView. Polling is driven by
authenticated local POST requests and stops when the dialog is cancelled.
"""
import json
import math
import re
import secrets
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, HTTPRedirectHandler, build_opener

REPOSITORY = 'wbw20000/gold-vm-manager'
REPOSITORY_ID = '1461245050'
# Public GitHub App client ID; never put a client secret in a desktop bundle.
CLIENT_ID = 'Iv23liKrsRO8PwaupOfm'
DEVICE_URL = 'https://github.com/login/device/code'
TOKEN_URL = 'https://github.com/login/oauth/access_token'
VERIFY_URL = 'https://github.com/login/device'
STAR_URL = 'https://api.github.com/user/starred/' + REPOSITORY


class StarError(Exception):
    """Fixed, credential-free error code suitable for the local API."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_github(method, url, fields=None, access_token=None):
    if (method, url) not in {('POST', DEVICE_URL), ('POST', TOKEN_URL), ('PUT', STAR_URL)}:
        raise StarError('invalid_endpoint')
    headers = {'Accept': 'application/json', 'User-Agent': 'Gold-VM-Manager-Star'}
    data = urlencode(fields).encode('ascii') if fields is not None else b''
    if access_token is not None:
        if url != STAR_URL:
            raise StarError('invalid_endpoint')
        headers.update({'Authorization': 'Bearer ' + access_token,
                        'Accept': 'application/vnd.github+json',
                        'X-GitHub-Api-Version': '2022-11-28', 'Content-Length': '0'})
    else:
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    try:
        with build_opener(NoRedirect()).open(Request(url, data=data, headers=headers, method=method), timeout=10) as response:
            raw = response.read(65537)
            if len(raw) > 65536:
                raise StarError('invalid_response')
            body = json.loads(raw) if raw else {}
            if not isinstance(body, dict):
                raise StarError('invalid_response')
            return response.status, body
    except HTTPError as error:
        # Never surface a GitHub error body, request header or URL with a code.
        status = error.code
        error.close()
        return status, {}
    except (URLError, OSError, ValueError, UnicodeError):
        raise StarError('network_error') from None


class StarService:
    def __init__(self, read_receipt, save_receipt, client_id=None, request=request_github, clock=time.monotonic):
        self.client_id = CLIENT_ID if client_id is None else client_id
        self.read_receipt = read_receipt
        self.save_receipt = save_receipt
        self.request = request
        self.clock = clock
        self.lock = threading.RLock()
        self.flow = None
        self.completed = False
        self.persisted = False

    def _confirmed(self):
        if not self.completed:
            try:
                receipt = self.read_receipt()
                self.completed = (isinstance(receipt, dict) and receipt.get('version') == 1
                                  and receipt.get('repository') == REPOSITORY and receipt.get('starred') is True)
                self.persisted = self.completed
            except Exception:
                # An unreadable optional receipt must not break VM management.
                pass
        return self.completed

    def _finish(self, status):
        if self.flow is not None:
            self.flow = {'flow_id': self.flow['flow_id'], 'status': status}

    def _public(self):
        result = {'ok': True, 'repository': REPOSITORY, 'configured': bool(self.client_id),
                  'status': 'starred' if self._confirmed() else 'idle', 'persisted': self.persisted}
        if not self.completed and self.flow:
            if self.flow['status'] == 'pending' and self.clock() >= self.flow['expires_at']:
                self._finish('expired')
            result.update({key: self.flow[key] for key in ('flow_id', 'status')})
            if self.flow['status'] == 'pending':
                result.update(user_code=self.flow['user_code'], verification_uri=VERIFY_URL,
                              expires_in=max(0, math.ceil(self.flow['expires_at'] - self.clock())),
                              retry_after=max(1, math.ceil(self.flow['next_poll'] - self.clock())))
        return result

    def status(self):
        with self.lock:
            return self._public()

    def start(self):
        with self.lock:
            state = self._public()
            if state['status'] in ('starred', 'pending'):
                return state
            if not self.client_id:
                raise StarError('not_configured')
            started = self.clock()
            code, data = self.request('POST', DEVICE_URL, {'client_id': self.client_id})
            if code != 200:
                raise StarError('authorization_unavailable')
            if (not isinstance(data.get('device_code'), str) or not re.fullmatch(r'[A-Za-z0-9_-]{20,256}', data['device_code'])
                    or not isinstance(data.get('user_code'), str) or not re.fullmatch(r'[A-Z0-9]{4}-[A-Z0-9]{4}', data['user_code'])
                    or data.get('verification_uri') != VERIFY_URL
                    or type(data.get('expires_in')) is not int or not 1 <= data['expires_in'] <= 3600
                    or type(data.get('interval')) is not int or not 1 <= data['interval'] <= 300):
                raise StarError('invalid_response')
            self.flow = {'flow_id': secrets.token_urlsafe(24), 'status': 'pending',
                         'device_code': data['device_code'], 'user_code': data['user_code'],
                         'expires_at': started + data['expires_in'], 'interval': data['interval'],
                         'next_poll': self.clock() + data['interval']}
            return self._public()

    def _check_flow(self, flow_id):
        if not isinstance(flow_id, str) or not self.flow or not secrets.compare_digest(flow_id, self.flow['flow_id']):
            raise StarError('flow_not_found')

    def cancel(self, flow_id):
        with self.lock:
            self._check_flow(flow_id)
            if not self.completed:
                self._finish('cancelled')
            return self._public()

    def poll(self, flow_id):
        # Perform network calls outside the lock so concurrent status/cancel
        # calls never stall on I/O, while serializing polls per flow_id and
        # rechecking flow state before mutating or issuing the star PUT.
        with self.lock:
            self._check_flow(flow_id)
            current = self._public()
            if current['status'] != 'pending' or self.clock() < self.flow['next_poll'] or self.flow.get('polling'):
                return current
            client_id = self.client_id
            device_code = self.flow['device_code']
            self.flow['polling'] = True

        data = None
        token = None
        try:
            try:
                status, data = self.request('POST', TOKEN_URL, {
                    'client_id': client_id, 'device_code': device_code,
                    'grant_type': 'urn:ietf:params:oauth:grant-type:device_code',
                    'repository_id': REPOSITORY_ID})
            except StarError:
                with self.lock:
                    if self.flow and secrets.compare_digest(flow_id, self.flow['flow_id']):
                        self.flow.pop('polling', None)
                        if self.flow['status'] == 'pending':
                            self._finish('error')
                    return self._public()

            with self.lock:
                self._check_flow(flow_id)
                if self.flow['status'] != 'pending':
                    self.flow.pop('polling', None)
                    return self._public()
                self.flow['next_poll'] = self.clock() + self.flow['interval']
                if status != 200:
                    self._finish('error')
                    return self._public()
                err = data.get('error')
                if err == 'authorization_pending':
                    self.flow.pop('polling', None)
                    return self._public()
                if err == 'slow_down':
                    reported = data.get('interval')
                    self.flow['interval'] = max(self.flow['interval'] + 5,
                                                reported if type(reported) is int else 0)
                    self.flow['next_poll'] = self.clock() + self.flow['interval']
                    self.flow.pop('polling', None)
                    return self._public()
                if err in ('expired_token', 'token_expired'):
                    self._finish('expired')
                    return self._public()
                if err == 'access_denied':
                    self._finish('denied')
                    return self._public()
                if err:
                    self._finish('error')
                    return self._public()
                token = data.get('access_token')
                data.clear()
                # A desktop GitHub App user token; reject malformed values.
                if not isinstance(token, str) or not re.fullmatch(r'ghu_[A-Za-z0-9_]{16,512}', token):
                    token = None
                    self._finish('error')
                    return self._public()
                if self.clock() >= self.flow['expires_at']:
                    token = None
                    self._finish('expired')
                    return self._public()

            try:
                star_status, _ = self.request('PUT', STAR_URL, access_token=token)
                star_failed = False
            except StarError:
                star_status = None
                star_failed = True
            finally:
                # Immediately discard the OAuth token from memory once PUT finishes.
                token = None

            with self.lock:
                self._check_flow(flow_id)
                self.flow.pop('polling', None)
                if self.flow['status'] == 'pending':
                    if not star_failed and star_status == 204:
                        self.completed = True
                        self._finish('starred')
                        try:
                            self.save_receipt({'version': 1, 'repository': REPOSITORY, 'starred': True})
                            self.persisted = True
                        except Exception:
                            self.persisted = False
                    else:
                        self._finish('error')
                return self._public()
        finally:
            token = None
            if isinstance(data, dict):
                data.clear()
            with self.lock:
                if self.flow and secrets.compare_digest(flow_id, self.flow['flow_id']):
                    self.flow.pop('polling', None)
