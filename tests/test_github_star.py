"""Fixture-only authorization tests; never logs in or stars a live repository."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import github_star as g

DEVICE = {'device_code': 'd' * 40, 'user_code': 'ABCD-EFGH',
          'verification_uri': g.VERIFY_URL, 'expires_in': 900, 'interval': 5}
TOKEN = 'ghu_' + 'A' * 32


class StarTests(unittest.TestCase):
    def setUp(self):
        self.now = 10
        self.saved = []
        self.calls = []
        self.responses = [(200, DEVICE.copy())]
        def request(method, url, fields=None, access_token=None):
            self.calls.append((method, url, fields, access_token))
            reply = self.responses.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        self.service = g.StarService(lambda: {}, self.saved.append, client_id='Iv1.fixture',
                                     request=request, clock=lambda: self.now)

    def start(self):
        result = self.service.start()
        self.flow = result['flow_id']
        self.now += 5
        return result

    def test_reading_status_never_starts_authorization(self):
        self.assertEqual(self.service.status()['status'], 'idle')
        self.assertEqual(self.calls, [])

    def test_pending_and_duplicate_start_do_not_star_or_expose_device_code(self):
        result = self.start()
        self.assertEqual(result['status'], 'pending')
        self.assertNotIn('device_code', result)
        self.assertEqual(self.service.start()['flow_id'], self.flow)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.saved, [])

    def test_poll_interval_is_enforced_on_server_and_slow_down_increases_it(self):
        self.start()
        self.responses += [(200, {'error': 'slow_down', 'interval': 10})]
        self.assertEqual(self.service.poll(self.flow)['retry_after'], 10)
        self.now += 9
        self.service.poll(self.flow)
        self.assertEqual(len(self.calls), 2)
        self.now += 1
        self.responses += [(200, {'error': 'authorization_pending'})]
        self.assertEqual(self.service.poll(self.flow)['status'], 'pending')
        self.assertEqual(self.calls[-1][2]['repository_id'], g.REPOSITORY_ID)

    def test_only_confirmed_put_hides_prompt_and_saves_no_credentials(self):
        self.start()
        self.responses += [(200, {'access_token': TOKEN, 'refresh_token': 'PRIVATE'}), (204, {})]
        result = self.service.poll(self.flow)
        self.assertEqual(result['status'], 'starred')
        self.assertTrue(result['persisted'])
        self.assertEqual(self.calls[-1], ('PUT', g.STAR_URL, None, TOKEN))
        self.assertEqual(self.saved, [{'version': 1, 'repository': g.REPOSITORY, 'starred': True}])
        self.assertNotIn(TOKEN, json.dumps([result, self.saved, self.service.flow]))
        self.assertNotIn('device_code', self.service.flow)
        self.service.poll(self.flow)
        self.service.start()
        self.assertEqual(len(self.calls), 3)
        reopened = g.StarService(lambda: self.saved[0], self.saved.append, request=Mock(side_effect=AssertionError))
        self.assertEqual(reopened.status()['status'], 'starred')

    def test_failed_star_never_writes_success(self):
        for status in (200, 304, 401, 403, 404, 500):
            with self.subTest(status=status):
                self.setUp(); self.start()
                self.responses += [(200, {'access_token': TOKEN}), (status, {})]
                self.assertEqual(self.service.poll(self.flow)['status'], 'error')
                self.assertFalse(self.service.completed)
                self.assertEqual(self.saved, [])

    def test_denied_expired_and_network_failure_are_retryable_not_success(self):
        for reply, expected in [((200, {'error': 'access_denied'}), 'denied'),
                                ((200, {'error': 'expired_token'}), 'expired'),
                                (g.StarError('network_error'), 'error')]:
            with self.subTest(expected=expected):
                self.setUp(); self.start(); self.responses.append(reply)
                self.assertEqual(self.service.poll(self.flow)['status'], expected)
                self.assertEqual(self.saved, [])
                self.assertNotIn('device_code', self.service.flow)
                self.responses.append((200, DEVICE.copy()))
                self.assertNotEqual(self.service.start()['flow_id'], self.flow)

    def test_cancel_before_poll_prevents_remote_star(self):
        self.start()
        self.assertEqual(self.service.cancel(self.flow)['status'], 'cancelled')
        self.assertEqual(self.service.poll(self.flow)['status'], 'cancelled')
        self.assertEqual(len(self.calls), 1)
        with self.assertRaises(g.StarError): self.service.poll('other-flow')

    def test_expiry_without_poll_drops_device_code(self):
        self.start(); self.now += 900
        self.assertEqual(self.service.poll(self.flow)['status'], 'expired')
        self.assertNotIn('device_code', self.service.flow)
        self.assertEqual(len(self.calls), 1)

    def test_untrusted_login_url_and_malformed_token_are_rejected(self):
        self.responses = [(200, dict(DEVICE, verification_uri='https://example.com/login'))]
        with self.assertRaises(g.StarError): self.service.start()
        self.responses = [(200, DEVICE.copy())]; self.start()
        self.responses.append((200, {'access_token': 'not-a-user-token\r\nInjected: yes'}))
        self.assertEqual(self.service.poll(self.flow)['status'], 'error')
        self.assertEqual(len(self.calls), 3)

    def test_receipt_write_failure_is_reported_after_real_success(self):
        self.start()
        self.service.save_receipt = Mock(side_effect=OSError)
        self.responses += [(200, {'access_token': TOKEN}), (204, {})]
        result = self.service.poll(self.flow)
        self.assertEqual(result['status'], 'starred')
        self.assertFalse(result['persisted'])

    def test_sender_pins_destination_blocks_redirect_and_uses_empty_put(self):
        response = Mock(status=204)
        response.read.return_value = b''
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        with patch.object(g, 'build_opener') as build:
            build.return_value.open.return_value = response
            self.assertEqual(g.request_github('PUT', g.STAR_URL, access_token=TOKEN), (204, {}))
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.data, b'')
            self.assertEqual(request.get_header('Content-length'), '0')
            self.assertEqual(request.get_header('Authorization'), 'Bearer ' + TOKEN)
            self.assertIsInstance(build.call_args.args[0], g.NoRedirect)
        with self.assertRaises(g.StarError): g.request_github('PUT', 'https://example.com', access_token=TOKEN)
        self.assertIsNone(g.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://example.com'))


if __name__ == '__main__':
    unittest.main()
