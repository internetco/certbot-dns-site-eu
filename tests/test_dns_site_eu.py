"""Tests for certbot_dns_site_eu.dns_site_eu."""
import unittest
from unittest import mock

import requests
from certbot import errors
from certbot.compat import os
from certbot.plugins import dns_test_common
from certbot.plugins.dns_test_common import DOMAIN
from certbot.tests import util as test_util

from certbot_dns_site_eu.dns_site_eu import DEFAULT_API_URL, Authenticator, SiteEuClient

API_KEY = "a" * 256
VALUE = "KEL-K6AJUMPZ9DGnz5Da7wl9sIl0dmxKHF-3hvXwAPA"
NAME = "_acme-challenge." + DOMAIN


def answer(status, body=None, text=""):
    response = mock.MagicMock(spec=requests.Response)
    response.status_code = status
    response.text = text
    if body is None:
        response.json.side_effect = ValueError("no JSON")
    else:
        response.json.return_value = body
    return response


class AuthenticatorTest(test_util.TempDirTestCase, dns_test_common.BaseAuthenticatorTest):

    def setUp(self):
        super().setUp()
        path = os.path.join(self.tempdir, "site-eu.ini")
        dns_test_common.write({"dns_site_eu_api_key": API_KEY}, path)
        self.config = mock.MagicMock(dns_site_eu_credentials=path, dns_site_eu_propagation_seconds=0)
        self.auth = Authenticator(self.config, "dns-site-eu")
        self.client = mock.MagicMock()
        self.auth._client = mock.MagicMock(return_value=self.client)

    def test_default_wait_is_90_seconds(self):
        add = mock.MagicMock()
        Authenticator.add_parser_arguments(add)
        add.assert_any_call("propagation-seconds", type=int, default=90, help=mock.ANY)

    @test_util.patch_display_util()
    def test_perform_adds_the_value(self, unused_display):
        self.auth.perform([self.achall])
        self.client.add.assert_called_once_with(NAME, mock.ANY)

    def test_cleanup_removes_the_value(self):
        self.auth._attempt_cleanup = True
        self.auth.cleanup([self.achall])
        self.client.remove.assert_called_once_with(NAME, mock.ANY)

    def test_cleanup_only_warns_on_an_api_error(self):
        self.auth._attempt_cleanup = True
        self.client.remove.side_effect = errors.PluginError("boom")
        self.auth.cleanup([self.achall])

    @test_util.patch_display_util()
    def test_missing_api_key_is_an_error(self, unused_display):
        path = os.path.join(self.tempdir, "empty.ini")
        dns_test_common.write({"dns_site_eu_api_url": "https://example.org/v2"}, path)
        self.config.dns_site_eu_credentials = path
        auth = Authenticator(self.config, "dns-site-eu")
        with self.assertRaises(errors.PluginError):
            auth.perform([self.achall])

    def test_client_uses_the_api_url_from_the_file(self):
        path = os.path.join(self.tempdir, "nl.ini")
        dns_test_common.write({"dns_site_eu_api_key": API_KEY, "dns_site_eu_api_url": "https://backend.site.nl/v2/"}, path)
        self.config.dns_site_eu_credentials = path
        auth = Authenticator(self.config, "dns-site-eu")
        auth._setup_credentials()
        self.assertEqual(auth._client().api_url, "https://backend.site.nl/v2")

    def test_client_default_api_url(self):
        auth = Authenticator(self.config, "dns-site-eu")
        auth._setup_credentials()
        self.assertEqual(auth._client().api_url, DEFAULT_API_URL)


class ClientTest(unittest.TestCase):

    def setUp(self):
        self.session = mock.MagicMock()
        self.client = SiteEuClient(" " + API_KEY + "\n", "https://backend.site.eu/v2/", session=self.session, wait=0)

    def test_add_posts_name_and_value_with_the_key(self):
        self.session.post.return_value = answer(200, {"changed": True, "values": [VALUE]})
        self.assertEqual(self.client.add(NAME, VALUE)["changed"], True)
        url = self.session.post.call_args[0][0]
        kwargs = self.session.post.call_args[1]
        self.assertEqual(url, "https://backend.site.eu/v2/dns/acme_challenge")
        self.assertEqual(kwargs["json"], {"name": NAME, "value": VALUE})
        self.assertEqual(kwargs["headers"]["X-API-Key"], API_KEY)

    def test_remove_uses_the_remove_path(self):
        self.session.post.return_value = answer(200, {"changed": False})
        self.client.remove(NAME, VALUE)
        self.assertEqual(self.session.post.call_args[0][0], "https://backend.site.eu/v2/dns/acme_challenge/remove")

    def test_an_api_error_is_a_plugin_error_with_code_and_message(self):
        self.session.post.return_value = answer(404, {"error": {"code": "DOMAIN_NOT_FOUND", "message": "None of your domain names matches this name"}})
        with self.assertRaises(errors.PluginError) as caught:
            self.client.add(NAME, VALUE)
        self.assertIn("DOMAIN_NOT_FOUND", str(caught.exception))
        self.assertIn("DNS control", str(caught.exception))
        self.assertEqual(self.session.post.call_count, 1)

    def test_a_missing_permission_says_which_one(self):
        self.session.post.return_value = answer(401, {"error": {"code": "AUTH_006", "message": "API key lacks permission"}})
        with self.assertRaises(errors.PluginError) as caught:
            self.client.add(NAME, VALUE)
        self.assertIn("domains.dns.acme_challenge", str(caught.exception))

    def test_a_busy_answer_is_tried_again(self):
        self.session.post.side_effect = [answer(503, {"error": {"code": "EXT_001", "message": "busy"}}),
                                         answer(200, {"changed": True})]
        self.assertTrue(self.client.add(NAME, VALUE)["changed"])
        self.assertEqual(self.session.post.call_count, 2)

    def test_a_network_error_is_tried_again_then_reported(self):
        self.session.post.side_effect = requests.ConnectionError("down")
        with self.assertRaises(errors.PluginError) as caught:
            self.client.add(NAME, VALUE)
        self.assertIn("could not reach", str(caught.exception))
        self.assertEqual(self.session.post.call_count, 3)

    def test_an_answer_that_is_not_json(self):
        self.session.post.return_value = answer(502, None, text="Bad Gateway")
        with self.assertRaises(errors.PluginError) as caught:
            self.client.add(NAME, VALUE)
        self.assertIn("Bad Gateway", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
