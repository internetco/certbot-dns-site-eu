"""Certbot DNS authenticator for Site.eu (also Site.nl, Site.de, Site.fr and Site.es)."""
import logging
import time
from typing import Any, Callable, Dict, Optional

import requests
from certbot import errors
from certbot.plugins import dns_common

from certbot_dns_site_eu import __version__

logger = logging.getLogger(__name__)

DEFAULT_API_URL = "https://backend.site.eu/v2"


class Authenticator(dns_common.DNSAuthenticator):
    """Proves control of a domain name with a TXT record, set through the Site.eu API."""

    description = (
        "Obtain certificates using a DNS TXT record (if you use the DNS of Site.eu, Site.nl, "
        "Site.de, Site.fr or Site.es)."
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credentials: Optional[dns_common.CredentialsConfiguration] = None

    @classmethod
    def add_parser_arguments(cls, add: Callable[..., None],
                             default_propagation_seconds: int = 90) -> None:
        super().add_parser_arguments(add, default_propagation_seconds)
        add("credentials", help="Site.eu credentials INI file.")

    def more_info(self) -> str:
        return (
            "This plugin adds the TXT record that Let's Encrypt checks with the Site.eu API, "
            "and removes it afterwards."
        )

    def _setup_credentials(self) -> None:
        self.credentials = self._configure_credentials(
            "credentials",
            "Site.eu credentials INI file",
            {
                "api_key": "API key with the permission domains.dns.acme_challenge "
                           "(create it in your dashboard: Settings, API keys)",
            },
        )

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        self._client().add(validation_name, validation)

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        try:
            self._client().remove(validation_name, validation)
        except errors.PluginError as e:
            logger.warning("Could not remove the TXT record %s: %s", validation_name, e)

    def _client(self) -> "SiteEuClient":
        if self.credentials is None:  # pragma: no cover
            raise errors.Error("Plugin has not been prepared.")
        return SiteEuClient(
            self.credentials.conf("api_key"),
            self.credentials.conf("api_url") or DEFAULT_API_URL,
        )


class SiteEuClient:
    """Adds and removes Let's Encrypt check values with POST dns/acme_challenge(/remove)."""

    RETRY_STATUS = (429, 500, 502, 503, 504)

    def __init__(self, api_key: str, api_url: str = DEFAULT_API_URL,
                 session: Optional[requests.Session] = None, timeout: int = 60,
                 tries: int = 3, wait: float = 5.0) -> None:
        self.api_key = api_key.strip()
        self.api_url = api_url.rstrip("/")
        self.session = session or requests.Session()
        self.timeout = timeout
        self.tries = tries
        self.wait = wait

    def add(self, name: str, value: str) -> Dict[str, Any]:
        """Add the check value as a TXT record at name (e.g. _acme-challenge.www.example.com)."""
        return self._post("dns/acme_challenge", name, value)

    def remove(self, name: str, value: str) -> Dict[str, Any]:
        """Remove the check value again; other values at the same name stay."""
        return self._post("dns/acme_challenge/remove", name, value)

    def _post(self, path: str, name: str, value: str) -> Dict[str, Any]:
        url = f"{self.api_url}/{path}"
        headers = {
            "X-API-Key": self.api_key,
            "Accept": "application/json",
            "User-Agent": f"certbot-dns-site-eu/{__version__}",
        }
        problem = ""
        for attempt in range(1, self.tries + 1):
            try:
                response = self.session.post(url, json={"name": name, "value": value},
                                             headers=headers, timeout=self.timeout)
            except requests.RequestException as e:
                problem = f"could not reach {url}: {e}"
            else:
                data = self._json(response)
                if response.status_code == 200:
                    logger.debug("%s %s: %s", path, name, data)
                    return data
                problem = self._problem(response, data)
                if response.status_code not in self.RETRY_STATUS:
                    break
            if attempt < self.tries:
                logger.debug("Site.eu API try %d failed (%s); trying again", attempt, problem)
                time.sleep(self.wait * attempt)
        raise errors.PluginError(f"Site.eu API: {problem}")

    @staticmethod
    def _json(response: requests.Response) -> Dict[str, Any]:
        try:
            data = response.json()
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _problem(response: requests.Response, data: Dict[str, Any]) -> str:
        error = data.get("error") if isinstance(data.get("error"), dict) else {}
        code = error.get("code", "")
        message = str(error.get("message") or response.text[:200] or "no answer").strip().rstrip(".")
        hint = ""
        if response.status_code in (401, 403) or code in ("AUTH_006", "AUTH_007"):
            hint = (" Check the API key and that it has the permission domains.dns.acme_challenge "
                    "(dashboard: Settings, API keys).")
        elif code in ("DOMAIN_NOT_FOUND", "DNS_002"):
            hint = " The domain name must be in your account and use our DNS (DNS control on)."
        return f"HTTP {response.status_code} {code}: {message}.{hint}"
