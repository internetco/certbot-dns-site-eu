"""
The ``dns-site-eu`` Certbot plugin gets Let's Encrypt certificates with a DNS-01 check: it adds the TXT record
``_acme-challenge.<domain>`` through the API of Site.eu (also Site.nl, Site.de, Site.fr and Site.es) and removes it
afterwards. It works for wildcard certificates too.

Named arguments:

``--dns-site-eu-credentials``           Credentials INI file (required).
``--dns-site-eu-propagation-seconds``   Seconds to wait before Let's Encrypt checks the record (default: 90).

Credentials file::

   # API key with the permission domains.dns.acme_challenge
   dns_site_eu_api_key = <your 256-character API key>
   # Optional: another address of the same API
   # dns_site_eu_api_url = https://backend.site.nl/v2

Example::

   certbot certonly \\
     --authenticator dns-site-eu \\
     --dns-site-eu-credentials ~/.secrets/site-eu.ini \\
     -d example.com -d '*.example.com'
"""

__version__ = "1.0.0"
