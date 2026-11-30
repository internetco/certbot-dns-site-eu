# certbot-dns-site-eu

Certbot plugin for customers of **Site.eu, Site.nl, Site.de, Site.fr and Site.es** who use our DNS.
It gets Let's Encrypt certificates with a DNS-01 check: it adds the TXT record `_acme-challenge.<your domain>`
through our API, waits until our nameservers have it, and removes it afterwards. Wildcard certificates
(`*.example.com`) work too, and Certbot renews them by itself.

## 1. Make an API key

In your dashboard go to **Settings → API keys → Add API key**. Under **API endpoints** tick only
**domains.dns.acme_challenge** ("Add and remove Let's Encrypt check records"). Copy the key: you see it once.

This key can only add and remove `_acme-challenge` TXT records. It can't read or change your other DNS records.

The domain name must be in your account and use our DNS (DNS control on). Domain names registered elsewhere
that you added to your account work too.

## 2. Install

In the same Python environment as Certbot:

```bash
python3 -m venv /opt/certbot
/opt/certbot/bin/pip install certbot certbot-dns-site-eu
ln -s /opt/certbot/bin/certbot /usr/local/bin/certbot
```

Check: `certbot plugins` lists `dns-site-eu`.

## 3. Credentials file

```ini
# /root/.secrets/site-eu.ini
dns_site_eu_api_key = <your API key>
```

```bash
chmod 600 /root/.secrets/site-eu.ini
```

`dns_site_eu_api_url` is optional (default `https://backend.site.eu/v2`; `https://backend.site.nl/v2` works the same).

## 4. Get a certificate

```bash
certbot certonly \
  --authenticator dns-site-eu \
  --dns-site-eu-credentials /root/.secrets/site-eu.ini \
  -d example.com -d '*.example.com'
```

| Option | Default | |
|---|---|---|
| `--dns-site-eu-credentials` | | Path of the credentials file (required) |
| `--dns-site-eu-propagation-seconds` | 90 | Seconds to wait before Let's Encrypt checks the record |

Certbot remembers these options, so `certbot renew` works without them.

## The API

The plugin calls two endpoints with the header `X-API-Key`:

- `POST /v2/dns/acme_challenge` with `{"name": "_acme-challenge.example.com", "value": "<check value>"}`
- `POST /v2/dns/acme_challenge/remove` with the same body

You can use them from any other tool, too. API documentation: https://backend.site.eu/v2/docs

## Problems

- `AUTH_006` / HTTP 401: the key is wrong, or it doesn't have the permission `domains.dns.acme_challenge`.
- `DOMAIN_NOT_FOUND`: the domain name is not in the account of this key.
- `DNS_002`: the domain name doesn't use our DNS. Turn DNS control on, or point `_acme-challenge` elsewhere.
- Let's Encrypt can't find the record: raise `--dns-site-eu-propagation-seconds` (for example to 180).

Questions? Contact our support through the website.

## Licence

Apache License 2.0
