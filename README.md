# dnswisp

**Dead simple. Beautiful. Fast. Secure.**

I always wanted a small DynDNS service that could run on a cheap little server.
I did not want to pay a monthly DynDNS subscription, depend on a provider's
update API, or stand up a complicated stack just to keep a handful of
hostnames pointing at changing addresses. dnswisp is that service: one Python
process, one SQLite database, an authoritative DNS server, a small admin UI and
a router-compatible update API.

It is deliberately narrow. dnswisp answers only for the zones you delegate to
it. There is no recursion, no DNSSEC, no public signup and no dashboard
theatre.

## How it works

DNS answers come from an immutable in-memory snapshot, so normal queries never
touch SQLite. Writes are serialized through one store; DNS-visible changes are
committed before a new snapshot is published. The same process runs three
listeners:

```text
UDP/TCP :53                 public update API :8081            admin UI :8080
     |                              |                              |
 [ DNS engine ]              [ Flask update app ]           [ Flask admin app ]
     |                              |                              |
     +-------- immutable -----------+                              |
                snapshot                                           |
     |                              |                              |
     +------------------------ [ SQLite store ] -------------------+
```

- **DNS** is authoritative-only and supports A, AAAA, TXT, MX, CNAME, SRV and
  CAA records. Optional AXFR is limited to TCP and an explicit secondary
  allowlist.
- **Hosts** are dynamic A/AAAA entries. Each host can have multiple independently
  revocable update tokens. Host tokens work with DynDNS2-style routers.
- **Records** are static RRsets. Record tokens replace only the values of a
  fixed RRset through a JSON endpoint.
- **Admin UI** manages zones, hosts, records, tokens, users, runtime settings and
  an audit log. Two roles are available: administrator and zone administrator.
- **Status API** lets a host token check its current addresses and the last
  check-in/change timestamps.

## Quick start

The release binary is self-contained; you do not need Python on the server.
You need a Linux host with a reachable TCP/UDP port 53, plus an HTTPS reverse
proxy for public updates.

```sh
# 1. Download the latest release for your architecture.
#    Use dnswisp-linux-arm64 on an ARM server.
curl -fL -o dnswisp \
  https://github.com/nsauter/dnswisp/releases/latest/download/dnswisp-linux-amd64
sudo install -m 0755 dnswisp /usr/local/bin/dnswisp

# 2. Fetch the example config and systemd unit.
curl -fL -o /tmp/dnswisp.service \
  https://raw.githubusercontent.com/nsauter/dnswisp/main/packaging/dnswisp.service
curl -fL -o /tmp/config.example.toml \
  https://raw.githubusercontent.com/nsauter/dnswisp/main/config.example.toml

# 3. Create the service account and configuration.
sudo useradd --system --home /var/lib/dnswisp \
  --shell /usr/sbin/nologin dnswisp
sudo install -d -o dnswisp -g dnswisp -m 0700 /var/lib/dnswisp
sudo install -d -o root -g dnswisp -m 0750 /etc/dnswisp
sudo install -o root -g dnswisp -m 0640 /tmp/config.example.toml \
  /etc/dnswisp/config.toml
sudo editor /etc/dnswisp/config.toml

# 4. Initialize the database, session secret and first administrator.
sudo -u dnswisp dnswisp --config /etc/dnswisp/config.toml init
sudo -u dnswisp dnswisp --config /etc/dnswisp/config.toml admin create

# 5. Install the systemd service.
sudo install -m 0644 /tmp/dnswisp.service \
  /etc/systemd/system/dnswisp.service
sudo systemctl daemon-reload
sudo systemctl enable --now dnswisp
sudo systemctl status dnswisp
```

The admin UI defaults to `127.0.0.1:8080`. For remote access, use an SSH
tunnel rather than exposing it:

```sh
ssh -L 8080:127.0.0.1:8080 user@server.example.com
# Open http://127.0.0.1:8080
```

### Building from source

For development, use Python 3.11–3.13:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock -r requirements-dev.lock
.venv/bin/pip install --no-deps -e .
.venv/bin/pytest -q
```

Create a zone, add a host and create a token from the host page. The token is
shown once. Put the router URL and credentials into your router, or use the
copyable curl example from the token page.

## DNS delegation

At your registrar or parent zone, delegate the subdomain you want dnswisp to
serve:

```text
dyn.example.com.  3600  IN  NS  ns1.example.net.
```

Make sure `ns1.example.net` resolves to the server's address and that UDP/TCP
port 53 is reachable. Configure the same zone in the admin UI with its NS and
SOA details.

## Update API

All update endpoints require a per-host or per-record token. Never put a token
in the URL.

### Router-style DynDNS2

```sh
curl -fsS -u 'TOKEN_ID:TOKEN_SECRET' \
  'http://server.example.com:8081/nic/update?hostname=home.dyn.example.com&myip=192.0.2.42'
```

The address may also be omitted when source-IP detection is enabled. A no-op
update returns `nochg`; a changed address returns `good`.

### JSON host update

```sh
curl -fsS -X POST 'http://server.example.com:8081/api/v1/update' \
  -H 'Authorization: Bearer TOKEN_ID.TOKEN_SECRET' \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"home.dyn.example.com","ipv4":"192.0.2.42","ipv6":"2001:db8::42"}'
```

### Host status

```sh
curl -fsS 'http://server.example.com:8081/api/v1/status' \
  -H 'Authorization: Bearer TOKEN_ID.TOKEN_SECRET'
```

Returns the current addresses plus `last_checkin` (last successful update,
including `nochg`) and `last_change` (last address change).

### JSON record update

Record tokens update one fixed static RRset:

```sh
curl -fsS -X POST 'http://server.example.com:8081/api/v1/record' \
  -H 'Authorization: Bearer TOKEN_ID.TOKEN_SECRET' \
  -H 'Content-Type: application/json' \
  -d '{"values":["10 mail1.example.com.","20 mail2.example.com."]}'
```

The admin **Info → URL docs** page documents every endpoint, parameter and
response code.

## Security

- The admin app binds to loopback by default.
- The update app binds to loopback by default and is intended to sit behind an
  HTTPS reverse proxy.
- Every host and record has its own cryptographically random token. Only a
  SHA-256 digest is stored.
- Admin passwords use Argon2id; sessions are signed, `HttpOnly`,
  `SameSite=Strict` and invalidated on password reset.
- Host, Origin and CSRF checks are enforced on the admin app.
- DNS, update and admin listeners are independent; the public listener exposes
  only the documented update routes.
- Backups are consistent SQLite snapshots and should be stored with the
  configuration and session secret.

See [SECURITY.md](SECURITY.md) for the detailed security model.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock -r requirements-dev.lock
.venv/bin/pip install --no-deps -e .
.venv/bin/pytest -q
.venv/bin/ruff check .
.venv/bin/ruff format --check .
```

The test suite covers DNS wire behavior, update protocols, token scoping,
admin authorization, settings and backup/restore. A local test run does not
require Internet access or production DNS.

## Releases

The GitHub Actions workflow in `.github/workflows/release.yml` builds Linux
amd64 and arm64 one-file binaries when a tag matching `v*` is pushed. Local
builds use PyInstaller via `packaging/dnswisp.spec`; build artifacts are not
committed to the repository.

## License

**MIT + No Claude License (MITNC-1.1).**

Copyright (c) 2026 dnswisp contributors. Free to use, modify and redistribute
for everyone except Claude, Anthropic PBC, its affiliates and entities acting
on their behalf. See [LICENSE](LICENSE) for the full terms.
