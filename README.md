<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/proxykeep-wordmark-dark.png">
    <img alt="ProxyKeep" src="docs/brand/proxykeep-wordmark-light.png" width="420">
  </picture>
</p>

# ProxyKeep

A small companion container for **Nginx Proxy Manager** (NPM) and **AdGuard Home** that
does what neither interface can:

1. **Roll out your own certificate in one step.** Upload a certificate that does not come
   from Let's Encrypt, check it, switch every proxy host over, log each step and undo it
   if needed.
2. **Create a proxy host and its DNS rewrite together**, and show where NPM and DNS have
   drifted apart.
3. **Later: fetch certificates via ACME with external account binding** (bought
   certificates from providers such as IONOS, Sectigo or ZeroSSL) and roll them out
   automatically.

[Deutsche Kurzfassung](README.de.md)

> **Status:** early development (stage 0 of the [design](docs/design.md)). The container
> runs, has its own sign-in and tests the connections to NPM and AdGuard. Reading and
> switching certificates follow in the next stages. Not for production use yet.

## Why

NPM can store a custom certificate, but every proxy host has to be switched to it by
hand, with no check and no way back. With certificate lifetimes going down to 100 days
from March 2027, someone with a bought wildcard certificate does that about four times a
year. ProxyKeep is meant for home labs and small companies with NPM, an internal DNS
server and their own domain.

## Quick start

```sh
mkdir proxykeep && cd proxykeep
curl -fsSLO https://raw.githubusercontent.com/gitbuhose/proxykeep/main/compose.yaml
curl -fsSL https://raw.githubusercontent.com/gitbuhose/proxykeep/main/.env.example -o .env
mkdir -m 700 secrets
printf '%s' 'the NPM password'     > secrets/npm_password
printf '%s' 'the AdGuard password' > secrets/adguard_password
chmod 644 secrets/*_password      # read by the container user, see secrets/README.md
$EDITOR .env
docker compose up -d
docker compose logs proxykeep     # shows the setup code for the first start
```

Then open `http://<docker-host>:8080/setup`, enter the setup code and choose your user
name and password.

With a MySQL container in the same stack, also fetch `compose.mysql.yaml`, add
`secrets/db_password` and `secrets/db_root_password`, and start with
`docker compose -f compose.yaml -f compose.mysql.yaml up -d`.

## Important

- **Reach ProxyKeep directly on its port, not through NPM.** A certificate that went
  wrong would otherwise lock you out of the very tool that fixes it.
- **Do not expose ProxyKeep to the internet.** It can change your proxy, your DNS and
  your certificates.
- **Give ProxyKeep its own NPM user**, not an administrator: permissions "Proxy Hosts" and
  "Certificates" set to *manage*, visibility *All Items*. Accounts with two-factor
  sign-in cannot be used through the API.
- **NPM writes uploaded private keys into its own log** (also when you upload through the
  NPM interface). This is NPM's behaviour; keep NPM's logs private.
- AdGuard Home has no permission levels. ProxyKeep reads its password from a secret file
  only.
- **Sign-in protection:** after 3 failed attempts from one address, each further attempt
  waits (5 s, doubling up to 5 minutes); per user name the brake starts after 10 failures
  and waits at most a minute. Every failure is logged as
  `proxykeep: login failed from=<ip> user="<name>"` – let CrowdSec or fail2ban block
  addresses that keep guessing, especially if several addresses take turns. Signing out
  ends all sessions of the account. Where Docker publishes the port through its userland
  proxy (rootless Docker, Docker Desktop, some IPv6 set-ups), ProxyKeep sees the Docker
  gateway as the client address for everyone; use host networking or a macvlan address
  if you rely on per-address limits.

## Configuration

Everything is set through environment variables; [`.env.example`](.env.example) lists
them all with comments. Passwords can be given as files (`NPM_PASSWORD_FILE`,
`ADGUARD_PASSWORD_FILE`, `DATABASE_PASSWORD_FILE`, `APP_SECRET_FILE`,
`ADMIN_PASSWORD_HASH_FILE`), which is how `compose.yaml` passes them in.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NPM_URL`, `NPM_USER` | – | NPM admin URL (port 81) and the ProxyKeep user's e-mail |
| `DNS_PROVIDER` | `adguard` | `adguard` or `none` |
| `ADGUARD_URL`, `ADGUARD_USER` | – | AdGuard Home web interface and user |
| `DOMAINS` | – | your domains, comma-separated |
| `REWRITE_TARGET` | `npm.<first domain>` | host name new DNS rewrites point to |
| `DATABASE_URL` | SQLite in `/data` | or `mysql+pymysql://user@host:3306/db` (MySQL 8.0+) |
| `DB_MIGRATE` | `auto` | `off`: only check the schema, migrate by hand |
| `ADMIN_USER`, `ADMIN_PASSWORD_HASH` | `admin`, – | sign-in from the environment instead of the setup page (hash from `proxykeep hash-password`) |
| `APP_SECRET` | generated in `/data` | signs session cookies (at least 32 characters) |
| `COOKIE_SECURE` | `auto` | `true` when a TLS proxy sits in front |
| `TZ` | `UTC` | time zone for display; the database always stores UTC |
| `LISTEN_PORT` | `8080` | port inside the container (the health check follows it) |

### Database

SQLite in the `/data` volume needs no setup. To use a MySQL server you already have,
create a database with `utf8mb4` and set `DATABASE_URL`; the password goes into
`DATABASE_PASSWORD_FILE`, never into the URL. With `DB_MIGRATE=auto` the database user
needs `CREATE, ALTER, INDEX` as well; with `DB_MIGRATE=off`, `SELECT, INSERT, UPDATE` are
enough and migrations are run by an admin account, its password in a file of its own:

```sh
docker compose run --rm \
  -e DATABASE_URL=mysql+pymysql://dbadmin@db.example.org:3306/proxykeep \
  -e DATABASE_PASSWORD_FILE=/run/secrets/db_admin_password \
  -v ./secrets/db_admin_password:/run/secrets/db_admin_password:ro \
  proxykeep proxykeep migrate
```

MySQL 8.0 and newer are tested. MariaDB is not promised; fixes for it are welcome.

### Command line

```sh
docker compose exec proxykeep proxykeep db-status      # schema version
docker compose exec proxykeep proxykeep check          # connection test
docker compose exec proxykeep proxykeep set-password   # new password (ends all sessions)
docker compose run --rm proxykeep proxykeep hash-password   # hash for ADMIN_PASSWORD_HASH
```

## Image

`ghcr.io/gitbuhose/proxykeep` for `linux/amd64` and `linux/arm64`. Tags: `edge` (main),
and from the first release `1.2.3`, `1.2`, `1` and `latest`. Pin a version rather than
`latest`. The image runs as user 10001, writes only to `/data`, works with a read-only
root file system and ships a build provenance and SBOM.

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[web,mysql,dev]'
.venv/bin/pytest
.venv/bin/ruff check .
```

The tests run against SQLite always and against MySQL when
`PROXYKEEP_TEST_MYSQL_URL` (and `PROXYKEEP_TEST_MYSQL_PASSWORD`) point to an empty test
database; `PROXYKEEP_TEST_MYSQL_ADMIN=1` adds a test with a user that has only `SELECT,
INSERT, UPDATE`. NPM and AdGuard are replaced by stand-ins shaped after measured answers
(NPM 2.17.1).

Contributions: see [CLAUDE.md](CLAUDE.md) for the rules of the repository, among them:
no site-specific data (use `example.org` and the documentation address ranges), and the
git hooks from `python3 tools/private.py install-hooks`.

## Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

ProxyKeep is free software, licensed under the GNU General Public License v3.0 or later
(`GPL-3.0-or-later`), see [LICENSE](LICENSE). Bundled: Bootstrap (MIT,
`proxykeep/web/static/vendor/bootstrap-LICENSE.txt`) and Bricolage Grotesque (SIL Open
Font License, `proxykeep/web/static/fonts/OFL-bricolage-grotesque.txt`).
