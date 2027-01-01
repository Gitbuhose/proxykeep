# ProxyKeep – design

_Status: v0.4.0, stage 4 (stage 2: switch, upload, clean-up; stage 3: host with DNS
rewrite, buttons in the comparison, undo; stages 3b and 3c: push to SSH targets, setup
block, receiver; stage 4: certificates via ACME) · started 2026-12-03 · Python · SQLite/MySQL · GPL-3.0-or-later.
Origin: the "proxy & certificates" module of the maintainer's HomeKeep dashboard (PHP),
whose measurements and logic are taken over; no code is copied._

This document is written for the public: no real domains, addresses, host names or
people. The placeholder domain is `example.org`.

---

## The idea in one sentence

A small container next to **Nginx Proxy Manager** (NPM) and **AdGuard Home** that does
three things neither interface can:

1. **Swap your own certificate (not Let's Encrypt) in one step** – upload, check, switch
   all proxy hosts, log, undo.
2. **Create a proxy host and its DNS rewrite in one step** – plus a comparison showing
   where NPM and DNS have drifted apart.
3. **Certificates via ACME with external account binding** (bought certificates from
   commercial CAs such as Sectigo or ZeroSSL) fetched and rolled out automatically.

## Why another tool

| Existing | does | does not |
|---|---|---|
| PlugNPiN | Docker labels → NPM host + Pi-hole/AdGuard | no certificates, only Docker containers |
| npm-dns-sync, npm-technitium-dns-sync | NPM hosts → DNS entries | no interface, no certificates |
| adguardhome-sync | AdGuard ↔ AdGuard | no NPM |
| NPM itself | upload a custom certificate | assign it to each host by hand, no check, no undo, no ACME CA of your choice |

**The gap:** whoever uses a bought wildcard certificate in NPM has to assign it to every
host by hand at each renewal. From March 2027 (at most 100 days of validity) that means
about four times a year. That is the core.

**Audience:** home labs and small companies with NPM, an internal DNS server (AdGuard,
later Pi-hole/Technitium) and their own domain, especially with certificates that do not
come from Let's Encrypt.

The tools above are a list of known problems only; nothing is copied from them.

---

## Taken over from HomeKeep – and what not

**Taken over (logic and findings, no code):**
- Overview, proxy host list, certificate list, DNS comparison with all finding categories
- Switching with checks, order, per-host log, undo, lock against parallel runs
- Upload (certificate, chain, key) in memory only; clean-up of expired, unused certificates
- All measured NPM/AdGuard traps (section "Known traps")

**Not taken over:**
- The HomeKeep page framework → a lean framework of its own
- MySQL as the only database → **SQLite by default, MySQL optional**
- Apache basic auth → **own sign-in**
- Look-ups in other HomeKeep modules → dropped (maybe later as an optional webhook)
- Assumptions of one installation (one domain, rewrite target `npm.<domain>`) → configurable

## Language

- **Interface:** English and German (one JSON file per language, language from the
  browser, switchable).
- **Look (decided 2026-12-19):** three themes, switchable at the foot of every page and kept
  per browser in the `pk_theme` cookie (like the language): *Blueprint* (default; light,
  navy and blue on a fine grid, the overview draws the way of a request: names → DNS
  rewrite → NPM → SSH targets), *Vault* (dark, graphite and brass, the menu in a side bar
  from 992 px, the certificate's remaining validity as a ring) and *Stamp* (white, black
  and one signal orange, heavy rules, big figures, the most urgent finding as a band).
  Only `proxykeep.css` and a few blocks of the overview differ; every page works in each.
  The fonts are bundled (latin subset, SIL OFL) – no CDN, the CSP stays `font-src 'self'`.
- **Static files after an update (2026-12-27):** pages load `proxykeep.css`, `proxykeep.js` and
  the logo with `?v=<version>-<start of the file's SHA-256>`. Without it a browser kept the
  stylesheet of rc1 after the update to rc3 until a forced reload. The pages themselves are
  `no-store`, so they always name the current address. Bootstrap has its version in the file
  name; a changed font needs a new file name.
- **Repository:** README, docs, code, comments and commit messages in English; a short
  `README.de.md` in addition.

---

## Architecture

```
 ┌──────────── container ─────────────┐
 │ web (FastAPI + uvicorn, port 8080) │──► NPM API       (proxy hosts, certificates)
 │ CLI (migrate, check, passwords)    │──► DNS provider  (AdGuard; later Pi-hole, Technitium)
 │ SQLite /data/proxykeep.sqlite      │──► ACME CA with EAB (stage 4)
 └──────────────┬─────────────────────┘
                └─ or external: MySQL 8.0+ (optional)
```

- **Stack:** Python ≥ 3.12, FastAPI + uvicorn + Jinja2, `httpx` for NPM/AdGuard,
  `cryptography` for certificate checks (from stage 1), SQLAlchemy Core (no ORM) with
  SQLite or MySQL through `PyMySQL` (pure Python, nothing to compile in the slim image).
  Server-rendered pages with Bootstrap 5 and plain JavaScript shipped in the package
  (`static/vendor/`), no CDN, no Node, no build step. Image based on `python:3.15-slim`
  (decided 2026-12-03); tests run on 3.12 (the minimum) to 3.15, MySQL and live tests on 3.15.
- **Why Python:** `cryptography` does the certificates, and an ACME client that waits for
  hours, without certbot's fixed 90 s timeout, is a small thing to build on it (stage 4).
- **Configuration through environment variables**, secrets optionally as `*_FILE`
  (Docker secrets); see `.env.example`. An empty secret file counts as "not set".
- **Providers as building blocks:** an interface `DnsProvider` (`list`, `add`, `delete`,
  `update`), AdGuard first. Pi-hole and Technitium follow without touching the core.
  Stages 0 and 1 implement reading only.
- **Several domains:** a switch works per certificate (all hosts on certificate A → B),
  not per domain, so it works with several domains and certificates.
- **Operation: Docker is the main way.** One container, one process (uvicorn), one volume
  `/data` (SQLite database and, without `APP_SECRET`, the generated `app_secret`), shipped
  with ready Compose files. The health check (`proxykeep healthcheck`) follows
  `LISTEN_PORT`.
- **Later also: an official installation for an LXC** (any Debian/Ubuntu machine without
  Docker): own system user, venv under `/opt/proxykeep`, configuration in
  `/etc/proxykeep/`, systemd unit, data under `/var/lib/proxykeep`, files under
  `deploy/lxc/`. Same environment variables (in an `EnvironmentFile`).
- **Timed work runs inside the app process** (a background task in uvicorn), not via
  cron or systemd timers. A lock in the database keeps two containers from switching at
  the same time. The CLI stays for manual work, migrations and emergencies. A switch
  started in the browser also runs in a background thread (stage 2): the browser gets
  the run page at once, and no proxy or browser timeout can cut a run off.
- **Reachability:** call the container directly on its port in the LAN, not through NPM.
  A broken roll-out would otherwise lock the tool out of itself.

## Docker Compose and image

| File | Content |
|---|---|
| `compose.yaml` | ProxyKeep with SQLite in a named volume, port 8080, `restart: unless-stopped`, read-only root file system, all capabilities dropped |
| `compose.mysql.yaml` | adds a MySQL 8.4 (LTS) container with volume and health check; ProxyKeep waits for `service_healthy` |
| `.env.example` | every variable with a comment |
| `secrets/README.md` | how passwords are stored as files; the folder is git-ignored |

**Image** (decided 2026-12-03): `ghcr.io/gitbuhose/proxykeep`, built and pushed by GitHub
Actions with the built-in token. A Docker Hub mirror can be added to the same workflow
later. Tags: `latest`, `1`, `1.2`, `1.2.3` from git tags (no major tag while the version
starts with 0; a release candidate gets only its own tag), `edge` from `main`; the docs
recommend a fixed version. Platforms `linux/amd64` and `linux/arm64`. Build provenance
and SBOM from the workflow; cosign signatures as an option. The image runs as user
10001, health check `/healthz` without sign-in that answers only "ok".

## Security (the most important part – the tool may change proxy, DNS and keys)

- **Own sign-in is required:** one administrator. Without `ADMIN_PASSWORD_HASH` the first
  start shows `/setup`, protected by a one-time **setup code** printed to the container
  log, so nobody who merely reaches the port first can claim the instance. Alternatively
  the hash comes from the environment (`proxykeep hash-password`).
- **Password hashes:** scrypt from the Python standard library (n=2^15, r=8, p=1),
  format `scrypt:n:r:p:salt:hash` – no compiled dependency (decided 2026-12-03, instead of
  bcrypt). No `$` in the format, because Docker Compose would interpolate it in `.env`.
  Hashes whose parameters need more than 128 MiB are refused; at most four scrypt runs
  at a time.
- **Sessions** in signed cookies (HMAC-SHA256, key derived from `APP_SECRET`), HttpOnly,
  SameSite=Strict, Secure on https or with `COOKIE_SECURE=true`. They end after
  `SESSION_IDLE_HOURS` idle and at the latest `SESSION_MAX_DAYS` after sign-in; a new
  password or signing out ends all sessions (generation counter). No sessions in the
  database.
- **CSRF:** a token per form (HMAC over the session and the form's path; before sign-in
  over a random cookie), plus an origin check (`Origin`, else `Referer`, must name the
  requested host). Requests without either header are refused.
- **Brake on failures:** per address 3 free failures, then waits of 5 s, 10 s, 20 s ... up
  to 5 minutes; per user name 10 free failures and at most 1 minute, so a single address
  cannot lock the administrator out. Several addresses guessing in turn can keep the
  per-name brake busy; against that, CrowdSec or fail2ban on the log line below block the
  addresses themselves. The attempt is booked *before* the
  password is checked, so parallel requests cannot slip past. Each failure is logged in
  one fixed line for CrowdSec and similar tools:
  `proxykeep: login failed from=<ip> user="<name>"`. Behind Docker's userland proxy all
  clients share the gateway address (README).
- **ADMIN_PASSWORD_HASH** creates or updates that account at every start; other accounts
  stay and are named in a warning.
- **Optional (later):** trust a header from a sign-in proxy in front (Authelia,
  Authentik), only when switched on explicitly and only from a configured proxy address.
- **Private keys never go into the database, a log or onto the disk** – with two exceptions:
  for stage 4 (decided 2026-12-09, see there) the ACME account key and the key of an order
  that is still running are kept on the disk, encrypted with a secret from outside `/data`;
  for stage 3d (decided 2027-01-01, see there) a certificate's key waits on the disk for the
  target's agent, encrypted so that only that target's token opens it.
  Upload as a text
  field ("choose file" fills it in the browser), not as `UploadFile` – Starlette writes
  larger uploads to a temporary file. To NPM the key goes as a multipart part with a file
  name, from memory. Logging never shows request bodies; NPM answers are never shown raw.
  Errors from the HTTP clients carry a kind and a status code, never the body.
- The container runs **as a non-root user**, writes only to `/data`, works with a
  read-only root file system. Content-Security-Policy without inline scripts or styles,
  on every answer of the app (also its error answers; see "Hardening before v0.1.0").
- No outbound access except to the configured addresses (no redirects followed, proxy
  environment variables ignored); no telemetry.
- README: **do not expose to the internet**; create an NPM user with minimal rights.
- `SECURITY.md` with a private reporting route.

## Data

Tables: `schema_version`, `account`, `setting` (stage 0); `run`, `run_host`, `run_lock`
(stage 2a, migration 0002); `cert_action` (stage 2b, migration 0003); `change_action`
(stage 3, migration 0004); `ssh_target` (stage 3b, migration 0005); `ssh_push`, `ssh_push_target` (stage 3b, migration
0006); column `ssh_target.receiver` (stage 3c, migration 0007); `acme_order`, `acme_rollout` (stage 4, migrations
0008 and 0009); `agent_target`, `agent_delivery` (stage 3d, migration 0010). Proxy hosts, certificates and rewrites are **never mirrored**; they are always read live.

| | Example | For |
|---|---|---|
| SQLite (default) | `sqlite:////data/proxykeep.sqlite` | one container, nothing to set up |
| MySQL | `mysql+pymysql://proxykeep@db.example.org:3306/proxykeep?charset=utf8mb4` | a separate database on a database host, backed up there |

- Password **not in the URL** but in `DATABASE_PASSWORD` / `DATABASE_PASSWORD_FILE`.
- **Supported:** MySQL 8.0 and newer; CI and `compose.mysql.yaml` use 8.4 LTS (8.0 reached its
  end of life in April 2026; the maintainer's local test runs still use 8.0). MariaDB is not promised.
- Same queries for both through SQLAlchemy Core; `pool_pre_ping` so a MySQL restart or
  timeout does not surface as an error. MySQL sessions run with `time_zone = '+00:00'`.
- MySQL connections carry time limits (`MYSQL_TIMEOUTS` in `db/engine.py`: 10 s to connect,
  60 s for one read or write). PyMySQL's default is to wait for an answer without an end;
  a database host that went silent without closing the connection (measured against a
  listener that accepts and never answers) then held the calling thread for good, and
  with it a web worker or the run lock. Such a host ends in the read limit, not the one
  for connecting: it takes the connection. The 60 s lie above InnoDB's default lock wait
  (50 s), so a row lock still ends with the server's own error; every other wait longer
  than that ends as error 2013 "lost connection" – a metadata lock, a backup's global
  read lock, a statement that simply takes longer (none of ProxyKeep's does). The server
  goes on with a statement the client gave up on, and holds what its session holds until
  then (measured with the migration lock). The limit is per statement, not per
  request: a pooled connection is checked first (`pool_pre_ping`), and when that check
  runs into the limit SQLAlchemy connects once more, so a request can wait for two
  limits on a silent host (read from the code, not measured). A value in `DATABASE_URL`
  (`?read_timeout=…`) wins; below 5 s it would cut the wait for the migration lock.
  SQLite has its 15 s busy timeout.
- **Times in the database are always UTC**, displayed in the zone from `TZ`.

**Migrations:** numbered SQL files, only adding, one folder per database
(`migrations/sqlite/`, `migrations/mysql/`) with the same numbers, plus `schema_version`.
DDL is not transactional and MySQL 8.0 does not know `ADD COLUMN IF NOT EXISTS`. So a file
holds either only `CREATE ... IF NOT EXISTS` statements or exactly one `ALTER TABLE ...
ADD` – a file that failed half-way can run again (enforced by a test). `GET_LOCK` on
MySQL and an flock next to the SQLite file keep two processes from migrating at once.
On MySQL the wait for the other process (60 s in all) is asked in calls of 2 s, so that
no single statement comes near the connection's read limit. A migration that dies with
its connection shows that error; the release of the lock on the dead connection, which
fails too, is not what the user sees (measured: it was). With the read limit "the
client gave up, the server finished the statement" is a path of its own: the next run
takes a column that is there already as done (error 1060). An index or a constraint
added that way would not be recognised; no migration has one so far, and the first
that does needs its own rule here (read from the code by the review, not measured).

- `DB_MIGRATE=auto` (default): apply at start-up; the database user needs `CREATE`,
  `ALTER`, `INDEX`.
- `DB_MIGRATE=off`: only check; the container refuses to start with an older schema. An
  admin account runs `proxykeep migrate`. The running user then needs only
  **`SELECT, INSERT, UPDATE`** (checked by `tests/test_mysql_rights.py`). Logs are never
  deleted and sessions live in cookies, so no `DELETE` is needed.
- A schema newer than the code is accepted with a warning (migrations only add).

**Later (optional):** `proxykeep db copy` to move from SQLite to MySQL.

---

## Stage 1: read only (built 2026-12-03)

| Page | Shows |
|---|---|
| `/` | Main certificate (the one most proxy hosts use; ties go to the later expiry) with days left, hosts active/off, rewrites with counts per DNS finding, list of findings with links |
| `/hosts` | Each proxy host: domains with DNS finding, target, certificate with days left, access list, options, state; browser-side filters |
| `/certificates` | Each certificate: names, validity from the certificate, issuer, level (DV/OV/IV/EV from the policy OID), key, SHA-256, chain state, hosts using it, status |
| `/dns` | Each proxy host domain with finding, rewrite chain and the container's answer; rewrites without a proxy host; legend |
| `/connection` | Configuration and connection test (moved from the stage-0 overview) |

**Modules:** `providers/npm.py` reads `proxy-hosts?expand=access_list` and `certificates`
and turns them into frozen objects at once – only the certificate blocks of the two
public PEM fields of `meta` and the boolean `nginx_online` survive; `advanced_config`
becomes "has one". `certs.py` reads
certificates with `cryptography`. `dnscheck.py` follows rewrites and assigns findings.
`resolver.py` resolves names. `inventory.py` loads both sources (each fails on its own)
and builds the findings.

**Decisions:**
- **NPM token in memory** (`TokenCache`), at most one hour and never in the last five
  minutes before its expiry; a 401 with a cached token signs in once more. Nothing on
  disk. Page reads time out after 2 s for connecting and 4 s for each further phase.
- **Expiry from the certificate.** Only where NPM hands out no certificate at all
  (expected for Let's Encrypt certificates – not measured) does `expires_on` stand in;
  pages mark such dates "NPM", the chain is "unknown", coverage uses NPM's domain list.
  A certificate field that is there but cannot be read stays "unreadable" (a finding if
  in use). Whatever goes wrong while reading one certificate (unknown key type, duplicate
  extension, bad encoding) makes that certificate unreadable, never the page. A
  certificate without subjectAltName covers no domain (TLS rules). Traffic light: red below 14
  days, yellow below 30 (constants for now).
- **Certificate covers host:** TLS rules, a wildcard covers exactly one label. A host whose
  certificate does not cover all its domains, or whose `certificate_id` is not in the
  list the user may read, is a finding.
- **Chain state** compares names along leaf → intermediates (missing, ok, mismatch,
  unreadable); certificates appended to the leaf count as chain, a chain repeating the
  leaf is fine. Signatures are checked in stage 2 before a switch.
- **Rewrites like AdGuard:** exact entries before wildcard entries, the longest wildcard
  first, wildcards match any depth but never the domain itself; disabled entries do not
  count; `A`/`AAAA` hands over to the upstream server. From AdGuard's documentation, **not
  measured**: several entries for one name answer with all their addresses, a host-name
  (CNAME) entry wins over address entries, an entry pointing at itself is an exception
  (upstream answers), and a host name without a rewrite of its own is resolved upstream.
  Addresses are compared in one spelling (IPv6). The connection test uses the same rules.
- **Resolving on `/dns`**, through the container's resolver (`getaddrinfo`, IPv4, no
  trailing dot – glibc then skips `/etc/hosts`, measured): the rewrite target first, at
  most 15 starts per second shared by all page views, 4 at a time, 3 s per page view. A
  name is claimed under one lock together with its start slot, so overlapping views wait
  for the same look-up instead of using up slots of their own.
  Started look-ups finish in the background and fill a 5-minute in-memory cache; names
  not started wait for the next view. A temporary DNS failure (`EAI_AGAIN`, e.g. a query
  dropped by a rate limit) is "not checked", not "no answer", and is not cached.
  `?fresh=1` clears the cache and redirects to `/dns`, so a reload does not clear it
  again. Overview and hosts never look up; they use the rewrite chain plus whatever the
  cache already holds, so they agree with `/dns` once it has run.
- **DNS findings** (from HomeKeep): `ok`, `ip_direct`, `bypass`, `public`, `missing`,
  `no_rewrite`, `disabled`, `upstream`, `external` (chain leaves the rewrites at a host
  name, upstream answers), `loop`, `unknown_npm`, `target`; for rewrites without a host
  (each entry with its own answer) `orphan` (chain ends at NPM), `loop`, `own`, `wildcard`.
  NPM's addresses are all addresses the rewrite target's chain ends at, else what the
  resolver says for it; a chain ending at the rewrite target's name reaches NPM even when
  its address is not known yet. "Differs" marks a domain
  whose resolved IPv4 answers share no address with the chain's IPv4 addresses.
- **Live test:** CI job `npm-live` starts NPM 2.17.1, creates a non-admin user, two custom
  certificates and three hosts through the API (`tests_live/setup_npm.py`) and reads them
  back as that user (`tests_live/`, not part of the normal test run).
- Dropped from HomeKeep: device and online state from the HomeKeep network module.

## Stage 2a: certificate switch (built 2026-12-03)

| Page | Does |
|---|---|
| `/switch` | Preview: "from" (default: the main certificate) and "to" (default: the certificate that passes every check and lives longest), the checks, every host on "from" in run order with a check box and marks ("select all" / "select none" from `proxykeep.js`, hidden without JavaScript; boxes of uncovered hosts stay off); start |
| `/runs` | History of all runs |
| `/runs/{id}` | One run with every host (status, nginx, time, message); refreshes itself while it runs; undo with a preview from the live state |

Links: overview hint "newer certificate" and a link per certificate on `/certificates`
lead to the preview; a run with an error, a running or an unfinished run shows on the
overview.

**Modules:** `certcheck.py` (chain and target rules), `tlsprobe.py`, `switch.py` (plan,
order, run, undo), `runs.py` (lock, run and host rows). `NpmClient` got
`set_certificate()` and `proxy_host()`.

**Checks before a switch** (`certcheck.check_target`), also on the POST, which reads the
live state again under the lock: the certificate is readable (NPM hands out no PEM for
Let's Encrypt certificates – then it cannot be checked), not the same, valid now, valid
**longer** than the current one (not for undo), **one for servers** (see below, also for
undo), and its **chain** leads by name *and* signature (`verify_directly_issued_by`) to
a trust anchor. Anchors: the system CAs (the
bundle OpenSSL uses, `SSL_CERT_FILE`/`SSL_CERT_DIR` honoured; 148 in the image, measured)
plus `EXTRA_CA_FILE`; a configured file without a certificate stops the start. Every
issuer, the anchor included, needs `CA:TRUE` and, if it has key usage, `keyCertSign`;
`pathLenConstraint` holds (self-issued certificates, i.e. a key rollover, do not count);
an expired link is an error. The path is searched depth-first over every candidate, so
the order of the chain never decides (also with cross-signed intermediates); the search
stops after 200 nodes and checks each signature once, because self-issued "twins" that
sign each other would otherwise make it try every ordering (measured: 14 s with eight,
minutes with ten – and `/switch` checks every certificate in NPM); at each step the anchor is tried before the next intermediate, so a
cross-signed root does not lead away to an old root. Duplicates fall away, a root at the
end is not needed; a certificate that belongs to no step ("foreign") is an error, except
another certificate with the subject of an issuer (a cross-signed root, as Let's Encrypt
ships it) – a second certificate with the leaf's subject is foreign. A CA of the path
that has an extended key usage must have one for servers ("purpose", added 2026-12-22;
see "One for servers"). **Not checked:**
name constraints, certificate policies, revocation. A self-signed certificate listed in
`EXTRA_CA_FILE` itself is trusted as it is.
Whether the key fits a certificate already in NPM cannot be checked (NPM never hands
out keys): the TLS probe covers it.

**One for servers** (`certcheck.for_servers`, added 2026-12-22): the rule of OpenSSL's
purpose `sslserver`, which the receiver on SSH targets applies. An extended key usage,
if the certificate has one, must name `serverAuth` (or one of the two "server gated
crypto" uses of the 1990s; `anyExtendedKeyUsage` alone does not pass); a key usage, if
it has one, must allow `digitalSignature`, `keyEncipherment` or `keyAgreement`; a
Netscape certificate type, if it has one, must have the bit for SSL servers (read as
OpenSSL reads the bit string: a length in the long form counts, bits marked unused do
not). Measured against the receiver with 22 combinations, RSA and EC, and a test holds
the two against each other. OpenSSL applies the purpose to every certificate of the
path, so a CA with an extended key usage for clients only spoils a good server
certificate below it (measured by the second review: `openssl verify -purpose sslserver`
and the receiver refuse, the first version here let it pass). `verify_chain` now refuses
such a path with the state "purpose", for intermediates and for the anchor; a test
holds it against OpenSSL for seven usages in both places. A cross-sign that the upload
would keep in the chain it sends is held to the same rule and left out otherwise: the
receiver and every client that follows OpenSSL's rule refused the chain with it
(measured by the third review). The price, measured by the fourth: a client that trusts
only the cross-sign's issuer and does not look at a CA's extended key usage (Java's
PKIX check) took the chain with it and finds no path without it. Such a cross-sign is
a CA's mistake, and the hint says what was left out. Where several paths are
possible the search takes a good one also when OpenSSL, which does not go back, stops
at one for clients (measured, with a trust anchor that is itself for clients only); and
three encodings of the Netscape type that no CA writes are refused here and taken by
OpenSSL (bytes after the bit string, a constructed string, the long form of the tag).
Before, a certificate for clients only, with the right names and a good chain, passed
the upload and every check of the switch (measured against the stand-in
NPM: upload 303, preview green, six of six hosts switched), and clients would have
refused every host. The TLS probe does not catch it: it compares which certificate NPM
serves, not whether a client would take it. The same check runs in `upload.check`
(`not_server`; a CA as first certificate keeps its own message) and for the certificate
of a new proxy host (`hostcreate`: not offered, and refused on the POST; the certificate
itself only, its chain is the matter of upload and switch); it applies to
undo as well, like "expired". **Not checked:** browsers want more than OpenSSL in one
point – with a key usage they ask for `digitalSignature` (TLS 1.3, RFC 8446 section
4.4.2.2). A key with `keyAgreement` alone fails a TLS 1.2 handshake in OpenSSL too
(measured by the review of this change); with a browser nothing was measured. Public
CAs and the usual private ones set `digitalSignature`, so this was left as it is in
OpenSSL rather than refuse on a rule that was not measured.

**Hosts and order** (taken over from HomeKeep): all hosts on "from". A host is
selectable only if "to" covers every one of its names; a host with an nginx error is not
chosen by default. Order: probe host (the first enabled host by name whose names "to"
covers, without an nginx error, not carrying ProxyKeep's own name, with a name that is
not a wildcard) → other enabled hosts → disabled hosts → hosts carrying the name
ProxyKeep was opened under (the `Host` header) last; within each group by name. The probe
host is picked among the chosen hosts.

**Run** (`switch.Runner`): the POST takes the lock, reads NPM again, checks again, and
refuses if a chosen host is no longer on "from" or not covered ("reload the preview").
The run then goes on in a background thread with its own NPM client (30 s per read, 40 s per call).
Per host: heartbeat on the lock → row `pending` → read the host; if it is no longer on
"from" (changed since the preview) or no longer there, it is `skipped` and left alone, the
run goes on → heartbeat; a lost lock stops here, before anything is sent → PUT
with only `certificate_id` → clean (right id; for an enabled host `nginx_online` true) or
read the host back:
- back on "to" and nginx fine → `ok` (with a note if NPM had answered with an error);
- on "to" with `nginx_online` false → error, put back;
- still on "from" → error "NPM refused", nothing to put back;
- on a third certificate → error "changed elsewhere";
- not readable → error "state unknown", put back.
A disabled host only needs the right id (NPM runs no nginx test for it; measured on
2.17.1: it stays disabled, `nginx_online` stays true). After the probe host: wait 2 s,
TLS probe, must be the SHA-256 of "to"; a second try after 2 more seconds (measured on
2.17.1: the first try already sees the new certificate). If the probe host is skipped,
the probe moves to the next host that could have been the probe host (enabled, covered,
no nginx error, not ProxyKeep's own name). **At the first error** – and after *any*
unexpected exception once the PUT may have gone out (not before) – that host is put back once
(result in its row), the run ends as `error`; hosts switched before stay switched.
Messages are translation keys with parameters (error kind and HTTP status), never NPM
text. A form with more than 1000 fields never reaches the handler (Starlette's limit,
measured), which caps one switch at a bit under 1000 hosts.

**Undo** (only for switch runs that are not running): candidates are the rows `ok`,
`pending` and `error`; back goes only what is **now** on the run's "to" (live), others
are recorded as `skipped` (gone, moved to another certificate, already back, not
covered). Same order, same probe; checks of the old certificate without "valid longer".
The rows of the switch run become `reverted`.

**Lock and unfinished runs:** one row `run_lock`, taken by a conditional UPDATE (works
across containers on one MySQL), renewed before every host and between its steps (after
reading it, after the PUT, before the probe, before putting it back – at most two NPM
calls of 40 s each in between); free again after 180 s without a heartbeat. Lock
times come from the database clock on MySQL (`UTC_TIMESTAMP()`), so containers with
different clocks agree. A run whose lock was taken over finishes the host in progress
and stops; `finish` only ends a run that is still `running`, so the `aborted` the other
run gave it stays, with the message "lock lost". A run in `running` without a live lock shows as "not finished"; the
next run marks it `aborted`; it can be undone like any other. A `pending` row after that
means "sent, result unknown"; undo works from the live state anyway. If the background
thread cannot start, the run ends as `error` and the lock is freed at once.

**TLS probe** (`tlsprobe.py`): plain socket (no proxy variables), SNI = the probe host's
name, no CA check (pinned by fingerprint, so an own CA works too), 5 s per step
(connect, handshake); a name that cannot go out as SNI (IDNA) is a probe error. Target
`NPM_TLS_PROBE` (`host:port`), by default the host of `NPM_URL` on 443; `off` skips the
probe and says so in the preview and the run. The connection page shows the target and
how many CAs are trusted.

**Live test** (CI `npm-live`, `tests_live/test_switch_live.py`): NPM's port 443 is
published; through the web interface as the non-admin user: preview with the CI CA as
`EXTRA_CA_FILE`, switch of an enabled and a disabled host, TLS probe, all other host
fields unchanged, undo, NPM serves the old certificate again; the run pages must not say
"without TLS probe". The image smoke test checks that the image has the system CAs
(> 100).

## Stage 2b: upload and clean-up (built 2026-12-03)

| Where | Does |
|---|---|
| `/certificates` | Upload form (folded away until used); "Delete" on each certificate that may go |
| `POST /certificates/upload` | Check, create, upload, read back; then 303 to `/switch?from=<main>&to=<new>&upload=<log id>` (to `/certificates?action=<id>` without a main certificate) |
| `POST /certificates/{id}/delete` | Check the live state again, delete in NPM, log |
| `/runs` | Below the runs: every upload and deletion (`cert_action`) |

**Modules:** `upload.py` (checks, upload, clean-up rules), `certactions.py` (log),
`secret.py` (the key's wrapper). `NpmClient` got `create_certificate()`,
`upload_certificate()`, `certificate()` and `delete_certificate()`; the provider layer
got `request_done()` for answers that are never decoded.

**The form and the key** (decided 2026-12-03, taken over from HomeKeep): three text fields
plus a name, "choose a file" fills them in the browser (`proxykeep.js`; the file inputs
have no name, so a file is never sent, and are cleared after reading; a file with key and
certificates is split up; DER and files over 64 KB are refused in the browser). The
upload route reads the body itself instead of through `Form()`: only
`application/x-www-form-urlencoded` (415 otherwise – Starlette may write multipart file
parts to a temporary file; tested that `Request.form()` is never called), at most 512 KiB
(413, by `Content-Length` and counted while reading), each of the five fields at most
once, parsed in memory. The key goes into a `Secret` at once (`repr` "<redacted>",
cannot be pickled) and from there only into the multipart part to NPM. Python cannot
overwrite a string, so it lives in the process memory until the request ends – never in
the database, a log, a file or an answer. After a failed check the page comes back with
name, certificate and chain (certificate blocks only: a key pasted into the wrong field
is dropped; a name holding PEM text is refused and not echoed), never the key. Answers
are `no-store` (all pages are). Tested: the key appears in no answer, no log record
(also when an exception carries it), no database row and not in the SQLite file.

**Checks before NPM sees anything** (`upload.check`): each field at most 64 KB; name at
most 100 characters (control characters become spaces; empty = first name of the
certificate without `*.` plus its start date, `example.org_2026-12-01`; control and
format characters such as bidi overrides become spaces); no private key or PEM text in
the name, certificate or chain field; the first certificate in the certificate field is the
server certificate (`CA:TRUE` there is an error), every further one there or in the chain
field counts as chain; exactly one private key, without a password (`cryptography` raises
`TypeError` for an encrypted PKCS#8 or traditional key), readable, RSA from 2048 to
8192 bits or EC P-256/P-384 (decided 2026-12-03; NPM itself accepts Ed25519 – measured –
but browsers do not accept Ed25519 server certificates), with the certificate's public
key. The key block is found in linear time and may be at most 8 KiB (loading checks the
key: RSA-8192 took 3.5 s; a regular expression from BEGIN to END was quadratic on
crafted input); valid now; one for servers (`certcheck.for_servers`, see stage 2a); the
chain as before a switch (`certcheck.verify_chain`). **No fixed names required**
(decided 2026-12-03, unlike HomeKeep's `*.<domain>` and `<domain>`): ProxyKeep handles
several domains, and the preview shows which hosts the certificate covers.

What goes to NPM: the server certificate and the chain in the order of the path found,
then cross-signs the path did not use – only if they are valid, carry the key of a CA
on the path or of the anchor and have no extended key usage that excludes servers
(added 2026-12-22); any other certificate with a CA's name is left out with a hint. Self-signed roots are left out (the clients' trust store holds them). Without any
chain the `intermediate_certificate` part is left out (NPM accepts that, measured).

**Hints that do not stop the upload** (decided 2026-12-03): not valid longer than the
main certificate (the switch still asks for "longer"), the same certificate (SHA-256) is
already in NPM, chain reordered, root left out, an odd certificate left out, covers none
of the proxy hosts' names.
They are stored with the log row and shown in the preview.

**Upload** (`upload.run`): log row `running` (name, SHA-256, expiry, hints) → `POST
certificates` `{provider: "other", nice_name}` → id into the log → `POST …/upload`
multipart from memory, parts `certificate.pem`, `certificate_key.pem`,
`intermediate_certificate.pem` (`application/x-pem-file`; NPM takes only parts with a
file name). NPM's answer echoes the uploaded fields – the key included (source of
2.17.1) – so only its status is looked at (`request_done`, never decoded; tested). →
`GET …/{id}`: the certificate and the chain must be the ones sent. If any step after
creating fails, an unexpected exception or a failure to log the id included, the entry
is deleted again (a 404 counts as gone); if that fails too, the message names it ("delete
#N in NPM by hand"). After a failure past the upload itself the message adds that NPM's
delete leaves the files with the key in `/data/custom_ssl/npm-<id>/`. If the answer to
the create was lost (timeout, not JSON), the certificates are listed once and an entry
that is new since the page was read, carries our name and is still empty is deleted.
If writing the log fails at the end, the browser still gets the result (the row stays
`running` and names the entry). Log times come from the database clock on MySQL. A row
left in `running` longer than five minutes (sign-in, create, upload, read-back, delete,
each at most 40 s, seven calls with a second sign-in) is "not finished" on `/runs` and the overview, with the NPM id to look
at. The preview shows the upload message only for a successful upload. Uploads run one
at a time per process (a double click must not let the clean-up of a lost entry take the
other upload's entry of the same name); they do not take the switch lock – an upload
changes no host.

**Clean-up** (taken over from HomeKeep): a certificate may be deleted if it is an own
one (`provider: other` – NPM would revoke a Let's Encrypt one), readable, expired
according to the certificate itself, used by no visible proxy host and not the main
certificate. Valid ones stay until they expire: they are the way back for an undo. The
POST checks the live state again; hosts we cannot see (redirection, 404, streams) NPM
checks itself and refuses with 400, shown as "still in use, maybe by …". NPM only marks
the entry deleted: the page says that `/data/custom_ssl/npm-<id>/` with the key stays on
the NPM host. No lock: a switch or undo never takes an expired certificate as target, and
NPM refuses while a host still uses it.

**Live test** (CI `npm-live`, `tests_live/test_upload_live.py`): measures the certificate
API as the non-admin user (measured on 2.17.1: the upload answer holds `certificate`,
`certificate_key` and – if sent – `intermediate_certificate`; read-back and list hold no
key; `domain_names` becomes the CN; without chain part 200; parts without file names,
a wrong key and an expired certificate 400; RSA 2048/4096, EC P-256 as SEC1, P-384 and
Ed25519 accepted; the non-admin may delete unused entries; a key with a password is not
sent, it crashes NPM's backend, see "Known traps"), then through the web interface: a
`fullchain.pem` with root in one field (own CA added to `EXTRA_CA_FILE`) → preview →
switch of an enabled and a disabled host → TLS probe → undo; then deletes the two
certificates `setup_npm.py` gave two minutes of validity once they expired – one goes,
NPM refuses the other because a redirection host the user cannot see uses it.

## Stage 3: create a proxy host with its DNS rewrite (drafted 2026-12-08, built)

_Built: the AdGuard writes, creating a host with its rewrites (`/hosts/new`), the buttons
in the comparison and undo from the log. Facts marked "source" come from reading NPM
2.17.1 and are not measured yet; "measured" ones ran against a real NPM 2.17.1 and AdGuard
Home v1.0.2 in CI (`npm-live`)._

| Where | Does |
|---|---|
| `/hosts/new` | Form: names, forward scheme/host/port, certificate, options, access list, one box "also create the DNS rewrites"; `?name=` fills in a name (link from an orphan rewrite); link "New proxy host" on `/hosts` |
| `POST /hosts/new` | Check, create the host, read it back, then the rewrites, log; 303 to `/hosts?change=<id>`, which shows the result per name |
| `/dns` | One button per row where the finding has a clear repair (table below); each leads to a confirmation page |
| `/dns/rewrite` (GET/POST) | Confirmation page: the rewrite before → after and the finding now → afterwards; the form carries a fingerprint of what the page showed; the POST plans again on the live list and refuses if it differs |
| `/changes/{id}/undo` (GET/POST) | Undo of a logged change, with a confirmation page (for a created host: its rewrites as boxes, ticked) |
| `/runs` | Below runs and certificate actions: every host and rewrite change (`change_action`) |

**Modules:** `hostcreate.py` (checks, create, read back, roll back),
`dnsedit.py` (rewrite changes with checks before and after; so far the rewrite of a new
host), `changes.py` (log, migration 0004).
`NpmClient` gets `create_proxy_host()`, `delete_proxy_host()` and `access_lists()`; the
AdGuard provider gets `add()`, `delete()` and `update()`, which `DnsProvider` already names.

**The form.** One to 100 names (NPM's limit), one per line, stored in lower case: ASCII
host names whose last label is not a number (no `192.0.2.1` as a name), no wildcards in
this stage (decided 2026-12-08; a wildcard host would want a wildcard rewrite,
which ProxyKeep never writes), no duplicates, none already used by a proxy host ProxyKeep
can see. NPM checks every host type itself, also those the user cannot see (source:
`isHostnameTaken`), and refuses with 400 "… is already in use", shown as "name already in
use, maybe by a host you cannot see". A name outside `DOMAINS` (when set) is a hint, not
an error. Forward host: an IPv4 address or a host name (one label is fine – a container name –,
underscores too; every label holds a letter or digit; nothing that only looks like an
address, such as `192.0.2.256` or `1.2.3`; no brackets, no IPv6 in this stage), no path
(NPM would accept one; locations are out of scope); port 1–65535 in ASCII digits; scheme
`http` or `https`. Certificate: only
certificates that cover every name and are valid now (Let's Encrypt certificates, whose
PEM NPM does not hand out, by NPM's domain list and expiry, marked "NPM"); default the
main certificate if it covers all names, else none with a hint. Options with defaults
(decided 2026-12-08): force SSL, HTTP/2 and HSTS on when a certificate is chosen (NPM
clears them without one), block common exploits and websockets always on; HSTS for
subdomains and caching off. HSTS stays a box to untick: it holds for every port of the
name, so a name that also serves plain HTTP on another port must not have it. Access list
only if the user may read access lists (`GET /api/nginx/access-lists`), default none.
**Never sent:** `advanced_config` and `locations` – NPM refuses a non-empty advanced
config from non-admins on create (source: `assertAdvancedConfigAllowed`).

**Create** (`hostcreate.run`, one at a time per process): log row `running` → list the
hosts **under the lock, right before the POST** (a name that appeared since the form – a
second click, NPM's own interface – stops here, nothing is sent; these ids are "known") →
`POST /api/nginx/proxy-hosts` with an explicit field list → NPM saves the row first and
then tests nginx; a failed test leaves the host saved with `nginx_online` false (source:
`internalNginx.configure`). So the host is read back (`GET …/{id}`, one more try after a
second): our names, forward, certificate, options; an enabled host needs `nginx_online`
true. Otherwise the host is deleted again (message names it if that fails: "delete #N in
NPM by hand").

**No usable answer** – a timeout, not JSON, a dropped connection (httpx reports that as
"unreachable", like a refused connection) or a 5xx (NPM's nginx test or audit log can fail
with 500 after the row is saved; source): the hosts are listed once and the one host with
exactly our names that is not "known" is taken as ours. The POST is never sent a second
time. A host found this way may not be ours (someone may have created it in the very same
moment) or may still be in NPM's nginx test (`nginx_online` not set yet; it is read again
for up to 10 s): if it is not as sent or does not run, it is **reported, never deleted**
(found 2026-12-09 by the review: deleting it could remove somebody else's host, or leave
NPM writing the config of a host it has marked deleted). Without such a host the message
says to look in NPM. A 4xx means NPM refused; a 400 says "maybe a name is used by a host
you cannot see". Creating a host takes no switch lock: a switch reads its hosts under the
lock and does not see later ones, which is harmless.

**Rewrites after the host.** Only after the host stands, for each name when the box is
ticked (one box for all names: the names are only known once the form is sent, and the
decision per name below needs no person), under the DNS write lock (one per process):
read the rewrites; an enabled exact entry
`name → REWRITE_TARGET` already there → "already there"; an exact entry with another
answer → left alone, hint (the comparison offers the repair); else add
`name → REWRITE_TARGET` and read the list again, which must hold exactly one such entry.
No own entry, but the name already reaches NPM (a wildcard entry, decided by the same
rules as the comparison) → "covered", nothing written. A failed rewrite does not roll the
host back – the host is fine, the comparison shows the name as missing, with its button.
The box is ticked by default and only shown when a DNS provider and `REWRITE_TARGET` are
configured. Rewrites always answer with the
rewrite target's **host name**, never an IP, and only for exact names.

**Buttons in the comparison:**

| Finding | Button | Change |
|---|---|---|
| `missing`, `no_rewrite` | create rewrite | add `name → REWRITE_TARGET` |
| `public` | create internal rewrite (secondary; the page explains what changes inside: no detour through the router, NPM sees the device's own address) | add `name → REWRITE_TARGET` |
| `ip_direct` | point at the rewrite target | update the answer to `REWRITE_TARGET` |
| `disabled` | switch on | update `enabled` to true |
| `orphan` (rewrite without host, chain ends at NPM) | delete rewrite; link "create proxy host" | delete the entry |
| `bypass`, `own`, `external`, `upstream`, `loop`, `wildcard`, `target`, `unknown_npm` | none | intentional or needs a person |

One entry per click, no bulk changes in this stage. The buttons are links to the
confirmation page; the POST plans again from scratch (`dnsedit.plan`) on the live list
and the comparison's findings, so a hand-made form cannot change anything else. A
disabled second entry next to a working one gets no "switch on" (the finding is `ok`).
A rewrite to an IP is pointed at the target only when it is an exact entry, never a
wildcard (that would change other names too); of several address entries for one name,
the one naming NPM's address is replaced. A domain with `*` gets no button and is refused
(ProxyKeep never writes or changes a wildcard entry; found by the review: an NPM host named
`*.x` showed "create rewrite"). Equal entries are counted as AdGuard compares them – same
domain, answer in the same spelling – so the warning "N entries go together" and the
read-back agree with what AdGuard does; "switch on" and an undo keep the answer's spelling.
The finding on the confirmation page uses the resolver's cache (never waits), so `public`
shows where the DNS page has resolved the name.

**AdGuard's rewrite API** (source, v1.0.2; to be measured):
- `POST /control/rewrite/add` `{domain, answer, enabled}` appends **without checking for
  duplicates** → ProxyKeep checks first, serialises its writes and reads back.
- `POST /control/rewrite/delete` `{domain, answer}` removes **every** entry with that
  domain and answer, compared with the stored spelling (the request is not normalised),
  and answers 200 also when nothing matched → the provider keeps the raw `domain` and
  `answer` from the list for writes (today `list()` lowers them), the confirmation page
  says when duplicates go together, and the list is read again.
- `PUT /control/rewrite/update` `{target, update}` finds the target the same way, 400
  "target rule not found" otherwise.
- Entries have no id and no version, so a change by someone else between our read and our
  write cannot be excluded; the reads before and after narrow it and show it.

**Undo and log.** Migration 0004: table `change_action` (kind `host_create`,
`rewrite_add`, `rewrite_update`, `rewrite_delete`; subject; before and after as JSON; NPM
id; status; message; times from the database clock on MySQL). A rewrite change can be
undone from its log row (add → delete, delete → add back in the spelling it had, update →
back), each again with a confirmation page and the live state checked: the entry must
still be as ProxyKeep left it (an added one still there, a deleted one not back, an
updated one still in its new form). The log row then names the row that undid it
(`undone_by`); the undo row names what it undoes (`undo_of`); an undone row cannot be
undone again. A created host can be deleted from its log
row (decided 2026-12-08) only while it still carries exactly the names, forward and
certificate ProxyKeep gave it, with a confirmation page (NPM soft-deletes the row and
removes its nginx config, source; measured in CI: the host is gone from the list and a GET
answers 404, which is how the delete is confirmed). Its rewrites are offered for deletion
on the same page (each checked like an undo of its own, with its own fingerprint); the
result names the rewrites deleted and those left in place. If NPM's answer to the delete
is lost, the GET decides. A host found after a lost answer is never deleted from here.
Every undo form carries the fingerprint of what its page showed; a form without it is
refused.

**Live tests** (`npm-live`, NPM 2.17.1 and AdGuard Home v1.0.2 as service containers;
AdGuard's set-up wizard is finished through its API by `tests_live/setup_adguard.py`):
`test_adguard_live.py` measures add, duplicate add, delete with duplicates and stored
spelling, update and the 400 of update (see "Known traps"). `test_create_live.py` creates a
host through the web interface as the non-admin user on the main certificate with every
default option: NPM stores it as sent, `nginx_online` true, nginx serves the certificate
for the new name, the rewrite is in AdGuard; a name of the redirection host the user cannot
see is refused with 400. The roll-back after a failed nginx test cannot be provoked without
advanced config and is covered by the unit tests only.

## Stage 3b: more targets over SSH (decided 2026-12-10, built)

_Built: `proxykeep/sshpush.py` (connection and contract), `sshtargets.py` (targets),
`sshdeliver.py` (background push and its log, tables `ssh_push`/`ssh_push_target`,
migration 0006)._ Some services outside NPM need the same
certificate (for example a service that must stay reachable while NPM restarts). After an
upload ProxyKeep can push the chain and the key to targets registered for this, over SSH.

- **When:** at upload time, and from a form of its own. ProxyKeep never holds the private
  key longer than one push job; a switch runs without it, and reading keys back from NPM
  is not wanted. With stage 4 the push follows the issuance directly.
- **A background job, not the upload request** (decided 2026-12-10): NPM's 40 s plus up to
  75 s per target would keep the browser waiting for minutes, and a proxy or browser that
  gives up leaves the result unknown. The upload answers once NPM has the certificate; the
  push to the ticked targets runs in the background like a switch, one target after
  another, and shows its result per target with the upload's log row. The key lives only
  in that job's memory and is released when it ends. A stop in between loses it: once
  the push is older than any push of its size can take (per target 75 s + 10 s + 5 s, plus
  a minute), it is closed at the next start or when its log is read – targets not started
  show "not delivered", one in flight "interrupted" (result unknown, it may have been
  installed); both need the form below. Closing by age and not at every start keeps a
  second container on the same database from closing a push still running there; a push
  whose job runs in the same process is never closed that way (a clock step or a paused
  container must not end it on the page while it still sends). Each
  push is a job of its own (pushes are rare); a push to many targets holds the key for as
  long as it runs.
- **Pushing without NPM** (decided 2026-12-10): a form "push to SSH targets" takes chain
  and key again and runs the same checks as the upload (key fits, chain consistent, the
  limits below), but creates nothing in NPM – uploading again would leave a second, equal
  certificate there. It is the way after a yellow result, after a restart, and for a
  target added later; a target's page links to it.
- **Ticks** (decided 2026-12-10): every target has a switch "ticked at upload", on for a
  new target, so the upload form starts with the usual targets ticked. With one wildcard
  certificate nearly every target needs every upload, and a forgotten tick shows only when
  the target's certificate expires; the ticks stay, for a test certificate.
- **Target:** name, address, port, user, pinned host key, the "ticked at upload" switch,
  and the last confirmed answer (`<not-after>`, `<sha256>`, time). The host key is pinned
  when the target is added: ProxyKeep connects once, shows the fingerprint (SHA-256) and
  stores it only after it is confirmed (or it is pasted in). Later a different host key is
  an error, never a prompt. Targets live in the database (no secrets in them). The target
  list shows a target whose last confirmed certificate is older than NPM's main
  certificate. Address, port and host key stay fixed; for a new one the target is removed
  and added again, so a changed key is always noticed. A removed target keeps its row
  (`removed_at`), so the database user still needs no `DELETE`; names are unique among
  targets not removed (NFC, case folded, compared in Python under a lock, so SQLite and
  MySQL agree; the limit of 50 is checked under the same lock). The scan of a new target
  runs in the request (resolving and connecting, about 10 s at most); the confirmation is
  bound to address, port and key by an HMAC of the form key. Hosts: names, addresses, and
  a zone only for link-local IPv6 (`fe80::1%eth0`).
- **Client key:** one key for all targets, Ed25519 without passphrase, from `SSH_KEY_FILE`
  (readable for UID 10001, read on use and only if it is a regular file); the public key and
  the `authorized_keys` line are shown on the page "SSH targets", the fingerprint on the
  connection page and in `proxykeep check`.
- **Limits checked before sending** (decided 2026-12-10): at most 64 KiB, 9 PEM blocks and
  8 certificates; RSA from 2048 to 4096 bits or EC on P-256/P-384. A pair outside them is
  not sent, so the key does not leave ProxyKeep for a certain refusal. Whether the names
  fit the target and whether it is newer than the installed one is the receiver's check:
  only the receiver knows its name and its current certificate.
- **Deadlines** (decided 2026-12-10): connecting 5 s, the whole push 75 s per target. A
  receiver may take 30 s to get the input and another 30 s to check and write (for
  example while another delivery holds its lock); a shorter deadline would cut it off
  while writing. Cutting off is not harmful for a receiver that writes temporary files and
  renames them, but the result is unknown then (yellow); pushing again is cheap, as the
  same pair is answered with `unchanged`.

**Contract with the receiver** (general, so that other receivers can implement it):

- The receiver runs a forced command (`restrict`, `from=` the address ProxyKeep connects
  from – behind Docker's NAT that is the Docker host). ProxyKeep asks for the command
  `false`: sshd runs the forced command instead; on a target without one, `false` reads
  nothing and ends with exit 1 and no line, which is red ("answer not understood"), so the
  key never reaches a shell (measured with OpenSSH: nothing written, writing to stdin
  ends with a broken pipe).
- ProxyKeep writes to stdin: PEM, first the chain with the leaf first, then exactly one
  unencrypted private key, within the limits above, then EOF.
- The receiver checks (form, key fits, chain consistent, valid now, names fit, not
  shorter-lived than the installed one), writes atomically and reloads.
- Answer: exactly one line on stdout, and the exit code. ProxyKeep shows the line (cut to
  200 characters, control characters removed), keeps `<not-after>` and `<sha256>` of an
  `ok`/`unchanged`, and never stores the key. The `<sha256>` must be the one of the leaf
  that was sent; an `ok`/`unchanged` for another certificate is red ("mismatch") and not
  kept.

| Exit | Line | ProxyKeep shows |
|---|---|---|
| 0 | `ok <not-after> <sha256>` | green: installed |
| 0 | `unchanged <not-after> <sha256>` | green: already there |
| 1 | `refused: <reason>` | red: a person must look (the line says why) |
| 2 | `error: <reason>` | red: problem on the receiver's side |
| 1 | `refused: no complete input within 30 s` | yellow: push again later |
| 2 | `error: installing did not finish within 30 s ...` | yellow: push again later |
| other | – (e.g. 255 from ssh) | yellow: transport, push again later |
| – | ProxyKeep's own deadline, lost connection | yellow: result unknown, push again |

`<not-after>` is `YYYY-MM-DDTHH:MM:SSZ` (UTC), `<sha256>` the lowercase hex SHA-256 of the
leaf certificate in DER. An exit 0 with a line of another form is red ("answer not
understood"). There is no automatic retry (as for NPM calls), also because the key is gone
once the job ends.

- **Library:** asyncssh (pure Python; needs only `cryptography` and `typing_extensions`,
  both already in the image). Only public-key authentication, no agent, no
  `~/.ssh/config` (asyncssh reads it unless told not to), no `known_hosts` file, no
  forwarding; host key checked against the pinned key only, offered with that key's
  algorithms only (RSA never with SHA-1), so a target pinned to RSA works although the
  server prefers Ed25519, and the other way round (measured). A target that no longer has
  a key of the pinned type is red like a changed key (asyncssh: key exchange failed). No
  X.509 trust files: without `x509_trusted_certs=None` asyncssh reads
  `~/.ssh/ca-bundle.crt` (HOME is `/data` in the image) and, with pyOpenSSL, accepted a
  host certificate of such a CA instead of the pinned key (measured in the review; the
  pinned algorithms stop it as well). Host keys: Ed25519, ECDSA, RSA from 2048 bits.
  Scanning offers Ed25519 first: without a list asyncssh takes RSA when a server has both
  (measured).
- **Connecting** tries every address of the name (IPv4 first, at most 4), 5 s each and
  10 s for all together, so at least 65 s of the 75 s stay for the receiver. After a
  connection lost during the key exchange a scan decides: the pinned key's type first (the
  pinned key there: a passing drop, yellow), then any type and the pinned type once more
  (still none of the pinned type: red). A target that drops three times within seconds can
  still show red once; nothing is sent then, and the next push corrects it.
- **Name resolution** runs in a thread of its own within the 5 s: asyncssh resolves
  outside its connect deadline, and `asyncio.run` waits for that lookup at the end
  (measured in the review: a resolver hanging 12 s held a push 12 s).
- **The `false` guard** relies on the target's login shell running the command it is
  given; a target whose shell ignores it and reads stdin (some appliance CLIs) must have
  the forced command.
- **Measured 2026-12-10** against OpenSSH with a receiver of this contract as forced command
  (`restrict`, `from=`, `PermitRootLogin forced-commands-only`): new pair `ok`, same pair
  `unchanged`, a shorter-lived pair and a pair for other names `refused` (red), a longer-lived
  one `ok` again; files written 444/400.
- **Tests:** an asyncssh server in the test suite as receiver (each line of the table,
  wrong host key, deadline, oversized or missing answer); the key must not appear in any
  log, row or answer.

## Stage 3c: easier SSH targets (decided 2026-12-15)

_Decided with the maintainer on 2026-12-15. Built: part a) in
`proxykeep/sshsetup.py` (migration 0007), part b) in `proxykeep/target/proxykeep-receive`._ With stage
3b a second target means writing the `authorized_keys` line by hand and having a receiver
on the target; only the first target brings its own receiver. Stage 3c makes both easy. No
particular next target is planned yet (most services sit behind NPM), so the receiver is
general.

**a) A setup block per target.**

- New setting `SSH_SOURCE` (optional): the address ProxyKeep connects from, as the target
  sees it. Behind Docker's NAT that is the Docker host, which ProxyKeep cannot find out by
  itself. It is used only for `from=` in the block; without it the block has a placeholder
  and says so.
- New column `ssh_target.receiver` (optional, migration 0007, an `ALTER` only): the
  receiving command the target runs as forced command. It is used only to write the block,
  never sent; editable. Printable ASCII without `"` and `\` (the one ends the option, the
  other escapes its end), no line break; at most 255 characters. Targets added before have
  none: their page asks for it instead of showing a block.
- The target page shows one block to paste on the target as root, without questions: print
  the fingerprints of the host keys (`ssh-keygen -lf` for each `/etc/ssh/ssh_host_*_key.pub`)
  to compare when the target is added; create `~/.ssh` (700); remove and print ProxyKeep's
  earlier lines, so running it again replaces the line instead of adding a second; append
  `from="<SSH_SOURCE>",restrict,command="<receiver>" <public key>`; the file ends up 600;
  print the line count. Earlier lines are those with the same key, or a key whose **whole**
  comment is `proxykeep` (a key with "admin key for proxykeep" stays; found in review).
- It stops before its first change, and says so, when the address is not entered, when it
  does not run as root, and when a receiving command given by its path is not there: a
  working line must not be replaced by one that cannot run.
- The target form gets the receiver field, prefilled with the generic receiver's command.
- How it is built: the steps stand in a quoted here-document for a shell of their own, so
  the pasting shell expands nothing (also no `!`, measured with bash 5.2, zsh 5.9, dash
  and busybox ash) and an error ends that shell, not the session. For another user than
  root that shell runs as this user (`su -s /bin/sh <user>`): root never writes into a
  folder the user controls. The new file is written beside the old one, read back and
  renamed over it (busybox awk ends with 0 after a failed write; a disk that was full for
  a moment could have cost keys). A NUL byte in the old file is lost or splits its line. A
  symbolic link is followed, not replaced: on a Proxmox VE node root's `authorized_keys`
  links into the cluster file system, so the line then counts for every node (from its
  documentation, not measured).
- It writes sshd's default file; a target with another `AuthorizedKeysFile` needs the line
  (shown on the page "SSH targets") entered by hand.
- The page that asks to confirm a scanned host key shows the block too: that is where its
  fingerprints are compared.
- `SSH_SOURCE` takes addresses and networks, comma-separated, no names (sshd compares
  names only with `UseDNS yes`).

**b) A generic receiver `proxykeep-receive`.**

- One file in the repository (`proxykeep/target/proxykeep-receive`), Python 3.9+ standard library
  only. It runs on the target, not in the image. Installed from the release tag with
  `curl`; the target page shows the block, with the file's SHA-256 for that version
  (`RECEIVER_SHA256`, compared by a test). A build between two releases shows the tag of the
  last version: the download or the checksum stops it there.
- **No `openssl` command line** (the draft had it): Python's `ssl` module does the X.509
  part. For each certificate and the next one the script makes a TLS connection in memory,
  with the pair as server and a client that trusts only the next certificate: OpenSSL then
  checks the signatures, that the issuer is a CA, that the key fits and that the
  certificate is one for servers, as a real client would. No text output to parse, no key
  handed to another process: OpenSSL reads the pair from two pipes (`/proc/self/fd/N`),
  never from a disk. A few lines of DER reading give dates, key type and the names of
  issuer and subject: OpenSSL takes what it needs in any order, so the script itself
  refuses a certificate that is there twice or whose name is not the issuer of the one
  before (found in review). Cipher string and security level (2) are set, so the policy of
  the target neither refuses nor allows more. Names compare as in OpenSSL (case, blanks,
  usual string types), except `UniversalString` against another type, which is refused. A
  certificate **without any chain** proves only that the key fits and that it is one for
  servers; ProxyKeep checks the trust before. Measured with OpenSSL 1.1.1 and 3.x, Python
  3.9 to 3.13.
- Settings in `/etc/proxykeep-receive.conf` (INI, written by `--init`, checked by
  `--check`; refused if others may write it, as it names a command): where to write
  certificate and key (`fullchain`, `key`; optionally `cert` and `chain` separately),
  `owner`, `group` and modes (key 600, certificate 644 by default; without owner and group
  those of the file replaced), `names` the certificate must cover (empty: only valid now),
  `reload` (a command, run without a shell, at most 30 s).
- The contract is the one of stage 3b: the same limits, input complete within 30 s;
  checks, waiting for another delivery (`flock` on every folder written to) and writing
  within another 30 s; the same answer lines and exit codes. With a reload of up to 30 s
  the worst case (90 s) is longer than ProxyKeep waits (75 s): the result is yellow then,
  and pushing again is green once the reload is through. ProxyKeep sends at once, so in
  practice it takes a second plus the reload.
- `unchanged` when every configured file holds the same certificates or key already, with
  the owner and mode wanted; so a changed setting is applied by pushing again. Nothing is
  written then and nothing reloaded – unless a reload is still due: a marker beside
  `fullchain` is set before the files are replaced and removed after a successful reload.
  Without it, pushing again after a failed reload would show green while the service still
  serves the old certificate.
- Not shorter-lived than the installed one, except that a self-signed certificate there
  (the placeholder of a package, often valid for ten years) does not count; `--force` by
  hand skips the rule.
- Writing: each folder is opened once and used through that handle; temporary files with
  fixed names in the same folder (only one delivery runs at a time, so a left-over is
  replaced), `fsync`, then rename: key, `cert`, `chain`, `fullchain`. If one of them
  cannot be replaced, those before it are put back. Only when all are in place the files
  replaced become `*.prev`, all or none, so they belong together; a change of owner or
  mode alone keeps the previous version. The deadline is switched off before the first
  rename, by a flag as well: a signal just before `alarm(0)` may run its handler after it
  (found in review, under load with Python 3.9 and 3.11). A machine that dies between two
  renames leaves the new key beside the old certificate until the next delivery. A link in
  place of a file is refused: the settings name the real file.
- Tests in this repository: the receiver run as a program (stdin, settings in a temporary
  folder), also with Python 3.9 in the CI, and end to end with ProxyKeep's push through a
  real sshd.

**Decided 2026-12-15:**

1. `SSH_SOURCE` is an environment setting like the rest of the configuration.
2. A failed `reload` keeps the new files and answers `error: reload failed …` (red): the
   certificate is valid, the service serves the old one until the reload is fixed.
3. The replaced files are kept once as `*.prev`; no history beyond that.
4. Python 3.9 is the oldest version on a target (Debian 11).

## Stage 3d: agent targets (decided 2027-01-01)

_Decided with the maintainer on 2027-01-01, for 0.5.0. Three parts, a pull request each: a) ProxyKeep's side
(`proxykeep/agents/`, migration 0010), built; b) the agent for the target (`proxykeep/target/`), built; c) pages, upload and
roll-out, built._

An SSH target needs a client key as a secret file, `SSH_SOURCE`, an SSH server on the target, a host
key compared by hand and one or two pasted blocks. With an agent the target asks ProxyKeep instead:
a short form, and one line pasted on the target as root. SSH targets stay as they are.

**What happens.** The agent, started every five minutes by a timer, asks over HTTPS whether something
waits. If so it gets chain and key, hands them to the receiving command on its machine – the contract
of stage 3b, so the same receivers serve both ways – and reports the command's line and exit code,
which ProxyKeep reads as it reads them over SSH.

**A port of its own** (`AGENT_PORT`, default 8439, 0 = off; `agents/server.py`), HTTPS with a
self-signed certificate ProxyKeep makes itself and keeps under `/data/agents/`. The set-up line
carries its fingerprint, and the agent talks to nobody else. So it needs no certificate of a CA and no
HTTPS on the web interface. It knows four requests (`/agent`, the script of
the set-up line; `/v1/pair`, `/v1/fetch`, `/v1/report`), no pages and no sign-in. It is open only while there are agent targets. If the port is taken, ProxyKeep runs without it and says so.

**Pairing** (`agents/targets.py`). The line has a one-time code (128 random bits, valid for an hour).
The agent makes a token (256 random bits), saves it, and sends both; the code binds the token to
the target. ProxyKeep keeps SHA-256 digests of both, never the values. Asking again after a lost answer, and
pasting the line again to update the agent, keep the keys; a machine with another token gets new ones, and what
waited is closed ("reconnected").

**Parcels** (`agents/vault.py`). A pull needs the key to wait until the target asks, perhaps over a
restart. Pairing makes an X25519 key pair per target. Its public half encrypts a parcel (HPKE,
RFC 9180, from `cryptography`) bound to target, delivery and certificate; the private half is stored
only encrypted with a key derived from the token. ProxyKeep can open a parcel only while the target's
request with the token is there.

**The set-up line** (`agents/setup.py`):

    PROXYKEEP_CODE=<id>.<code> sh -c "$(curl -fsSk --pinnedpubkey 'sha256//<key>' https://<host>:8439/agent)"

curl takes the script only from the server whose key is in the line. The script is the same for
everybody and holds both programs, ProxyKeep's address (the one the line used) and certificate
checksum, no secret. It sits in a function that its last line calls, so nothing of a script cut off on
its way runs. The code is no part of the address and so in no log, and no argument of a command: every
user of the target could read it in the process list, pair first and get the key (found in review). With
`sudo` in front of the line it would be one again, so the line belongs in a root shell; the page says so. What the target shall do with a
certificate (`agent_target.setup`) comes with the answer to the code: a command, or settings for the
receiver. So a command must hold no secret. Pasted again, the line updates the program and takes over the form's settings; the settings file before
stays as `receive.conf.prev`. Without settings in ProxyKeep those on the target stay.

**On the target** (`target/proxykeep-agent`, Python 3.9+ standard library only, root):

- `/usr/local/sbin/proxykeep-agent` and the receiver of stage 3c beside it in
  `/usr/local/lib/proxykeep-agent/`, apart from one installed for SSH and its settings.
- A folder per target in `/etc/proxykeep-agent/` (`<id>-<start of the checksum>`): several services on one
  machine, or several ProxyKeeps, do not get in each other's way.
- Pairing comes first, so a wrong code leaves the machine as it was. The token is saved before it is sent.
- A systemd timer every five minutes with up to a minute of random delay; without systemd a file in
  `/etc/cron.d`, else root's crontab (one that cannot be read is never written over), else a hint.
- One run at a time (a lock). The command runs without the key touching a disk: stdin is a pipe, core
  dumps are off. It has 120 s, then it is stopped with its children, and that is reported. Only the first line
  of its output goes on. What a reload leaves running stays (`KillMode=process`).
- A result that cannot be reported costs nothing: the delivery comes again and the receiver says
  `unchanged`.
- `run`, `status`, `remove`, `uninstall` by hand. Installed certificates always stay.
- `VERSION` is a number of its own, so a target counts as outdated only if its programs differ; a test
  holds the checksum for it.

| Who | gets |
|---|---|
| listens on the network | nothing (TLS) |
| poses as ProxyKeep | nothing: wrong fingerprint, the agent sends nothing |
| has a copy of `/data` and the database | no key: parcels do not open |
| has that copy **and** sits between ProxyKeep and a target | can pose as ProxyKeep and gets the token, hence the certificate of that target. The identity's key lies in `/data` like a TLS key file; encrypting it with a secret would bring back the set-up step this stage removes |
| takes over ProxyKeep | the keys of the next certificates, as today; and the settings of targets whose line is pasted from then on. Command and reload come from the form, and the program itself from ProxyKeep, so at that moment it decides what runs there as root, as with the setup block of an SSH target. No delivery carries a command or changes one |
| takes over a target | that target's certificate, as over SSH |

**What waits** (`agents/deliver.py`), one certificate per target:

- Offering a newer one replaces the older one. A target that is not paired is told as yellow at once.
- Only a green answer naming the SHA-256 that was sent ends a delivery. After any other answer, or
  none, it is handed out again after 10 minutes, 1 hour, 6 hours, then daily – unlike SSH, where the
  key is gone after the push. It ends with the certificate's expiry at the latest. An agent started by
  hand does not wait.
- The parcel file is written before the row says `waiting`; each step is an `UPDATE` that names the
  state it expects. What a stopped process left is closed at the next start. A parcel without a row stays
  for 400 days: one start with a wrong `DATABASE_URL` must not delete what waits.
- Targets belong to the `/data` folder they were paired with (`store`): a second container on the
  same database serves its own targets only.

**The pages** (part c). "Targets" holds both kinds, agents first:

- The form asks for name, ProxyKeep's address and what shall happen: files and a reload (buttons fill
  in the usual nginx and Apache paths; owner, modes and single files are folded away), or a command. ProxyKeep
  checks the form only for what the receiver would refuse in any case; folders, accounts and the
  reload program are checked on the target, and the line prints that answer.
- The address is a proposal from `AGENT_ADDRESS`, else the name the browser used. It is not stored: it
  counts for the line, and the agent keeps the one it was set up with.
- The line is shown once, in the answer to the form. Its page asks every 3 s whether the code was used
  and then goes on. Connected again by somebody else shows as host name, address and time of the connection.
- Upload, "Send to targets" and orders list agents and SSH targets with a box each. One that
  is not connected cannot be ticked, and a ticked one that is not stops the upload before NPM, like a bad pair.
- The roll-out of an order puts the certificate ready for connected agents ticked by default, after the
  first host serves it, and then is through with them: what waits there is not recalled by undoing the switch or
  deleting the order's key, as an SSH target keeps what it got; the page of the target has a button that
  withdraws it. A target that is switched off does not hold it
  open, its page and the overview tell. The key of an order stays for seven days if there is any target.
- Overview: port closed or off with targets there, a target silent for a day, a delivery that
  failed, an outdated agent. `proxykeep check` connects to the port and compares its certificate
  (only where ProxyKeep runs, so with `docker compose exec`).

**Limits of the port:** bodies up to 8 KiB within 5 s, 64 requests at a time, 32 of them with a slow
body, 4 in the database, the connection limits of `web/connguard.py` with counters of their own. As on
the main port, unfinished TLS handshakes are limited in time (10 s) and not in number, and both ports
share the process's file descriptors: a flood from the local network (for the places above measured at
some 200 slow requests a second) can keep agents waiting until it ends. Nothing is lost by that. No brake on failures: codes
and tokens cannot be guessed, and a brake by address would hit every target behind one router.
Refused requests, and what is no HTTP at all, make one log line a minute each at most.

**Decided 2027-01-01:**

1. The agent is an addition, not a replacement for SSH.
2. Waiting keys may lie on the disk in the form above (second exception to the rule on private keys).
3. The agent does not update itself: ProxyKeep would otherwise run code on every target as root.
   The page shows an outdated version; pasting the line again updates it.

## Stage 4: ACME with EAB (draft 2026-12-09, split 2026-12-29)

_Built: `proxykeep/acme/` (a: `jws`, `client`, `keystore`, `account`; c: `orders`, `worker`; d: `rollout`) and
`proxykeep/providers/txt/` (b). Inputs: the known traps below, measured by hand on a bought
wildcard certificate._

**Parts** (one pull request each, 2026-12-29):

| | What | State |
|---|---|---|
| a | ACME client, account with EAB, encrypted keys, `proxykeep acme-register`, `proxykeep acme-import-account`, lines in `check` | built |
| b | DNS building block for the TXT records, IONOS first, `proxykeep acme-dns-test` | built |
| c | the order as a background job with table, timer and page; the result waits for a click | built |
| d | the roll-out without a person: upload, probe host, all hosts, SSH targets | built |
| e | a page for the set-up: register the ACME account or take one over, try the DNS provider | built |

Part d waited for one order on a real installation; it went through on 2026-12-31 (within a
quarter of an hour, a re-issue one day longer than the old certificate, through an account taken
over from another client).

**The set-up page (part e, built 2027-01-01), `/orders/setup`.** What the three commands do, for
people without a shell in the container:

- **What stays in the environment:** the CA's address, the names, the DNS provider's key and
  `ACME_KEY_SECRET`. The secret has to lie outside `/data`, or a backup of `/data` would hold lock
  and key; the DNS key can change every zone of its owner. The page says which of them are missing and
  what they are for, never a value of a secret one.
- **The EAB values** are typed once, go to the CA and are kept nowhere: not in the database, a log, a
  file or the answer page after an error. The same for the key of an account taken over, which is
  stored encrypted only. Both forms are read like an upload (URL-encoded only, in memory).
- **An account counts as there** once its address was saved. A key alone does not: a refused
  registration leaves one, the next try uses it, and an account taken over replaces it (with the
  box ticked; the old file is kept as with `--replace`). If the address was lost, the page and the
  hourly look ask the CA for it again, so that the renewal does not end without a word.
- **The CA is asked** when the page opens without an account (its terms, and whether it wants a
  binding), otherwise only on a click. The terms are a link only if they are a web address.
- **The DNS trial** writes to the public zone, so it takes a click, only names from `ACME_NAMES`, and
  one runs at a time.

**Goal:** a certificate from a commercial CA's ACME server with external account binding is
ordered, fetched and rolled out without a person – the same way as an upload today
(upload, probe host, all hosts on the main certificate, then the SSH targets of stage 3b).

**Order as a background job (built 2026-12-30).** One row in `acme_order` per order, one
thread in the app process that looks at whatever is due (every 15 s, or at once after a
click). It runs only with `ACME_DIRECTORY` and `ACME_KEY_SECRET` set. States:

| State | Meaning | Next |
|---|---|---|
| `new` | row written, nothing sent | key on disk, then the order at the CA |
| `dns` | TXT records are added | `ACME_DNS_WAIT` (120 s) later the CA is told to look |
| `checking` | the CA looks | `ready`, or `failed` |
| `ready` | domain proven | CSR handed in, once |
| `issuing` | the CA works (minutes to hours) | ask again after 1, 2, 4 ... 15 min |
| `fetched` | chain in the row, key on disk | a click: into NPM (`uploading`, `uploaded`), or `discarded` |
| `failed`, `stopped` | end without a certificate | clean up |

- **The CA's state decides, not ours.** At every look the order is read from the CA first; the
  own state only says what was written down and what a person sees. So a lost answer or a
  restart at any point needs no special case (tested by stopping before each single call):
  the CSR goes out only while the CA says `ready`, after a lost answer the order is `processing`.
- **Written down before it is done:** the key is on the disk before the order is sent, the
  records are in the row before the first is added. The one thing that can be lost is the
  address of an order the CA accepted without the answer arriving; a second order costs nothing
  (no certificate is issued without the CSR).
- **One order at a time:** a unique column (`open_slot`, 1 while an order runs) decides in the
  database, also between two containers. The thread holds a second row in `run_lock` (`acme`)
  while it works and renews it before every call, so two containers never work on one order.
  Every write counts the row's `version` up and expects the one it has read, so a click on
  "stop" in the middle of a step wins; and the button does only what it said when the page was
  loaded ("stop" never throws away a certificate that has arrived since).
- **Only where the key is:** two containers may share the database but not `/data`. The folder
  with the keys has a random name (`/data/acme/store`), the row says which one it belongs to,
  and only a container with that folder goes on with the order or cleans it up. The page says
  so; stopping works everywhere. An order nobody has looked at for two hours is a warning on the
  overview; after seven days any container ends it, so that new orders are possible.
- **Errors:** what may pass (no connection, 5xx, rate limit, DNS provider, NPM) is tried again
  after 1, 2, 4 ... 15 min or as long as the CA says; `serverInternal` at the CSR means "another
  order is still being processed" and waits 15 min. What the CA refuses ends the order with its
  words, but only until the CSR is handed in. From then on a certificate may be on its way, and
  the key with it is worth money: a refused question, another CA in the settings or an
  unreadable answer only waits; the CA's verdict on the order itself ends it. Given up after
  three days; an order the CA keeps `ready` after seven (it has no request, nothing is lost); and
  seven days after the last hand-in if the CA itself says "still processing", fourteen if it
  cannot be asked (and that a hundred times in a row, so one failed look after a long pause ends
  nothing).
- A challenge the CA leaves untouched for ten minutes is answered again.
- **Cleaning up:** the records go once the CA has checked, and again 10 minutes after the end
  (a write whose answer was lost may arrive late), except values the running order needs as
  well. If the DNS provider refuses for a week, the page names what is left; a key
  that cannot be deleted is tried on and on, with a warning on the overview. The key goes when
  an order failed, was stopped or discarded; after the upload it stays for the SSH targets, at
  most seven days, and only if there is a target and an SSH key (or a target ticked by default
  that waits for one). A result nobody takes keeps its
  key until a later automatic order replaces it (only a re-issue is ever replaced).
- **The certificate is checked before it counts:** it must fit the key and carry every ordered
  name. A chain that ends nowhere does not end the order, the certificate is paid for: the page
  says so, and it goes into NPM once `EXTRA_CA_FILE` holds the root. If the process ends between
  NPM's answer and the note about it, the next click finds the certificate in NPM by its
  fingerprint instead of uploading it twice.
- The names are fixed in `ACME_NAMES`, not typed on the page: whoever takes over a session can
  order again, but not for other names. Such a session could exchange the ACME account on the set-up
  page, as it can send a certificate's key to an SSH target of its own: a session is as good as the
  account, there is no second question for the password.
- **A clock that was ahead** and is set back leaves rows and locks "in the future"; once an hour,
  and at once when the clock jumps back, they are brought to the present (`orders.mend_clock`), and a
  lock from the future counts as abandoned.
- **The CA does not revoke the earlier certificate after a re-issue** (measured 2027-01-01 at a
  commercial CA, about 17 hours after the re-issue: not in the CA's revocation list of that day, whose
  signature was checked). This matters because orders follow each other every three days as long as
  the result is a re-issue. Not excluded: a revocation days later. OCSP is no help on the day itself:
  the answer was three days old, from before the re-issue, and valid for four more.

**When.** By itself from `ACME_RENEW_DAYS` (default 20, decided 2026-12-09; 0 = only by hand)
before the main certificate expires, looked at once an hour. "Main certificate" means here the one
an ordered certificate takes over from: of those in use that carry one of `ACME_NAMES`, the one
with the most hosts that `ACME_NAMES` covers and nginx reports no error for
(`inventory.to_renew`). Counting all hosts, as the overview does, was wrong: if more hosts stay on
the old certificate than move (names the order lacks), the old one kept the title and the new one
ran out without a successor (found 2027-01-01). Not while an order runs, and not while a successor waits: the
result of an order, or a certificate in NPM with all names, however it got there (but not one that
has hosts and ends soon itself), and not a result whose key is lost. If the certificate is due and
the set-up is incomplete, the overview says that no order is possible; if a result has lain for a
week in another container, it asks to discard it, since nobody here can know whether that one comes
back. A result that
lives no longer ("re-issue") can be taken by hand and is replaced by another order three days
later; after a failure the next one starts a day later. Taking it into NPM and switching the
hosts is a click each, or part d.

**How much longer.** "Later" must mean something: the measured re-issue in the middle of the
period ended one day after the old certificate, and rolling that out would switch every host
for one day. So the result counts as a successor when it lives at least a week longer than the
main certificate; in the last three days any gain counts.

**The roll-out without a person (part d, built 2026-12-31).** Off by default
(`ACME_ROLLOUT=click`): an update must not start to change proxy hosts on its own.

- **When:** a fetched certificate that counts as a successor (see above) and has all
  `ACME_NAMES`, once the main certificate ends within `ACME_RENEW_DAYS`. Who ordered it does not
  matter: one ordered by hand and early waits for a click until then. One that a person put into
  NPM but switched no host to gets a day from that click, then the hosts are switched as well; if a
  switch run with it exists (also an undone one), a person is at it and nothing happens.
- **What:** the same parts as the clicks – `upload.check` and `upload.run`, `switch.build` and
  `switch.Runner` (probe host first, stop at the first error, the host put back, a run with undo
  in the log), `sshdeliver.run` for the targets ticked by default. Hosts the certificate does not
  cover and hosts with an nginx error stay where they are; the page says how many. They come along
  next time: after the main certificate's hosts a roll-out takes those on other certificates that
  earlier roll-outs switched from or to, also if single hosts of the first one fail. Any other
  certificate is somebody's choice and stays.
- **Needs** neither the account nor the DNS provider: a certificate that is here is rolled out even
  if nothing could be ordered any more.
- **Table `acme_rollout`, one row per order**, so an order is rolled out once at most. What to do
  next follows from the live state, not from the row: hosts still on the old certificate, targets
  whose last confirmed SHA-256 is another one. Tested by killing the process at each of its calls
  to NPM, before it and between its arrival and the answer. A host that such an end (or a failed
  put-back) left on the new certificate is put back first and then switched by a run of its own, with
  the probe. One that cannot be put back is reported and the others go on.
- **No switch without the probe:** if a probe failed, or the host to probe dropped out after a
  failure (stuck, nginx error, deleted), hosts that cannot be probed and the SSH targets
  wait until a probe has succeeded. Only where no host could be probed from the start, or with
  `NPM_TLS_PROBE=off`, it goes without one, as in a switch by click.
- **Locks:** the background job's lock is held throughout and renewed with every step of the
  switch and before every target; the hosts are switched under the switch lock like any run.
- **After an error** it goes on by itself after 5 minutes, 1 hour, 6 hours, then daily (if only
  something was busy or away, after 1 to 60 minutes). The host a run stopped at comes last in the
  next one: with "stop at the first error" alone, one broken host early in the alphabet would keep
  all others on the old certificate until it expires. If only hosts that failed can be probed, the
  one whose failure is longest ago goes first: no host is switched ahead of the probe. After 30 days
  it gives up.
- **SSH targets** follow as soon as one host was switched (the first one with the probe); a host
  that fails does not hold them up. If somebody moved the hosts to a third certificate meanwhile, the
  targets do not get this one either. A target that did not confirm is tried again for as long as the
  key is kept (7 days after the upload).
- **A person has the last word:** undoing the run, "Stop the roll-out", throwing the certificate
  away or setting `ACME_ROLLOUT` back ends it for good. A run that is under way is finished; what
  would come after it (SSH targets) is left out. Deleting the key by hand keeps it from the targets
  as well, and while somebody else holds the switch lock (maybe the undo) no target is served.
- **What a person sees:** ProxyKeep sends no messages; the overview says for 30 days how the last
  one went, runs and pushes stand in the log as "by itself".
- Measured 2026-12-31 against a real NPM 2.17.1: 3 hosts in 2.4 s, 2 s of it the wait before the
  probe (`tests_live/test_rollout_live.py`).

**Own client instead of the `acme` library (decided 2026-12-29).** The draft had certbot's
library. It brings five more packages into the image: `requests` (follows redirects and proxy
variables on its own terms, no limit for the size of an answer or the time of a whole call),
`urllib3`, `josepy`, `pyRFC3339` and pyOpenSSL, which the image leaves out on purpose (it
changes what asyncssh accepts as a host certificate, see stage 3b). What is needed – one
account, ES256, HS256 for the binding, DNS-01, finalise once and ask for hours – is about 300
lines over `cryptography` and `httpx`, and every call goes through the same limits as those to
NPM. This also answers the open question how the library deals with a finalise that is still
`processing`: nothing waits inside the client, each method is one step.

- A request is repeated only after `badNonce` (the CA has not looked at it then), at most
  five times and not after 60 s. After a lost answer the order is read again. `finalize`
  refuses an order that is not `ready` before anything is sent.
- Addresses named by the CA are used only over HTTPS; they may lie on another host than the
  directory. The CA's error text is foreign text: cleaned, cut to 300 characters.
- The account is read with a POST-as-GET (Pebble refuses an update without changes,
  measured).
- **Measured 2026-12-29 against Pebble v2.9.0** (test CA of Let's Encrypt, EAB required, one
  good nonce in ten refused): registration, the same account found again by its key, wrong
  and missing binding refused (403), a wildcard and its base name with two TXT values at one
  name, states `ready` → `processing` → `valid`, a second finalise refused with
  `orderNotReady`, a wrong TXT value (`unauthorized`), a second order `ready` at once because
  its authorisations are reused (such a one needs no challenge). It runs in the CI job
  `npm-live`. Measured 2026-12-31 at a commercial CA: registration with a P-256 key, the
  look-up of an account by its key without a binding (an unknown key with ProxyKeep, a known
  one with certbot's library).

**Account.** `proxykeep acme-register --accept-terms`, once and by hand, because accepting
the CA's terms is a person's decision; without the switch it prints their address and changes
nothing. The key is on the disk before the CA hears of it and the account's address is saved
after the CA's answer, so a stop in between is repaired by running it again: it asks the CA
for the account of the key before it registers one. The saved address is used only together
with the key it was saved for, and only if it would pass as one from the CA. Another
`ACME_DIRECTORY` gets a key of its own.

**An account made by another client.** Measured 2026-12-31 at a commercial CA:
- An external account binding registers one account and no second one ("EAB signed with
  invalid or wrong key", from certbot as well); the provider's help says so too.
- A bought certificate that was once ordered through another account stays with that account:
  a new account of the same customer gets "No available certificate found for the requested
  domain(s)" at the order, while the old one gets the same order accepted, at the same time
  and months before the expiry. The customer's pages offered no way to move it.

So `proxykeep acme-import-account` uses the account the other client registered. The key comes
from stdin only (certbot's `private_key.json`, a JWK, or PEM; RSA 2048 to 4096 or EC P-256),
never as an argument or a file name. ProxyKeep asks the CA for the account of the key first and
changes nothing unless it is valid. A key that is here already is replaced only with
`--replace`, never while an order runs (an order belongs to its account; the background job's
lock is held during the change), and stays beside the new one as
`<name>.pem.old-<time>-<random>`, encrypted as before; renamed back it works again. Both
clients then use the account; the other one keeps working. Not chosen: changing the account's
key (RFC 8555 7.3.5), which works at Pebble but locks the other client out.

**Keys (decided 2026-12-09).** Two private keys must outlive a request, which the rule
"keys only in memory" of stages 2 and 3b does not allow:
- the **ACME account key** – the EAB binding happens once, at registration;
- the **certificate key of a running order** – created with the CSR before the order
  (never let a client create it), needed when the certificate arrives hours later, also
  after a restart.
Both are stored as files under `/data/acme/` (mode 600, PEM encrypted with a key derived from
`ACME_KEY_SECRET` / `ACME_KEY_SECRET_FILE`, a Docker secret **outside** `/data`, so a copy of
`/data` or of its backup holds no usable key; not derived from `APP_SECRET`, which without
configuration lives in `/data` itself; a secret file under `/data` is refused). It should be random
(`openssl rand -hex 32`): the encryption stretches a weak one only a little. The password of each file comes from the secret *and
the file's name* (HMAC-SHA256), so a file put in the place of another does not open. A key
file is never lost: written beside its place, synced, then linked to its name, which fails if
the name is taken (the file system of `/data` must know hard links); only the import of an
account replaces one, and keeps the old file. Links (also in place of the folder) and
anything but plain files are refused. The order key is RSA with 2048 bits, which the measured
CA and every SSH receiver take. Never in the database (MySQL may run on another host), never
in a log or an answer. The certificate key is deleted once the certificate is in NPM (with
SSH targets seven days later, so a failed push can be repeated, or at once with a click), and
when the order failed or was given up; NPM keeps its own copy anyway. Without
`ACME_KEY_SECRET` stage 4 stays off.

**Credentials.** EAB key id and HMAC only for the registration, as secrets (`*_FILE`); the
DNS provider's API key as a secret. The EAB values can be removed after the registration.
ProxyKeep needs an EAB credential of its own, or the account of the client that used it.

**Other tools.** ProxyKeep's switch lock does not reach other tools that change NPM's
hosts. An automatic roll-out must not run while somebody switches certificates elsewhere, so it is
off until `ACME_ROLLOUT=auto` is set;
the documentation says so, and the switch reads the live state again before every host
(as today).

**DNS (part b, built).** `proxykeep/providers/txt/`, a building block of its own beside
`DnsProvider` (which is about rewrites in the internal DNS server): find the zone of a name, add
a TXT record, delete it again. The first provider is IONOS (`ACME_DNS_PROVIDER=ionos`).

- **A record is known by name and value, not by an id** (the draft wanted to keep the ids). The
  value is a digest over the CA's random token and our key, so no foreign record can have it.
  Deleting looks the record up by both and deletes what it finds by its id of that moment. So
  nothing is lost with a lost answer or a stop between "added" and "saved", and a record that
  such an answer left twice goes twice. Whoever adds must call `remove` for everything it
  *tried* to add, and once more at the end of the order: a request can still take effect after
  its caller gave up. Two orders that share an open authorisation share the record as well, so
  part c runs one order at a time.
- **The key can change every zone of the account** (IONOS has no narrower ones), so the code is
  the fence: every method refuses a name that does not start with `_acme-challenge.` and a value
  that is no such digest, before anything is sent. The calls that replace records (PATCH and PUT
  on the zone) are not used; the stand-in fails on them.
- Several values at one name are possible: a wildcard and its base share `_acme-challenge`.
- The zone is the longest one the name ends with. If IONOS only mirrors it (`SLAVE`), that is
  an error, not a reason to take a shorter one. An `_acme-challenge` that is a CNAME into
  another zone is not followed.
- The wait before the CA is told to look is a fixed time (120 s worked in every measured order),
  not a look-up: the container's resolver is usually the internal one and says nothing about
  what the CA sees.
- `proxykeep check` reads the zones (as soon as a provider is set); `proxykeep acme-dns-test <name>` adds two records with random
  values at one name, looks them up, deletes them and looks again.
- **Tried 2026-12-29** with the stand-in in front of Pebble's DNS server: an order for a wildcard
  and its base name gets `ready` with the records the building block set; since 2026-12-30 the
  whole background job runs against it as well, a new process at every step, down to the
  certificate and a second order on reused authorisations.
- **Measured 2026-12-31 at the real API:** `acme-dns-test` passes, with two values at one name (adding
  0.4 and 0.7 s, looking up 0.1 s, deleting 0.3 s each). The provider's description warns that a
  change "might conflict with active services" of the account, whose records are then
  deactivated; nothing of IONOS is known to use `_acme-challenge` in a zone whose certificates
  come over ACME.

**Open:** what the CA does from 2027-03-15 (100 days) – whether the successor still comes 18
days before the expiry.

## Stages (each one is usable on its own)

0. **Skeleton:** repository, licence, Dockerfile, Compose, sign-in, connection test
   NPM/AdGuard, CI (lint, tests on SQLite and MySQL, image build). Repository stays
   **private**.
1. **Read only:** overview, proxy hosts, certificates, DNS comparison.
2. **Certificate switch:** switch hosts, upload, log, undo, clean-up. 2a (switch, log,
   undo, lock, TLS probe) and 2b (upload with key check, clean-up) built.
   → **v0.1** after a security review; a release candidate (`v0.1.0-rc.1`) is tried on
   the maintainer's own NPM and AdGuard first, then the repository goes **public**.
   Done: public since 2026-12-05; rc.1 (2026-12-06) and rc.2 (2026-12-07) ran on the
   maintainer's setup; a second security review led to rc.3 (2026-12-08), which passed
   the acceptance there (four hosts switched and back); **v0.1.0** follows from it.
3. **Create host with DNS rewrite**, buttons in the comparison (create, switch, delete);
   built: creating a host with its rewrites, buttons in the comparison, undo.
   3b. **More targets over SSH:** push chain and key to registered hosts at upload time
   or from a form of its own, in the background; built.
   3c. **Easier SSH targets:** a setup block per target and a generic receiver; built.
   3d. **Agent targets:** the target fetches its certificate itself, set up with one pasted line;
   in three parts, a) (ProxyKeep's side) built.
4. **ACME with EAB:** certificate via DNS-01 (DNS providers as building blocks, one
   commercial CA first), rolled out automatically on a timer. Long completion times (measured
   at a commercial CA: 25 min to hours) must work. In parts, see above, all built: a (client,
   account, keys), b (TXT records at the DNS provider), c (order in the background, with a
   page), d (roll-out without a click, off by default) and e (set-up page). → **v0.4.0** after an
   independent review of the whole stage and three release candidates on the maintainer's setup;
   the roll-out without a click has not run there yet.
5. **LXC installation**, official: guide, systemd unit, update path, run once in CI in a
   Debian/Ubuntu container.
6. *(optional)* more DNS providers, expiry warnings by webhook (Home Assistant, ntfy,
   mail), "days until expiry" endpoint, more languages.

## Tests

- `pytest` + `httpx`. NPM and AdGuard are replaced by stand-ins (`tests/fakes/`) shaped
  after measured answers; `tests/scenario.py` holds one installation with every finding.
  A real NPM 2.17.1 runs in CI for a read test (stage 1), a switch with undo (stage 2a)
  and upload → switch → undo plus clean-up (stage 2b).
- The whole suite runs **against SQLite and MySQL 8.0** (MySQL as a CI service), including
  migrations from empty, so the two SQL folders cannot drift apart. In CI no MySQL test
  may be skipped.
- Every fix gets a counter-check (the test fails without it).
- Test certificates are created during the test run (own CA), never checked in.
- Tested NPM versions are listed in the README; an NPM upgrade is the most common cause
  of breakage.

---

## Known traps (measured in HomeKeep, NPM 2.17.1 / AdGuard Home)

AdGuard Home v1.0.0 (stable since late November 2026) keeps the configuration of v0.107;
later minor versions may break compatibility. Reading rewrites was tried on v1.0.0 in a
real setup.

- `PUT /api/nginx/proxy-hosts/{id}` with **only `{"certificate_id": N}`** is enough; all
  other fields stay. **Never send the whole host back:** non-admins may not change
  `advanced_config`.
- The new `certificate_id` is saved **before** the nginx test. Per host: log first, then
  PUT, then read `nginx_online` back, stop at the first error.
- **Every change to a host reloads NPM's nginx, and nginx also serves the admin port**
  (port 81 proxies `/api/` to the backend). On a reload the old nginx worker closes its
  idle keep-alive connections without reading a request that is already on its way
  (`ngx_close_idle_connections`, nginx source); a connection it has just accepted is
  served to the end. A client that reuses a kept-alive connection right after a PUT
  therefore sometimes gets "server disconnected without sending a response" or a reset –
  for the next GET or even the next PUT, which then never reached NPM. Seen once in the
  CI set-up; reproduced with plain nginx in front of a backend that reloads it (5 of
  3,000 rounds with keep-alive, 0 of 10,000 without). Against NPM 2.17.1 in CI it did not
  show in 648 rounds with keep-alive (2026-12-07; 511 new connections for about 1,296
  requests: apparently httpx saw most closed connections before reusing them), so the
  window is short but real. ProxyKeep's NPM client
  therefore keeps no connection alive: one TCP connection per request, sent with
  `Connection: close` so nginx closes it after the answer too, HTTP/1.1 only (with
  HTTP/2 nginx counts even a fresh connection as idle). Over HTTPS each request now pays a full
  TLS handshake. After a connection error a request is not sent again; a PUT or POST may
  not be safe to send twice. Not covered: a reverse proxy with its own upstream
  keep-alive in front of NPM's admin port (it can still hit the race and answer 502/504);
  reaching the admin port through an NPM proxy host is fine (no upstream keep-alive).
- NPM accepts **expired certificates** on PUT – the tool has to check.
- `expires_on` is **one hour** off the real expiry in the maintainer's installation; in
  CI (NPM 2.17.1, SQLite, no `TZ`) it matched to the second. It seems to depend on time
  zone or database → always read the expiry from the certificate.
- Domain names keep the case they were entered in (measured in CI: `Mixed.Example.org`).
- A fresh NPM 2.17.1 creates its first user from `INITIAL_ADMIN_EMAIL` /
  `INITIAL_ADMIN_PASSWORD` (e-mail in lower case) and refuses to start unless `/data` and
  `/etc/letsencrypt` are mounts (measured in CI).
- Upload (`/certificates/{id}/upload`) accepts only **multipart parts with file names**;
  the answer contains the **private key** (2.17.1 echoes the fields uploaded in that
  request); NPM also writes it into its own log (also when uploading through the NPM
  interface) – mentioned in the README. NPM checks itself that the certificate has not
  expired and that the key fits, and sets `domain_names` to the certificate's CN only.
  The `intermediate_certificate` part may be left out (measured: 200). Refusals come as
  400 with a text (measured: parts without a file name "No files were uploaded"; wrong
  key "Certificate does not match the Certificate Key").
- **A private key with a password crashes NPM 2.17.1's backend** (measured in CI
  2026-12-03): openssl waits for the passphrase, after ~12 s the backend dies with an
  uncaught "Validation timed out … passphrase-protected" and is restarted ~3 s later;
  meanwhile NPM answers 502. ProxyKeep refuses such keys before NPM sees them.
- `DELETE` of a custom certificate is only a soft delete; `privkey.pem` stays on the NPM
  host. `DELETE` refuses while any host uses the certificate (also host types the user
  may not read).
- Non-admin users need visibility "All Items", otherwise they see only their own entries.
  Changed permissions apply at once (measured in a real setup, 2026-12-06).
- **A refused sign-in is 400, not 401** (`AuthError` in `lib/error.js`): wrong password,
  unknown e-mail, disabled account, and an account without a password – a user created
  in NPM's interface has none until *Set Password* (⋮ menu). Measured in a real setup and
  in the CI job `npm-live`. ProxyKeep maps a 400 of `POST /api/tokens` to "sign-in
  refused". The token of a disabled or deleted account is refused with 400 as well (CI);
  after a 400 to the first request with a cached token, ProxyKeep signs in afresh, which
  shows a disabled account as "sign-in refused", and otherwise lets the 400 stand without
  sending the request again. From NPM's source only (2.17.1): an expired token is 400 (the
  cache keeps a token at most an hour), a token issued before a password change 401
  (ProxyKeep signs in afresh and sends the request once more – nothing happened), a
  token whose signature no longer fits (new `keys.json`) 500 (ProxyKeep drops the cached
  token without sending again; the next request signs in).
- **Failed sign-ins are limited:** more than 10 a minute per client address and account
  answer 429 with `Retry-After` (measured in CI); from the source also more than 30 per
  address; successful sign-ins do not count. Shown as "too many attempts". `CI=true` in
  NPM's environment switches the limit off – and GitHub hands `CI=true` to service
  containers (measured), so the CI job sets `CI: "false"` for NPM.
- A 400 of `POST /api/tokens` always counts as "sign-in refused"; NPM's schema check would
  answer 400 as well, but ProxyKeep never sends an empty identity or secret.
- `GET /api/users/me` reports permissions only with `?expand=permissions`.
- Accounts with two-factor sign-in get `requires_2fa` instead of a token – unusable for
  the API.
- Domain names in NPM partly in upper case → always compare in lower case.
- AdGuard: the default `ratelimit: 20` per /24 silently drops queries → a comparison with
  many look-ups looks randomly broken. Throttled (15/s), time-boxed and cached (stage 1).
- AdGuard: `/control/rewrite/settings` (global switch) exists only in newer versions
  (404 before); older versions return rewrites without `enabled`.
- AdGuard has no permission levels → store its credentials only as a secret.
- AdGuard's rewrite writes (measured on v1.0.2 with a real instance, also in CI): `add`
  appends without looking for an equal entry, so two adds give two entries; the domain is
  stored in lower case without a trailing dot (also when read from the configuration
  file), the answer exactly as sent. `delete` removes **every** entry with exactly that
  domain and answer – the request is not normalised, so `npm.example.org` does not find a
  stored `NPM.example.org` – and answers 200 when nothing matched. `update` replaces the
  first equal entry in place, keeps `enabled` unless the update names it, and answers 400
  "target rule not found" otherwise. Answers are empty; requests must be
  `application/json`. Entries have no id. The provider keeps the stored answer
  (`Rewrite.raw_answer`) for delete and update.
- A fresh AdGuard Home serves its set-up wizard; `POST /control/install/configure` finishes
  it. The web interface may stay on the wizard's port only when it listens on `0.0.0.0`
  (on `127.0.0.1` the port check refuses: address in use; measured).
- ACME with EAB at a commercial CA (bought wildcard certificate, measured by the
  maintainer on 2026-11-30 and 2026-12-09):
  - Finalising takes 25 minutes up to hours (once 25 min; once more than 20 min and done
    within 4.5 h). certbot gives up after a fixed 90 s and keeps its key only on success,
    so the key is lost while the order goes on → create key and CSR yourself, and fetch
    a certificate that became `valid` later instead of finalising again.
  - Only one order at a time: while one is `processing`, finalising another one fails with
    `400 urn:ietf:params:acme:error:serverInternal`; that one stays `ready` and can be
    finalised later.
  - An order in the middle of the paid period is only a re-issue and keeps the current
    expiry (2026-11-30: one day longer than the old certificate). The successor with a
    full term (199 days) came about 18 days before the expiry, without anything done in
    the account (twice, June and December). So the result must be checked for a later
    expiry before it is rolled out.
  - The certificate must once be switched to ACME in the CA's customer account (linked to
    the EAB credential); before that every order fails with "No available certificate found
    for the requested domain(s)", although account, names and DNS are right.
  - An order can be `ready` at once, without a new DNS check: 2026-12-31, 22 days after the
    last one through the same account (2026-11-30 the authorisations showed 7 days).
  - The chain comes as four certificates: leaf, two intermediates (one cross-signed), root.
    The upload already builds the path and leaves the self-signed root out (measured with
    this very file on 2026-12-09).
  - Old certificates must not be revoked in the account after a re-issue: that would hit
    the one in use.
  - From 2027-03-15 public certificates may be valid for at most 100 days; the switch then
    comes about twice as often.

---

## Decided (2026-12-03)

- **Name:** ProxyKeep (`proxykeep`), logo in the style of the Keep family (shield with
  padlock, `docs/brand/`).
- **Language:** interface English + German, repository English.
- **Stack:** Python with FastAPI/Jinja2, structure like the maintainer's AmberKeep.
- **Database:** SQLite by default, MySQL 8.0+ optional through `DATABASE_URL`.
- **Operation:** Docker is the main way; an official LXC installation follows.
- **Docker Compose** ships from the start (SQLite default, add-on file with MySQL).
- **Image registry:** `ghcr.io`, Docker Hub as a mirror later.
- **Password hashes:** scrypt (standard library) instead of bcrypt.
- **Lint:** ruff (in the `dev` extra and in CI).
- **Supply chain** (pinned 2026-12-04, before v0.1): actions by commit SHA with the
  version as a comment; the base image, the CI service images (MySQL, NPM) and the helper
  images of the image job (binfmt, BuildKit, SBOM scanner) by digest; every Python package
  of the image by version and hash. The lock files `requirements.txt` (image),
  `requirements-build.txt` (setuptools for the own wheel) and `requirements-dev.txt` (CI on
  the image's Python) come from `uv pip compile --universal --generate-hashes` for Python
  3.15 through `tools/lock.py`. CI checks that they match `pyproject.toml` (`check`), that
  every hash is the SHA-256 of a file PyPI lists for exactly that release (`verify-hashes`;
  `check` cannot see changed hashes, because uv keeps the hashes of an existing file,
  measured), and that the image holds the pinned versions and nothing else besides pip
  (`verify-installed`, markers evaluated). Image and CI accept only wheels
  (`--only-binary=:all:`, measured: all packages have wheels for 3.15 on amd64 and arm64),
  so no unpinned build dependency is fetched; ProxyKeep's own wheel is built without build
  isolation from the pinned setuptools. Tests on Python 3.12–3.14 keep the version ranges
  of `pyproject.toml`, so a new release that breaks ProxyKeep still shows up there (it did
  on the first day: opentelemetry-api 1.46.0 broke fastapi 0.165.1).
  Dependabot updates action SHAs and the base image digest; for the lock files it is not
  measured yet whether it can redo `uv pip compile` (all pip updates come as one grouped
  pull request; if it fails, `python tools/lock.py update` by hand). The CI service and
  helper images are refreshed by hand. All updates wait 7 days (`cooldown`).
- **HTTPS** (decided 2026-12-04, from the security review before v0.1): ProxyKeep serves
  HTTPS itself when `TLS_CERT_FILE` and `TLS_KEY_FILE` are set (both or neither; checked
  at start: PEM, key without password, key belongs to the first certificate, else exit 2).
  The health check then asks over HTTPS without checking the certificate (loopback). No
  self-signed default certificate in v0.1. Plain connections that carry passwords or keys
  are warnings on the overview, the connection page and in the start-up log: ProxyKeep
  itself without TLS (unless `COOKIE_SECURE=true` declares a TLS proxy) or with TLS and
  `COOKIE_SECURE=false`, NPM/AdGuard over `http://` to a host that is not loopback,
  `https://` with `*_TLS_VERIFY=false`, and MySQL on another host without `ssl` in
  `DATABASE_URL`. `http://` to a name without a dot is taken for a Docker container and
  shown on the connection page as an assumption, not as a warning. The pair is also loaded
  with `ssl` itself at start (the loader uvicorn uses: a damaged second block passes
  `cryptography` but not `ssl`, measured). The own certificate shows on the connection page;
  expired, not yet valid or expiring within 21 days is a finding. A key file readable for
  every user gives a warning in the log. Running behind an own TLS proxy is
  possible but documented with its limit (one client address for everyone); trusting
  proxy headers stays for later.
- **Hardening from the security review** (2026-12-05):
  - Request bodies: an outer ASGI layer accepts only URL-encoded forms (415 otherwise)
    and at most 64 KiB (the upload route twice its own 512 KiB), read in memory before
    any route. Starlette's multipart parser never runs, so nothing spools to `/tmp`
    (measured before: 50 MiB to `/login` were accepted). `/tmp` is a 16 MiB tmpfs in
    `compose.yaml`.
  - Account names are compared exactly also on MySQL (its collation ignores case and
    accents): name variants never reach an account, so the per-name brake cannot be
    sidestepped with them.
  - `ALLOWED_HOSTS` (optional) refuses foreign `Host` names (DNS rebinding); loopback and
    `LISTEN_HOST` stay allowed for the health check.
  - `EXTRA_CA_FILE` also counts for HTTPS to NPM, AdGuard and the ACME CA, not to the public
    DNS provider, whose key is worth more than an own CA (system CAs plus the file;
    unreadable file → system CAs only, the check stays on). Since v0.1.0 also without the
    file the system store, not httpx's own bundle (certifi), which the chain check does
    not use (2026-12-08).
  - Answers from NPM/AdGuard: asked uncompressed (`Accept-Encoding: identity`; a packed
    answer is a protocol error, since it would be unpacked before counting), at most
    16 MiB, deeply nested JSON is a protocol error (whether `json` raises depends on the
    stack: it did locally, not on the CI runner – the client's type check catches both).
    Since the second review (2026-12-08): at most 500,000 JSON values per answer, counted
    as commas and opening brackets **before** parsing (16 MiB of `[{},{},…]` took 34 s and
    1.8 GB, now refused in 0.03 s; the most that passes, 249,000 empty objects, takes
    15 MiB; a heavy proxy host counts 65–83, so 5,000 of them fit), at most 5,000 proxy
    hosts or certificates per list, and a **deadline per call** (twice the
    read timeout, at most 10 s more: pages 8 s, writes 40 s), because httpx's timeouts
    count per read and a server sending one byte at a time held a call for as long as it
    liked, head included. A watchdog thread shuts the call's socket down at the deadline;
    it takes the socket from httpcore's `connect_tcp` trace event and keeps a duplicate
    (TLS detaches the original socket object, measured: without the duplicate the
    watchdog missed TLS). For that, AdGuard calls now also use one connection per
    request. Measured: a drip of head or body with 0.5 s read timeout ends after 1.0 s,
    over TLS too; an answer without a length that the watchdog cuts off is a timeout, not
    a complete answer. `compose.yaml` limits the container to 512 MiB (no swap on top) and
    256 processes.
  - Two `Content-Type` headers in a request are refused (Starlette reads the first, the
    body check the last).
  - An `ADMIN_USER` or `set-password` name that MySQL's unique index treats as an existing
    account in another spelling is a clear error, not a traceback or a change of that account.
  - The sign-in brake counts IPv6 addresses by their /64.
  - CI: a version tag publishes an image only if its commit is in `main`. This guards
    against mistakes; someone with write access could remove the step in the tagged
    commit, which the tag ruleset (`v*`, maintainers only) covers.
- **Hardening before v0.1.0** (2026-12-08, second review over the changes since rc.1 plus
  a look at the whole):
  - Request bodies are bounded in time and number, not only in size: uvicorn waits for a
    body as long as the client likes (measured: 45 s of silence, 500 slow bodies for over
    60 s), and 300 bodies of 1 MiB to the upload path without signing in took the process
    from 111 to 464 MiB, which it kept after they closed. Now the whole body must arrive
    within 15 s (408), and the upload path's bigger limit applies only with a validly
    signed session cookie (signature and age, no database look-up); without one it is
    64 KiB like every other form. Without a signed session, a body still incomplete after
    1 s needs one of 64 places to go on (503 with `Retry-After`, no queue). A browser's
    form arrives with its headers and never needs a place, nor does a request with a
    signed session. (A first version counted every body: 64 idle connections then blocked
    every POST, sign-in included – found by the second review round.) At most 512 bodies
    without a signed session are inside their grace at a time (503 beyond; third round);
    what has already arrived with the headers is read first and counts against no limit,
    so a complete form is never refused by that cap (fourth round; measured: 700
    connections that keep reopening started bodies, 10 of 10 sign-ins go through). Its
    limit (fifth round, measured): a client whose body follows the headers in a separate
    packet about 20 ms later still gets 503 while an attacker keeps the cap full.
    uvicorn itself still reads up to about 64 KiB per connection before the app sees the
    request: 1000 connections with 60 KB each took the process from 109 to 178 MiB
    (936 × 503, 62 × 408), the same in three waves. uvicorn's own `limit_concurrency` would
    cap that but let idle connections block every page, so it stays off; the memory limit
    in the compose file catches a flood. Measured on uvicorn:
    silent body → 408 after 15.0 s and the connection is closed; 300 × 1 MiB without a
    session → 413 each, memory unchanged; 100 connections that keep reopening idle bodies
    → 10 of 10 sign-ins with the right password go through (303).
  - Security headers come from a pure ASGI wrapper around Starlette's whole middleware
    stack (`build_middleware_stack`), so the 500 of `ServerErrorMiddleware` and the 400 of
    `TrustedHostMiddleware` carry them too (both had none, measured).
  - Not covered, measured: uvicorn's own answer to a broken request (`400 Invalid HTTP
    request received.`) comes before the app and has no headers; and uvicorn keeps a
    connection whose request *headers* trickle in (40 s measured) – that happens before
    the app as well and costs a few KiB per connection. (The second part is closed since
    2026-12-22, see "Review of `main` before v0.3.0" below.)
  - Signing out without a session (SameSite keeps the cookie away from a foreign page)
    still needs a matching origin; before, a foreign page could delete the cookie.
  - Deleting needs no switch lock: switch and undo refuse an expired target (`expired`
    applies to undo too, now covered by a test), and only expired certificates may be
    deleted; NPM refuses while a host still uses one.
  - **No HSTS:** it counts for every port of a host name and would break other plain-HTTP
    services under the same name. ProxyKeep in the LAN is reached by name or address on
    a port of its own.
- **Review of `main` before v0.3.0** (2026-12-22, an independent review of the whole
  code at `v0.3.0-rc.2`; three of its findings were fixed before the release, and the
  fixes were reviewed again by an agent that had not written them):
  - **Connections before the application** (`web/connguard.py`). uvicorn closes a
    connection only after an answer (keep-alive, 5 s) and drops that timer with the first
    byte that arrives; a connection that sends nothing, sends its request head in drops
    or does not take its answer stays for as long as the client likes. Measured on a real
    `proxykeep serve` with a limit of 1024 open files (Python 3.15, pinned packages):
    1100 connections that never send a byte, and no page answered for as long as they
    were held (`/healthz` timed out after 1, 6, 13 and 22 s); the log grew to 16 MB in
    under two minutes (on Python 3.13: 96 MB in 23 s). Now, as a subclass of uvicorn's
    h11 protocol:
    - A connection without a request under way has 10 s for a complete request head,
      counted from its start or from the end of the answer before; bytes that arrive do
      not prolong it. Then it is *let go*: cut if nothing is on its way to the client,
      otherwise it takes no further request and stays under the rule for answers.
    - At most 128 connections wait for a head at a time; one more lets the one go that
      has waited longest.
    - An answer on its way – while the send buffer is full, or after the connection was
      let go: the client must take some of it in every 30 s (looked at twice a second), or
      the connection is cut. An answer that has not moved for 3 s counts as not taken:
      at most 64 connections are in that state, and one more cuts the one that got
      there first. An answer that moves at least every 3 s is not counted. The first
      version counted every answer under watch and cut the oldest – measured by the
      second review with a 16 KiB send buffer: of 30 downloads at 20 kB/s none arrived
      whole once 70 connections asked for the same file and never read (on `main`: all
      30), and of 100 downloads at once 36 were cut. After the change: 30 of 30 and
      100 of 100, with and without TLS.
    - "On its way" is counted over all layers: asyncio's buffer, with TLS also the
      buffer of the transport below it, and the kernel's send queue (`TIOCOUTQ`).
      asyncio's own figure is not enough, measured by the review of the first version:
      with TLS it said 0 while 56 kB still waited below, and a download at 15 kB/s was
      cut after 11 s (163,840 of 232,315 bytes).
    - Letting go differs with TLS. Without it the connection is closed: asyncio sends
      what it still holds, the kernel the rest, and the client sees the end with the
      last byte. With TLS that would cut slow readers: asyncio gives a closing TLS
      connection 30 s and then cuts it, however well the client reads, and uvicorn's
      keep-alive closes after 5 s whether an answer is still going out or not –
      measured on `main`: a download over TLS at 4 kB/s ends after 41 s with 163,840 of
      232,315 bytes, without TLS it arrives whole. So with TLS a connection that is let
      go only stops reading and is cut once all has arrived, and the keep-alive timer
      lets go as well when something is on its way (it closes as before when nothing
      is). Measured after the change: the same download arrives whole over TLS (56.8 s)
      and without (60.3 s). The cut at the end comes up to half a second after the
      last byte and without a TLS closing alert; the answers on such a connection are
      delimited by their length, and a further request on it is lost with and without
      the change (measured by the second review). An answer with `Connection: close`
      is closed by uvicorn itself and keeps asyncio's 30 s over TLS.
    - A TLS handshake has 10 s instead of asyncio's 60 (through a loop factory, the only
      way uvicorn offers; this is why `pyproject.toml` asks for uvicorn 0.36), and
      `serve` switches uvicorn's WebSocket hand-over off, which would lead around the
      limits.
    - `serve` raises the soft limit of open files to the hard one (at most 65536):
      Docker often starts containers with 1024 and a far higher hard limit.
    Measured after the change, same set-up: with the 1100 silent connections `/healthz`
    answers at 1, 6, 13 and 22 s, the server holds 138 descriptors after a second and 10
    after 13 s; during a flood of about 400 new silent connections a second 20 of 20
    pages are answered (before: none); the log has 21 kB. 400 requests for the biggest
    file (232 kB) whose answer is never read: 138 descriptors after 2 s, 10 after 15 s
    (the kernel holds what is left of the answers). With TLS the watch over such an
    answer starts only when the connection is let go, because asyncio buffers about half
    a megabyte before it calls its buffer full: until then the connection counts among
    the 128 that wait, so up to 128 + 64 answers can stand still at once. Measured by
    the third review with 400 such connections over TLS: all held for 3 s, 199 until
    8 s, 64 until 35 s.
    With TLS and a hard limit above the soft one the same (20 of 20; the limit is
    raised, the silent handshakes end after 10 s).
  - What that does not cover, measured:
    - A hard limit of 1024 files. asyncio accepts up to 2048 connections in one pass,
      before the first of them reaches the rules above, so a wave bigger than the limit
      still runs into it: without TLS for one second (asyncio's pause before it accepts
      again; the review measured `/healthz` at 1.04 s during such a wave, and eight
      waves in a row the same), with TLS for the 10 s of the silent handshakes and for
      as long as a flood lasts (8 of 20 pages answered) – unfinished handshakes are
      limited in time only, asyncio offers no hook for their number. So do not set
      `ulimits: nofile` for the container below 4096.
    - More than 128 connections that arrive in the same instant lose the surplus even if
      their requests are on the way (400 at once: 176 answered); no browser and no
      reverse proxy does that to an interface for a few people.
    - Nothing counts by client address, because behind a reverse proxy all clients
      share one.
    - A client that takes a few bytes of its answer at least every 3 s keeps its
      connection, as on `main`, and nothing but the file limit bounds their number; one
      that takes less often than every 3 s is among the 64 and can be cut for newer
      ones (measured by the third review: readers that pause for 5 s between pieces,
      under 150 new connections a second that never read, all cut; at 500 bytes a
      second and more, or with pauses of 4 s under 30 a second, none).
  - **The log when descriptors run out.** asyncio reports every connection it cannot
    accept through its exception handler, with a traceback, up to 2048 times per pass,
    and on Python 3.15 the traceback cannot even be written in that state (the log then
    holds `--- Logging error ---` alone, 278,155 times in the measurement above). The
    loop of `connguard` writes one line when it starts and one a minute with the count
    (measured: "could not accept new connections 1034 more times in the last minute");
    every other error keeps asyncio's report, also one with the same error number. The
    two rows report the same way: one line for the first connection dropped, then one a
    minute with the count (measured: "closed the oldest 2515 more times in the last
    minute"; the first version wrote the count only with the next burst).
  - **MySQL without an end.** PyMySQL waits for an answer without a limit unless it is
    told one. Measured against a listener that takes the connection and never answers:
    the call was still waiting after 90 s, and so would a web worker or the holder of
    the run lock after a power cut on the database host. Now 10 s to connect and 60 s
    for one read or write (`MYSQL_TIMEOUTS`; measured: error 2013 after 60.1 s); see
    "Data".
  - **A certificate that is not one for servers** passed upload and switch; see "One for
    servers" in stage 2a.
  - Left for later from the same review (all low): an upload whose answer from NPM is
    lost can leave an empty entry there; the switch says nothing about redirection, 404
    and stream hosts on the old certificate; the upload and push routes run on the event
    loop; deleting an orphaned rewrite fails when a disabled twin comes first; a database
    error after NPM created a host leaves it unlogged; a push that cannot start shows
    nowhere; the image job in CI does not wait for the receiver job; `tools/private.py`
    knows RFC 1918 addresses only. Seen by the second review and not part of this
    change: the access log has one line per request, also for requests refused with
    503 (43,532 lines, 3.9 MB, in a flood of 25 s); sender and receiver do not agree on
    what a CA is in odd cases (a first certificate with `keyCertSign` but without basic
    constraints, or with Netscape CA bits, passes the upload and is refused by the
    receiver; an intermediate without basic constraints is refused here and taken by
    the receiver); a root without any extension counts as a CA here and not for
    OpenSSL; a certificate in `EXTRA_CA_FILE` is trusted as it is also when it is not
    self-signed; and a chain the upload calls good is not always one the receiver takes:
    cross-signs are appended at the end, and the receiver wants each certificate signed
    by the next (a cross-sign of an intermediate, two cross-signs of the anchor), and a
    kept cross-sign is not asked whether it is a CA at all (measured by the fourth
    review; the push then fails with the receiver's message).
- **First start:** setup page protected by a setup code from the container log.
- **Switch runs in the background** (decided 2026-12-03, instead of the request as in
  HomeKeep): the run page refreshes itself (`<meta http-equiv="refresh">`, no script).
- **Trust anchors:** system CAs plus `EXTRA_CA_FILE` for an own CA; a chain that ends
  anywhere else blocks the switch (decided 2026-12-03).
- **TLS probe target:** `NPM_TLS_PROBE=host:port`, default the host of `NPM_URL` on 443,
  `off` possible (decided 2026-12-03).
- **No switch on the command line in stage 2**; it comes with ACME in stage 4 (decided
  2026-12-03).
- **Upload (stage 2b):** no fixed names required; RSA from 2048 bits and EC P-256/P-384
  only; "already in NPM", "not longer than the main certificate", "reordered", "root
  left out" and "covers no host" are hints, not errors; an empty name becomes
  `<first name without *.>_<start date>`.
- **No sync between DNS servers** (decided 2026-12-03): keeping several AdGuard or
  Pi-hole instances in step is what adguardhome-sync and nebula-sync do; ProxyKeep
  writes to one DNS server.
- **Licence:** GPL-3.0-or-later (`LICENSE`, `license = "GPL-3.0-or-later"` in
  `pyproject.toml`, SPDX line in the source files).

## Open decisions

- **Relation to HomeKeep:** the module stays for now. Later decide whether it is
  replaced by a tile linking to the container.
- **Sign-in proxy header** (Authelia/Authentik): design when needed.
