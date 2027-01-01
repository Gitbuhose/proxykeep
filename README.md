<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/proxykeep-wordmark-dark.png">
    <img alt="ProxyKeep" src="docs/brand/proxykeep-wordmark-light.png" width="420">
  </picture>
</p>

# ProxyKeep

> [!WARNING]
> **Early version (v0.4).** ProxyKeep is tested against the automated tests and a test
> instance of NPM 2.17.1, has had two security reviews and independent reviews before v0.3
> and v0.4, and runs in a real setup (switches with undo, an upload, a clean-up, a push to
> an SSH target, a certificate order); wider use is still missing. It changes certificates
> on live proxy hosts: try a switch on hosts you can afford to lose for a moment first, keep
> a backup of NPM's `/data`, and please report what you find in the issues.

A small companion container for **Nginx Proxy Manager** (NPM) and **AdGuard Home** that
does what neither interface can:

1. **Roll out your own certificate in one step.** Upload a certificate that does not come
   from Let's Encrypt, check it, switch every proxy host over, log each step and undo it
   if needed.
2. **Create a proxy host and its DNS rewrite together**, and show where NPM and DNS have
   drifted apart.
3. **Fetch certificates via ACME with external account binding** (bought certificates from
   commercial CAs such as Sectigo or ZeroSSL): ordered in the background, then rolled out
   with a click or by itself ([how](#order-a-certificate-acme)).

[Deutsche Kurzfassung](README.de.md)

> **Status:** v0.4, an early version (stages 1 to 4 of the [design](docs/design.md) built).
> ProxyKeep shows the overview, proxy hosts, certificates and the DNS comparison, uploads
> an own certificate with key check, switches proxy hosts to it, cleans up expired
> certificates, creates a proxy host together with its DNS rewrites, repairs rewrites from
> the comparison, undoes host and rewrite changes, and pushes certificate and key to
> [other services](#targets-outside-npm). New in v0.4: it [orders certificates](#order-a-certificate-acme)
> from a commercial ACME CA and, if you want, rolls them out by itself. It runs in a real
> setup; wider use is still missing. The roll-out without a click has run only against a
> test instance of NPM so far.

## What it shows

- **Overview:** the certificate most proxy hosts use, with days left; hosts, rewrites,
  targets outside NPM and a list of what needs attention (nginx errors, certificates that are expired or do not
  cover a host's domains, broken rewrite chains, orphaned rewrites, expired unused
  certificates, a newer certificate waiting to be rolled out).
- **Proxy hosts:** domains with their DNS finding, target, certificate, access list,
  options; filters for hosts that need attention.
- **Certificates:** validity read from the certificate itself (NPM's own expiry field is
  an hour off), names, issuer, validation level, key, chain, fingerprint, use.
- **DNS comparison:** every proxy host domain with its rewrite chain and what the
  container's resolver answers, plus rewrites without a proxy host. Names are resolved
  through the container's own resolver (IPv4), at most 15 per second and for at most 3
  seconds per page view; answers are kept for 5 minutes. If the Docker host does not ask
  your internal DNS server, set `dns:` for the service in `compose.yaml`.

Three looks are built in and can be switched at the foot of every page (kept per
browser): **Blueprint** (light, the default), **Vault** (dark, menu in a side bar) and
**Stamp** (black and white with one signal colour).

## Create a proxy host with its DNS rewrite

"New proxy host" on the proxy hosts page: names, where NPM forwards to, certificate
(default: the main certificate; it must cover every name and be one for servers), options (force SSL, HTTP/2,
HSTS, block exploits and websockets on by default; HSTS for subdomains is never set),
access list (if the NPM user may read them). ProxyKeep checks the form before NPM sees it,
reads the new host back and removes it again if NPM did not store it as sent or its nginx
test failed. Then, per name, it adds the rewrite `name → REWRITE_TARGET` in AdGuard,
unless that entry is already there, the name already reaches NPM (e.g. through a
wildcard), or an own entry with another answer exists (left alone, shown in the result).
Every change is logged under "Runs". Wildcard names are not supported here.

The **DNS comparison** offers one button per row where the finding has a clear repair:
create the missing rewrite (also an internal one for a name that resolves to a public
address), point a rewrite that names NPM's address at the rewrite target, switch a
disabled rewrite on, delete an orphaned rewrite (or create the proxy host it is missing).
Each button shows what will change before anything is written. Changes to hosts and
rewrites can be **undone** from "Runs" while the entry is still as ProxyKeep left it; a
created host is deleted together with the rewrites you tick.

## Certificate upload and switch

- **Upload** (on "Certificates"): certificate, chain and private key as text, or "choose
  a file" (a file with key and certificates is split into the fields; the file itself is
  never sent). Checked before NPM sees anything: exactly one key without a password, RSA
  from 2048 bits or EC P-256/P-384, matching the certificate; valid now; a certificate
  for servers (key usage and extended key usage, by OpenSSL's rule); the chain leads
  to a trusted CA (see below). A whole `fullchain.pem` may go into one field: the chain
  goes to NPM in the right order, a root at the end is left out. ProxyKeep keeps the key
  in memory only – never in its database, a log or a file. The new entry is read back;
  if anything fails after NPM created it, it is deleted again. Then the preview of the
  switch opens.
- **Clean-up:** own certificates that have expired (according to the certificate) and
  that no proxy host uses can be deleted. Valid ones stay until they expire – they are
  the way back for an undo. NPM refuses while a redirection host, 404 host or stream
  uses the certificate, and it only marks the entry deleted: its files, private key
  included, stay on the NPM host in `/data/custom_ssl/npm-<id>/` – delete that folder by
  hand.
- **Preview:** from the certificate most hosts use to the one that passes every check and
  lives longest (both can be changed). The new certificate must be valid now, valid
  longer than the old one, one for servers, and its chain must lead – by name and signature – to a CA the
  container trusts: the system CAs, plus your own CA from `EXTRA_CA_FILE`. Hosts whose
  names it does not cover cannot be chosen; hosts with an nginx error are not chosen by
  default.
- **Run:** host by host, the probe host first, hosts carrying the name you opened
  ProxyKeep under last. Each host is logged before NPM is asked, NPM gets nothing but the
  new certificate id, and the host is read back if the answer is not clean. After the
  first host ProxyKeep asks NPM over TLS which certificate it serves for that name
  (`NPM_TLS_PROBE`). At the first error that host is put back and the run stops. The run
  goes on in the background; its page refreshes itself.
- **Undo:** puts back every host of a run that is on its new certificate right now;
  hosts changed since are left alone.
- **History:** every run with every host, and every upload and deletion, never deleted.
  One run at a time, also across containers on the same database.

Tested against NPM 2.17.1: the CI reads from a real NPM of that version, uploads a
certificate through ProxyKeep, switches two hosts there and back, and deletes expired
certificates. AdGuard Home is replaced by a stand-in shaped after answers measured
on a live installation; reading rewrites was tried on AdGuard Home v1.0.0, and the CI
creates hosts in a real NPM 2.17.1 and writes rewrites to a real AdGuard Home v1.0.2.

## Targets outside NPM

Services outside NPM can get the same certificate: a service that must stay reachable
while NPM restarts, or one that is not behind NPM at all. There are two ways, side by side on
the page "Targets": an agent on the target that fetches it, or a push over SSH. The agent is
quicker to set up; SSH suits a target that must not open connections to ProxyKeep or has no
root access for the agent.

### Agent targets

On "Targets" choose "New target with an agent" and say what shall happen there: write files and
reload a service, or run the service's own receiving command. The next page shows one line to
paste on the target in a root shell (`sudo -i`; not with `sudo` in front of the line, or other
users of that machine could read the code). It installs the agent, connects it and starts a timer;
the page goes on by itself once the target is connected.

- **The target needs** Linux, root, `curl`, Python 3.9 or newer as `/usr/bin/python3`, systemd or a
  running cron, and a way to ProxyKeep on port 8439 (`compose.yaml` maps it; open it in the
  firewall for the targets only).
- **Address:** the name or address of the Docker host, not that of a proxy in front of
  ProxyKeep. The page proposes the one in your browser's address bar; `AGENT_ADDRESS` sets it.
- **The line** holds a code that works for one hour and one target, and the checksum of
  ProxyKeep's key: curl and the agent talk to nobody else. So it needs no certificate of a CA on this port.
- **The agent** asks every five minutes. It gives chain and key to the
  [receiver](#ssh-targets) that comes with it, or to your command, as root on stdin (contract in
  `docs/design.md`, "Stage 3b"), and reports the answer. Put no password into the command.
- **Until the target has fetched it**, a certificate waits with its key under `/data/agents`, encrypted so
  that only the token on that target opens it. ProxyKeep forgets it once the target has confirmed it,
  a newer one replaces it, you withdraw it on the page of the target or it expires. After an error the target tries again later by itself.
- **Changed settings and a new agent version** reach the target when you paste a new line there.
  ProxyKeep never updates the agent by itself and a delivery never carries a command.
- **On the target:** `proxykeep-agent run` asks at once, `status` shows what is set up, `remove`
  takes one target away, `uninstall` all of it. Installed certificates stay.
- **A target not heard of for a day** shows on the overview, and so does a certificate that did not arrive.

### SSH targets

ProxyKeep pushes chain and key to these over SSH; the receiving side is a small command on the
target that sshd runs as a forced command (contract in `docs/design.md`, "Stage 3b").

- **Client key:** one Ed25519 key without passphrase for all targets, from
  `SSH_KEY_FILE` (see `secrets/README.md`). The page "Targets" shows its public key
  and the line for the receiver's `authorized_keys`:

      from="<address ProxyKeep connects from>",restrict,command="<receiving command>" ssh-ed25519 AAAA… proxykeep

  Behind Docker's NAT the address is the Docker host's; set it as `SSH_SOURCE`.
- **Setup block:** the page of a target (and the page that asks to confirm its host key)
  shows one block to paste on the target as root. It prints the fingerprints of the host
  keys and enters that line into the user's `~/.ssh/authorized_keys` (sshd's default place)
  – replacing earlier lines of ProxyKeep (the same key, or a key whose comment is
  `proxykeep`), leaving all others alone. It asks nothing and can run again, for example
  after a new client key. It changes nothing while the receiving command is not installed,
  and without `SSH_SOURCE` until the address has been entered in the block.
- **Receiver:** a service that has no receiving command of its own uses
  [`proxykeep/target/proxykeep-receive`](proxykeep/target/proxykeep-receive): one file for the target, Python
  3.9 or newer and nothing else. The target's page shows a block that installs the file of
  your version (checked against its SHA-256) and writes `/etc/proxykeep-receive.conf`; enter
  where certificate and key go, owner and modes, the names it must cover and the reload
  command, then run `proxykeep-receive --check`. It checks what arrives (key, chain, dates,
  names, not older than the installed one), replaces the files, keeps the previous ones as
  `*.prev` and runs the reload. If the reload fails the new files stay, the answer is red,
  and pushing again runs the reload again. A certificate that ends before the installed one
  is refused (except a self-signed placeholder); by hand
  `cat fullchain.pem privkey.pem | proxykeep-receive --force` installs it.
- **Targets:** name, address, port, user and the host key. Left empty, ProxyKeep reads
  the host key the target presents and shows its fingerprint to confirm; or paste the
  key from `/etc/ssh/ssh_host_*_key.pub`. Afterwards any other host key is refused.
  Address, port and host key stay fixed; for a new one remove the target and add it again.
- **Pushing:** the upload form lists the targets, ticked by default as set per target.
  Once NPM has the certificate, chain and key go to the ticked targets in the background,
  one after another; the switch page links to the result. A pair a target cannot take
  (too large, RSA above 4096 bits, …) is refused before anything goes to NPM.
- **Result per target:** green (`ok`, `unchanged`), red (refused, error on the target,
  another host key, key not accepted – a person must look) or yellow (not reachable, no
  answer within 75 s, connection lost, "try again later", ProxyKeep stopped meanwhile).
  Nothing is retried automatically: the key is gone once the push ends. The page
  "Targets" lists recent pushes and marks targets whose last confirmed certificate is
  older than NPM's main certificate.
- **Push again** ("Send to targets", or "Send" at a target): certificate, chain and key
  once more, the same checks as an upload, nothing goes to NPM.
- ProxyKeep uses only that key and the pinned host key: no agent, no `~/.ssh/config`, no
  `known_hosts` file, no forwarding. It asks the target for the command `false`, so a
  target without a forced command never feeds the key to a shell. The key is held in
  memory for the push only – never in the database, a log or a file.

## Order a certificate (ACME)

New in v0.4: tried against a test CA and, once, a commercial one. ProxyKeep orders a certificate from a CA that speaks
ACME with external account binding, proves the domain with TXT records in your public zone
(DNS provider so far: IONOS) and fetches the result, also if the CA needs hours for it.

1. Set `ACME_DIRECTORY`, the secret `ACME_KEY_SECRET_FILE`, `ACME_DNS_PROVIDER` with its API key,
   and `ACME_NAMES` (see [Configuration](#configuration); `.env.example` and `compose.yaml` have
   the lines), and start the container again.
2. **Orders → Set up** shows what is still missing. Create the account at the CA there: enter the
   two EAB values from your customer account (used once, not stored) and accept the CA's terms. Then
   try the DNS provider. If another ACME client got the certificate before, see below instead. The
   same on the command line: `proxykeep acme-register --accept-terms` (EAB values from
   `ACME_EAB_KID` and `ACME_EAB_HMAC`), `proxykeep acme-dns-test example.org`, `proxykeep check`.
3. **Orders → Order now.** The page shows each step; the order goes on in the background, also
   after a restart. From 20 days before the certificate in use ends one starts by itself.
4. **Put into NPM**, with a click, and to the ticked targets; then switch the hosts as after an
   upload.

**Without a click:** with `ACME_ROLLOUT=auto` ProxyKeep does step 4 by itself once the
certificate in use ends within `ACME_RENEW_DAYS`: into NPM, all its proxy hosts (one first, with the
TLS probe) and those an earlier roll-out left on an older certificate, then the targets that are ticked by default. It stops at the first
error, puts that host back and tries again later; the overview says how it went. Undo works as after
any switch, and what you undo or stop stays that way. Do not let another tool switch certificates in
NPM at the same time.

**Another ACME client had the certificate before (certbot, for example).** Some CAs take each
EAB value for one registration only ("EAB signed with invalid or wrong key"), and give a bought
certificate only to the account that ordered it first ("No available certificate found for the
requested domain(s)"). Then let ProxyKeep use that account: paste its key under **Orders → Set
up**, or hand it over on stdin. certbot's is `accounts/<CA>/directory/<id>/private_key.json` below
its configuration folder:

```sh
docker compose exec -T proxykeep proxykeep acme-import-account < private_key.json
```

If ProxyKeep has an account key for this CA already, tick the box or add `--replace`; the old key is kept beside the
new one. The other client goes on working, but do not let both order the same certificate. Whoever
has the key can order certificates in your name, so do not leave copies of it around.

A bought certificate ordered again in the middle of its period is often only a re-issue with
the old expiry; the page says so. Do not revoke the old certificate then: it is the one in use.
The new key lies encrypted under `/data/acme` until the certificate is in NPM (with targets outside NPM
up to seven days longer) and is then deleted.

## Why

NPM can store a custom certificate, but every proxy host has to be switched to it by
hand, with no check and no way back. With certificate lifetimes going down to 100 days
from March 2027, someone with a bought wildcard certificate does that about four times a
year. ProxyKeep is meant for home labs and small companies with NPM, an internal DNS
server and their own domain.

## Quick start

```sh
mkdir proxykeep && cd proxykeep
curl -fsSLO https://raw.githubusercontent.com/gitbuhose/proxykeep/v0.4.0/compose.yaml
curl -fsSL https://raw.githubusercontent.com/gitbuhose/proxykeep/v0.4.0/.env.example -o .env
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

**HTTPS (recommended):** put a certificate for ProxyKeep's host name (with its chain) and
its key into `secrets/tls_cert` and `secrets/tls_key` (`chown 10001 secrets/tls_key &&
chmod 600 secrets/tls_key`), uncomment the TLS lines in `compose.yaml` and restart; then
open `https://<docker-host>:8080/`. A certificate from your own CA or your wildcard
certificate both work. ProxyKeep reads the files at start, so restart it after renewing
them; it warns 21 days before the certificate expires. After switching to HTTPS, sign out
once: that ends the sessions whose cookie was set without the `Secure` flag.

With a MySQL container in the same stack, also fetch `compose.mysql.yaml`, add
`secrets/db_password` and `secrets/db_root_password`, and start with
`docker compose -f compose.yaml -f compose.mysql.yaml up -d`.

## Where NPM runs

ProxyKeep signs in to NPM's admin port (81, plain HTTP) with the password of its NPM
user, and an upload sends the private key the same way. Where NPM runs decides how that
connection is protected.

**NPM on the same Docker host (recommended):** put ProxyKeep into NPM's Docker network.
Find the network and fetch `compose.npm.yaml`:

```sh
docker inspect <npm container> --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}'
curl -fsSLO https://raw.githubusercontent.com/gitbuhose/proxykeep/v0.4.0/compose.npm.yaml
```

Set `NPM_NETWORK=<that network>` and `NPM_URL=http://<npm container name>:81` in `.env`
and start with `docker compose -f compose.yaml -f compose.npm.yaml up -d`; with
`COMPOSE_FILE=compose.yaml:compose.npm.yaml` in `.env`, a plain `docker compose up -d` or
`pull` uses both files. The traffic stays inside the host and the TLS probe of a switch
goes to `<npm container name>:443` by itself. For a container name without a dot
ProxyKeep raises no clear-text warning, only notes the assumption that it is a container
in the same Docker network. Every other container in NPM's network can reach ProxyKeep at
`proxykeep:8080` as well (behind its sign-in), and it shares the network with the
clear-text traffic between ProxyKeep and NPM: a container with Docker's default
`NET_RAW` capability could redirect it to itself. If other services sit in NPM's network,
give NPM and ProxyKeep a network of their own – `docker network create npm-admin`,
`docker network connect npm-admin <npm container>`, then `NPM_NETWORK=npm-admin`. `NPM_URL=http://<host address>:81` works
too and does not leave the host either, but ProxyKeep cannot tell an address of its own
host from any other and warns about clear text.

**NPM on another host:** `NPM_URL=http://<npm host>:81` works without anything else, and
the clear-text warning is right: the password and uploaded keys cross the network.
Protect the connection in one of two ways, and let only ProxyKeep's host reach port 81:

- **HTTPS for NPM's admin interface:** a proxy host in NPM for its own admin port with a
  certificate, then `NPM_URL=https://<that name>`. ProxyKeep checks the certificate
  (`NPM_TLS_VERIFY`; an own CA in `EXTRA_CA_FILE`). Switch that proxy host in a run of its
  own, after the others went well: if its new certificate failed, ProxyKeep would lose
  its way into NPM.
- **A network only the two hosts share** (VLAN, VPN, WireGuard).

**AdGuard Home** works the same way. Its password goes with every request (HTTP basic
auth): on the same host a shared Docker network, as above with AdGuard's network, or the
host address; on another host AdGuard's own HTTPS (*Settings → Encryption settings*) or a
proxy host in NPM, then `ADGUARD_URL=https://…`.

## Important

- **Reach ProxyKeep directly on its port, not through NPM.** A certificate that went
  wrong would otherwise lock you out of the very tool that fixes it.
- **Without HTTPS everything crosses the network in clear text:** your password, the
  session cookie and an uploaded private key from the browser to ProxyKeep, and NPM's
  password and the same key from ProxyKeep to NPM (NPM's admin port 81 speaks plain HTTP).
  Give ProxyKeep its own certificate (`TLS_CERT_FILE`, `TLS_KEY_FILE`, see Quick start),
  and put ProxyKeep and NPM into one Docker network so `NPM_URL` can be
  `http://<npm container name>:81` and the traffic never leaves the host (see
  [Where NPM runs](#where-npm-runs)). ProxyKeep warns
  on the overview, the connection page and in its log about every connection that carries
  passwords or keys unprotected. Loopback counts as local; a host name without a dot is
  taken for a container in the same Docker network, which the connection page states as an
  assumption (a LAN device reached by a short name would cross the network). A MySQL
  server on another host needs TLS too (`?ssl_ca=…` in `DATABASE_URL`): its connection
  carries the database password and the stored password hash.
- **Do not expose ProxyKeep to the internet.** It can change your proxy, your DNS and
  your certificates.
- **Give ProxyKeep its own host name and set `ALLOWED_HOSTS` to it.** Browsers send a
  cookie to every port of a host name, so a neighbouring application on the same name
  could receive ProxyKeep's session cookie. `ALLOWED_HOSTS` also refuses requests that
  reach ProxyKeep through a foreign name (DNS rebinding).
- **`APP_SECRET` and backups of `/data` are worth as much as your password:** whoever has
  the secret can sign a session cookie. Keep `.env` at mode 600 (or use
  `APP_SECRET_FILE`) and store backups of the volume privately.
- **Give ProxyKeep its own NPM user**, not an administrator: permissions "Proxy Hosts" and
  "Certificates" set to *manage*, visibility *All Items*; "Access Lists" *view* if new
  hosts should get an access list. A user created in NPM's
  interface has **no password** until you set one (⋮ menu → *Set Password*); until then
  NPM refuses its sign-in. Changed permissions apply at once, ProxyKeep needs no restart.
  Accounts with two-factor sign-in cannot be used through the API.
- **AdGuard Home drops DNS queries above `ratelimit` (default 20 per second and /24)**
  without an answer. ProxyKeep stays below that, but other clients in the same subnet
  count as well; names that time out show as "not checked".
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
- **Connections that send nothing are closed.** A connection has 10 seconds to send the
  head of a request, at most 128 wait for one at a time (one more closes the oldest), and
  an answer is cut when the client takes nothing of it for 30 seconds. This keeps a
  client that only opens connections from blocking the interface for everyone; it is no
  protection against a flood from many sides, which is one more reason not to expose
  ProxyKeep. At start ProxyKeep raises its limit of open files to what the container
  allows; if you set `ulimits: nofile` yourself, keep it at 4096 or more.
- **Your own TLS proxy in front of ProxyKeep** (not the NPM it manages) works with
  `COOKIE_SECURE=true`, but ProxyKeep then sees the proxy as the client address for
  everyone: the sign-in brake slows all users down together, and the log names the proxy.
  ProxyKeep's own HTTPS avoids that.

## Configuration

Everything is set through environment variables; [`.env.example`](.env.example) lists
them all with comments. Passwords can be given as files (`NPM_PASSWORD_FILE`,
`ADGUARD_PASSWORD_FILE`, `DATABASE_PASSWORD_FILE`, `APP_SECRET_FILE`,
`ADMIN_PASSWORD_HASH_FILE`, `ACME_KEY_SECRET_FILE`, `ACME_EAB_KID_FILE`, `ACME_EAB_HMAC_FILE`,
`IONOS_API_KEY_FILE`), which is how `compose.yaml` passes them in.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NPM_URL`, `NPM_USER` | – | NPM admin URL (port 81) and the ProxyKeep user's e-mail |
| `NPM_NETWORK` | – | only for `compose.npm.yaml`: the Docker network of the NPM container ([Where NPM runs](#where-npm-runs)) |
| `NPM_TLS_VERIFY` | `true` | check NPM's certificate when `NPM_URL` is `https://` (system CAs plus `EXTRA_CA_FILE`) |
| `NPM_TLS_PROBE` | host of `NPM_URL`, port 443 | where the TLS probe of a switch connects (`host:port`), or `off` |
| `EXTRA_CA_FILE` | – | PEM file with your own CA(s), trusted besides the system CAs in the chain check and for HTTPS to NPM, AdGuard and the ACME CA, not to the public DNS provider (certificates need key identifiers, as Python checks strictly; read at start) |
| `ALLOWED_HOSTS` | – | comma-separated host names (or addresses) ProxyKeep answers to, `*.` allowed; others get 400. Loopback stays allowed for the health check |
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
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | – | serve HTTPS: certificate (PEM, may hold the chain) and its key (PEM, no password); both or neither |
| `AGENT_PORT` | `8439` | port in the container where [agents](#agent-targets) fetch their certificate, HTTPS with a certificate of its own; open only while there is such a target; `0` = off |
| `AGENT_ADDRESS` | – | how those targets reach ProxyKeep, `host` or `host:port` (the Docker host and the port it maps); without it the page proposes the browser's address |
| `SSH_KEY_FILE` | – | Ed25519 private key without passphrase for [SSH targets](#ssh-targets), readable for user 10001; without it pushing over SSH is off |
| `SSH_SOURCE` | – | address ProxyKeep connects from, as an SSH target sees it (behind Docker's NAT the Docker host's); several addresses or networks comma-separated; only for `from=` in the setup block |
| `ACME_DIRECTORY` | – | directory URL of an ACME CA (`https://`), see [Order a certificate](#order-a-certificate-acme) |
| `ACME_KEY_SECRET` | – | encrypts the ACME keys under `/data/acme` (at least 32 random characters, e.g. `openssl rand -hex 32`; its file must not lie under `/data` nor in the same backup); without it ACME is off |
| `ACME_EAB_KID`, `ACME_EAB_HMAC` | – | external account binding from the CA's customer account, only for the registration with `proxykeep acme-register` (the set-up page asks for them); both or neither |
| `ACME_EMAIL` | – | contact address of the ACME account |
| `ACME_DNS_PROVIDER` | `none` | who serves your public zone, for the TXT records that prove a domain to the CA: `ionos` or `none`. `proxykeep acme-dns-test example.org` adds two such records and deletes them again |
| `IONOS_API_KEY` | – | API key for `ACME_DNS_PROVIDER=ionos`, as `<public prefix>.<secret>`; it can change every zone of the account |
| `ACME_NAMES` | – | names of the certificate to order, comma-separated, e.g. `*.example.org,example.org` |
| `ACME_RENEW_DAYS` | `20` | days before the certificate in use ends from which an order starts by itself; `0` = only by hand. Keep it well below the lifetime of the certificates, or orders follow each other every three days |
| `ACME_ROLLOUT` | `click` | `auto`: the new certificate goes into NPM, onto the proxy hosts and to the targets by itself |
| `ACME_DNS_WAIT` | `120` | seconds between adding the TXT records and telling the CA to look |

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

MySQL 8.0 and newer work; the CI tests 8.4 (LTS) and `compose.mysql.yaml` uses it. MySQL 8.0
reached its end of life in April 2026 and gets no more fixes. MariaDB is not promised;
fixes for it are welcome.

ProxyKeep gives up on a MySQL server that cannot be reached within 10 seconds or that
does not answer a statement within 60 (also the first one after connecting; a request
can meet that limit twice). Other
limits go into the URL, for example `?read_timeout=120&write_timeout=120`; keep them at
5 seconds or more.

### Command line

```sh
docker compose exec proxykeep proxykeep db-status      # schema version
docker compose exec proxykeep proxykeep check          # connection test
docker compose exec proxykeep proxykeep set-password   # new password (ends all sessions)
docker compose run --rm proxykeep proxykeep hash-password   # hash for ADMIN_PASSWORD_HASH
```

## Image

`ghcr.io/gitbuhose/proxykeep` for `linux/amd64` and `linux/arm64`. Tags: `edge` (main),
and from the first release `1.2.3`, `1.2`, `1` and `latest` (no major tag while the
version starts with 0; a release candidate such as `0.1.0-rc.1` gets only its own tag).
Pin a version rather than `latest`. The image runs as user 10001, writes only to `/data`, works with a read-only
root file system and ships a build provenance and SBOM.

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[web,mysql,dev]'
.venv/bin/pytest
.venv/bin/ruff check .
```

CI on Python 3.15 (the image's version) and the image itself install the pinned,
hash-checked versions from `requirements*.txt`. After changing dependencies in
`pyproject.toml`, run `python tools/lock.py update` (needs `uv`, part of the `dev`
extra); `python tools/lock.py check` is what CI runs.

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
`proxykeep/web/static/vendor/bootstrap-LICENSE.txt`) and the fonts Bricolage Grotesque,
Space Grotesk, JetBrains Mono, IBM Plex Sans, IBM Plex Mono, Archivo and DM Mono (each under
the SIL Open Font License, `proxykeep/web/static/fonts/OFL-*.txt`).
