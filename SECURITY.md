# Security policy

ProxyKeep can change reverse proxy hosts, DNS entries and certificates, and it handles
private keys. Security reports are taken seriously.

## Reporting a vulnerability

Please do **not** open a public issue. Use GitHub's private vulnerability reporting
instead: on the repository page, *Security* → *Report a vulnerability*. You will get an
answer within a week.

Please include the version (or image tag), how ProxyKeep is deployed, and the steps to
reproduce.

## Supported versions

Until version 1.0, only the newest release and `main` receive fixes.

## Design rules that reports can be checked against

- Private keys never go into the database, a log or onto the disk in a form that a copy of
  `/data` opens (two exceptions, encrypted: `docs/design.md`, stages 3d and 4).
- Responses from NPM are never logged or shown raw (they can contain private keys).
- Credentials come only from environment variables or `*_FILE` secret files.
- Every request that changes data needs a signed-in session (or, for sign-in and setup, a
  pre-sign-in cookie), a per-form token and a matching `Origin` (or `Referer`) header. The
  only exceptions are the language switch, which sets a cookie and nothing else,
  `?fresh=1` on the DNS page, which only empties the resolver cache, and signing out
  without a session, which needs the matching origin but no token and only deletes the
  cookie.
- Request bodies must be URL-encoded forms, small (64 KiB; the certificate upload more,
  but only with a signed session) and complete within 15 seconds, and only so many are
  read at a time; this is checked before any route.
- A connection gets 10 seconds to send a complete request head, counted from its start or
  from the answer before, and a TLS handshake as long; at most 128 connections wait for a
  request at a time; an answer is cut when the client takes nothing of it for 30 seconds
  (over TLS the count can start up to 10 seconds late), and of the answers under that
  watch at most 64 may stand still at a time. This is checked before the app
  (`proxykeep/web/connguard.py`). A flood of new connections still costs service while it
  lasts; nothing is counted per client address.
- A certificate is uploaded, switched to or given to a new proxy host only if its key
  usage and extended key usage allow TLS server authentication (OpenSSL's rule); upload
  and switch hold the extended key usage of the CAs of its path to the same rule.
- Every answer of the app carries the security headers (Content-Security-Policy without
  inline scripts, `X-Frame-Options: DENY`, `nosniff`), error answers included. uvicorn's
  own answer to a malformed request comes before the app and is the one exception.
- Failed sign-ins are slowed down per address and per user name; signing out ends all
  sessions of the account.
- The container runs as an unprivileged user and writes only to `/data`.
- Connections that carry passwords or keys in clear text are shown as a warning (overview,
  connection page, start-up log): ProxyKeep itself without `TLS_CERT_FILE`, and NPM or
  AdGuard over `http://` to a host that is not loopback or a Docker container name, or over
  `https://` without certificate check.
