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

- Private keys never go into the database, a log or onto the disk.
- Responses from NPM are never logged or shown raw (they can contain private keys).
- Credentials come only from environment variables or `*_FILE` secret files.
- Every state-changing request needs a signed-in session, a per-form token and a matching
  `Origin` (or `Referer`) header.
- The container runs as an unprivileged user and writes only to `/data`.
