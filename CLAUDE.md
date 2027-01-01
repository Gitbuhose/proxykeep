# Working on ProxyKeep

- Code, comments, commit messages and docs in the repository are in English, plus a short
  `README.de.md`. The web interface is English and German (`proxykeep/web/locales/`, both
  files always have the same keys). Discussion with the maintainer happens in German.
- ProxyKeep is an independent implementation. Do not copy code from other tools
  (PlugNPiN, npm-dns-sync, adguardhome-sync, ...); they may only serve as a list of known
  problems. From the maintainer's HomeKeep module, logic and measurements are taken over,
  no code.
- Design, decisions and known NPM/AdGuard traps: `docs/design.md`. Keep it up to date.
- Stack: Python 3.12+, FastAPI, Jinja2, SQLAlchemy Core (no ORM), httpx. Bootstrap and
  JavaScript are vendored under `proxykeep/web/static/` – no Node, no CDN, no build step,
  no inline scripts or styles (the Content-Security-Policy forbids them).
- Database: SQLite by default, MySQL 8.0+ optional. Migrations only add (`CREATE TABLE IF
  NOT EXISTS`, `ALTER TABLE ... ADD`), one numbered file per database in
  `proxykeep/db/migrations/{sqlite,mysql}/`, same numbers in both; a file with an `ALTER`
  holds nothing else. Every change is tested against both databases. Times are stored as
  UTC.
- Secrets: private keys never go into the database, a log or onto the disk. Two
  exceptions (`docs/design.md`): the ACME account key and the key of a running order,
  encrypted with a secret from outside `/data` (stage 4); and a certificate's key that
  waits for an agent, encrypted so that only the target's token opens it (stage 3d). NPM answers are never logged or
  shown raw. Credentials only from environment variables or `*_FILE`.
- Measure first, then explain. Every fix gets a counter-check: the test must fail without
  the fix.
- No site-specific data in the repository: no real domains, IP addresses, host names,
  personal names or e-mail addresses, also not in commit messages. Use `example.org` and
  the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`.
  The GitHub owner `gitbuhose` in the image path is the one allowed exception. Real
  values stay in `~/.config/proxykeep/private.toml` (mode 600, table `[replace]` real
  value = placeholder); install the hooks once per clone:

      python3 tools/private.py install-hooks

- Work on feature branches, one pull request per section; merging to `main` only after
  the maintainer's OK.
