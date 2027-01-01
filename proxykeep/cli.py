# SPDX-License-Identifier: GPL-3.0-or-later
"""Command line: `proxykeep <command>`. In the container:

    docker compose exec proxykeep proxykeep db-status

Commands:
    serve          run the web application (the container's default command)
    migrate        apply missing database migrations (also with DB_MIGRATE=off)
    db-status      show the schema version; exit code 3 if it is older than the code
    hash-password  print a hash for ADMIN_PASSWORD_HASH (password from the terminal or stdin)
    set-password   set the password of an account in the database (creates it if missing)
    check          run the connection test against NPM, the DNS provider, the ACME CA and the agents' port
    acme-dns-test  add two TXT records at _acme-challenge.<name>, look them up, delete them again
    acme-register  create the account at the ACME CA (once; needs --accept-terms)
    acme-import-account  use the account another ACME client registered (its key from stdin)
    healthcheck    exit 0 if the web application answers on LISTEN_PORT, over HTTPS when TLS is on
    version        print the version
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from proxykeep import __version__, config, logsetup

EXIT_CONFIG, EXIT_SCHEMA = 2, 3


def _read_password(confirm: bool) -> str:
    if sys.stdin.isatty():
        pw = getpass.getpass("Password: ")
        if confirm and getpass.getpass("Repeat: ") != pw:
            raise SystemExit("passwords do not match")
        return pw
    return sys.stdin.readline().rstrip("\r\n")


def _engine(settings: config.Settings):
    from proxykeep.db.engine import make_engine
    return make_engine(settings.database_url, settings.database_password)


def cmd_serve(settings: config.Settings, _args) -> int:
    import logging

    import uvicorn

    from proxykeep import transport
    from proxykeep.web import connguard
    from proxykeep.web.app import create_app
    log = logging.getLogger("proxykeep")
    ssl: dict[str, str] = {}
    if settings.tls_enabled:
        info = transport.check_tls_files(settings.tls_cert_file, settings.tls_key_file)
        ssl = {"ssl_certfile": settings.tls_cert_file, "ssl_keyfile": settings.tls_key_file}
        log.info("serving HTTPS with the certificate for %s, valid until %s (restart after renewing it)",
                 info.subject, info.not_after.strftime("%Y-%m-%d"))
        cert_hint = transport.certificate_hint(info)
        if cert_hint is not None:
            log.warning("%s", transport.LOG_TEXT[cert_hint.key] % cert_hint.params)
        if transport.key_file_too_open(settings.tls_key_file):
            log.warning("TLS_KEY_FILE is readable for every user of the host: chown 10001 and chmod 600")
    app = create_app(settings)
    for hint in transport.hints(settings):
        (log.info if hint.level == "info" else log.warning)("%s", transport.LOG_TEXT[hint.key] % hint.params)
    before, now = connguard.raise_file_limit()
    if now != before:
        log.info("limit of open files raised from %d to %d", before, now)
    uvicorn.run(app, host=settings.listen_host, port=settings.listen_port, log_config=None, access_log=True,
                proxy_headers=False, server_header=False, http=connguard.protocol(), ws="none",
                loop="proxykeep.web.connguard:new_loop", **ssl)
    return 0


def cmd_migrate(settings: config.Settings, _args) -> int:
    from proxykeep.db import migrate
    engine = _engine(settings)
    applied = migrate.migrate(engine)
    have, want = migrate.status(engine)
    print(f"applied: {', '.join(map(str, applied)) or 'nothing'}; schema version {have} (code knows {want})")
    return 0


def cmd_db_status(settings: config.Settings, _args) -> int:
    from proxykeep.db import migrate
    engine = _engine(settings)
    have, want = migrate.status(engine)
    print(f"database: {engine.dialect.name}; schema version {have}; code knows {want}")
    return EXIT_SCHEMA if have < want else 0


def cmd_hash_password(_settings, _args) -> int:
    from proxykeep.web import auth
    try:
        print(auth.hash_password(_read_password(confirm=True)))
    except auth.AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_set_password(settings: config.Settings, args) -> int:
    from proxykeep.db import migrate
    from proxykeep.web import auth
    name = args.user or settings.admin_user
    if not config.USER_RE.match(name):
        print("error: invalid user name", file=sys.stderr)
        return 1
    engine = _engine(settings)
    migrate.ensure(engine, settings.db_migrate)
    try:
        pw_hash = auth.hash_password(_read_password(confirm=True))
    except auth.AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    with engine.begin() as conn:
        try:
            auth.refuse_other_spelling(conn, name)
        except auth.AuthError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if auth.set_password_hash(conn, name, pw_hash):
            print(f"password of {name!r} changed; all its sessions have ended")
        else:
            auth.create_account(conn, name, pw_hash)
            print(f"account {name!r} created")
    if settings.admin_password_hash and name == settings.admin_user:
        print("note: ADMIN_PASSWORD_HASH is set and will replace this password at the next start", file=sys.stderr)
    return 0


def cmd_check(settings: config.Settings, _args) -> int:
    from proxykeep.providers import npm
    from proxykeep.providers.dns import adguard
    from proxykeep.web.i18n import Translator
    tr = Translator()
    checks = []
    if settings.npm_configured:
        checks += npm.check(settings.npm_url, settings.npm_user, settings.npm_password, verify=settings.npm_verify)
    else:
        print("npm: not configured")
    if settings.adguard_configured:
        checks += adguard.check(settings.adguard_url, settings.adguard_user, settings.adguard_password,
                                settings.rewrite_target, verify=settings.adguard_verify)
    elif settings.dns_provider != "none":
        print("dns: not configured")
    for c in checks:
        print(f"{c.state.upper():8} {c.area:4} {c.name:12} {tr.t('en', c.detail, **c.params)}")
    failed = any(c.state == "fail" for c in checks)
    if settings.ssh_key_file:
        from proxykeep import sshpush
        try:
            key = sshpush.load_client_key(settings.ssh_key_file)
            print(f"{'OK':8} {'ssh':4} {'client_key':12} Ed25519, {key.fingerprint}")
            print(f"{'INFO':8} {'ssh':4} {'source':12} {settings.ssh_source or 'SSH_SOURCE is not set'}")
        except sshpush.ClientKeyError as exc:
            failed = True
            print(f"{'FAIL':8} {'ssh':4} {'client_key':12} "
                  f"{tr.t('en', f'targets.key.err.{exc.code}', file=settings.ssh_key_file)}")
    else:
        print("ssh: not configured (SSH_KEY_FILE)")
    from proxykeep.agents import check as agents
    for state, name, text in agents.lines(settings) or []:
        failed = failed or state == agents.FAIL
        print(f"{state.upper():8} {'agent':5} {name:11} {text}")
    if settings.acme_configured:
        from proxykeep.acme import account
        for c in account.check(settings):
            failed = failed or c.state == "fail"
            print(f"{c.state.upper():8} {c.area:4} {c.name:12} {tr.t('en', c.detail, **c.params)}")
    elif settings.acme_directory:
        print("acme: off (ACME_KEY_SECRET is not set)")
    else:
        print("acme: not configured (ACME_DIRECTORY)")
    if settings.acme_configured or settings.acme_dns_provider != "none":
        from proxykeep.providers import txt
        for c in txt.check(settings):
            failed = failed or c.state == "fail"
            print(f"{c.state.upper():8} {c.area:4} {c.name:12} {tr.t('en', c.detail, **c.params)}")
    return 1 if failed else 0


def _fail(text: str) -> int:
    print(f"error: {text}", file=sys.stderr)
    return 1


def _acme_failed(exc: Exception) -> int:
    from proxykeep.acme.keystore import KeyStoreError
    from proxykeep.web.i18n import Translator
    if isinstance(exc, KeyStoreError):
        return _fail(Translator().t("en", f"detail.acme.key_{exc.code}"))
    problem = getattr(exc, "problem", None)
    if problem is not None:
        return _fail(f"the CA refused ({problem.type or 'no type'}): {problem.detail}")
    return _fail(Translator().t("en", f"err.{exc.kind}", status=exc.status or ""))


def cmd_acme_register(settings: config.Settings, args) -> int:
    from proxykeep.acme import account
    from proxykeep.acme.keystore import KeyStoreError
    from proxykeep.providers import ProviderError
    if not settings.acme_configured:
        raise config.ConfigError("set ACME_DIRECTORY and ACME_KEY_SECRET first")
    try:
        result = account.register(settings, accept_terms=args.accept_terms)
    except account.TermsNotAccepted as exc:
        return _fail(f"the CA asks to accept its terms ({exc.terms or 'it names no address for them'}); "
                     "read them, then run this again with --accept-terms")
    except account.BindingMissing:
        return _fail("this CA wants an external account binding: set ACME_EAB_KID and ACME_EAB_HMAC")
    except (KeyStoreError, ProviderError) as exc:
        code = _acme_failed(exc)
        if settings.acme_eab_kid and getattr(exc, "type", None) == "unauthorized":
            print("note: some CAs take each external account binding for one registration only; if another ACME "
                  "client used this one, create a new one or take its account over with acme-import-account",
                  file=sys.stderr)
        return code
    print(f"ACME account {'created' if result.created else 'exists already'}, status {result.status}")
    if settings.acme_eab_kid and result.status == "valid":
        print("ACME_EAB_KID and ACME_EAB_HMAC are no longer needed; remove them from the configuration")
    return 0 if result.status == "valid" else 1


KEY_TEXT = {
    "no_key": "this is no private key (a JWK like certbot's private_key.json, or PEM)",
    "encrypted": "the key has a password; ProxyKeep needs it without one",
    "kind": "an account key must be RSA with 2048 to 4096 bits or EC P-256",
}


def cmd_acme_import_account(settings: config.Settings, args) -> int:
    """The key comes from stdin only: an argument would show up in the process list and the
    shell's history, a file would lie around."""
    from proxykeep.acme import account, jws, worker
    from proxykeep.acme.keystore import KeyStoreError
    from proxykeep.db import migrate
    from proxykeep.providers import ProviderError
    if not settings.acme_configured:
        raise config.ConfigError("set ACME_DIRECTORY and ACME_KEY_SECRET first")
    if sys.stdin.isatty():
        text = getpass.getpass("Account key (JWK, one line): ").encode("utf-8", "replace")
        if text.lstrip().startswith(b"-----BEGIN"):
            return _fail("PEM has several lines; hand it over as a file: "
                         "docker compose exec -T proxykeep proxykeep acme-import-account < key.pem")
    else:
        text = sys.stdin.buffer.read(jws.MAX_KEY_TEXT + 1)
    try:
        key = jws.read_key(text)
    except jws.KeyTextError as exc:
        return _fail(KEY_TEXT[exc.code])
    engine = _engine(settings)
    migrate.ensure(engine, settings.db_migrate)
    try:
        result = account.adopt(settings, key, replace=args.replace, standstill=lambda: worker.standstill(engine))
    except account.OtherKey:
        return _fail("ProxyKeep has an account key for this CA already; run this again with --replace to use the "
                     "new one (the old key is kept beside it)")
    except account.NoSuchAccount:
        return _fail("the CA knows no account for this key; nothing was changed")
    except account.OrderRunning:
        return _fail("an order is running, and it belongs to the present account; wait for it or cancel "
                     "it, then try again")
    except account.JobBusy:
        return _fail("ProxyKeep's background job is at work; try again in a moment (up to three minutes after a "
                     "restart)")
    except (KeyStoreError, ProviderError) as exc:
        return _acme_failed(exc)
    if result.status != "valid":
        return _fail(f"the CA has closed this account ({result.status}); nothing was changed")
    print(f"ACME account in use, status {result.status}")
    if result.kept:
        print(f"the old key is kept, encrypted, as acme/{result.kept}")
    return 0


def cmd_acme_dns_test(settings: config.Settings, args) -> int:
    """Writes to the public zone, so only when somebody asks for it."""
    from proxykeep.acme.client import dns_name
    from proxykeep.providers import txt
    name = args.name.strip().lower().rstrip(".")
    record = dns_name(name)
    if not config.DOMAIN_RE.fullmatch(name) or len(record) > 253:
        print(f"error: {args.name!r} is not a domain name", file=sys.stderr)
        return 1
    provider = txt.open_provider(settings)
    if provider is None:
        raise config.ConfigError("set ACME_DNS_PROVIDER first")
    print(f"{provider.name}: two TXT records at {record}")
    done = False
    try:
        with provider:
            done = txt.trial(provider, record, print)
    finally:                      # also after Ctrl-C in the middle of the clean-up
        if not done:
            print(f"error: not everything went well; look at the provider whether TXT records are left at {record}",
                  file=sys.stderr)
    if done:
        print("all deleted again")
    return 0 if done else 1


COMMANDS = {
    "serve": cmd_serve, "migrate": cmd_migrate, "db-status": cmd_db_status, "hash-password": cmd_hash_password,
    "set-password": cmd_set_password, "check": cmd_check, "acme-register": cmd_acme_register,
    "acme-dns-test": cmd_acme_dns_test, "acme-import-account": cmd_acme_import_account,
}


def cmd_healthcheck() -> int:
    """Ask /healthz on LISTEN_PORT, without any proxy from the environment; over HTTPS when
    TLS_CERT_FILE is set (loopback: the certificate is not checked, its name will not match)."""
    import ssl
    import urllib.request
    port = os.environ.get("LISTEN_PORT", "8080").strip() or "8080"
    host = os.environ.get("LISTEN_HOST", "").strip()
    if host in ("", "0.0.0.0", "::"):  # noqa: S104 - wildcard: ask loopback
        host = "127.0.0.1"
    if not port.isdigit():
        return 1
    if ":" in host:
        host = f"[{host}]"
    handlers: list = [urllib.request.ProxyHandler({})]
    scheme = "http"
    if os.environ.get("TLS_CERT_FILE", "").strip():
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
        scheme = "https"
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(f"{scheme}://{host}:{port}/healthz", timeout=4) as resp:  # noqa: S310 - local URL
            return 0 if resp.status == 200 else 1
    except OSError:
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proxykeep", description="ProxyKeep " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "migrate", "db-status", "hash-password", "check", "healthcheck", "version"):
        sub.add_parser(name)
    sp = sub.add_parser("set-password")
    sp.add_argument("--user", help="account name (default: ADMIN_USER)")
    ar = sub.add_parser("acme-register")
    ar.add_argument("--accept-terms", action="store_true", help="you have read and accept the terms of the CA")
    im = sub.add_parser("acme-import-account")
    im.add_argument("--replace", action="store_true", help="use it instead of the account key that is here already")
    dt = sub.add_parser("acme-dns-test")
    dt.add_argument("name", help="a domain name in a zone of ACME_DNS_PROVIDER, e.g. example.org")
    args = parser.parse_args(argv)

    if args.command == "version":
        print(__version__)
        return 0
    if args.command == "healthcheck":
        return cmd_healthcheck()
    os.umask(0o077)       # database, WAL files and app_secret readable only by the service user
    logsetup.setup()
    if args.command == "hash-password":
        return cmd_hash_password(None, args)
    try:
        settings = config.load()
        return COMMANDS[args.command](settings, args)
    except config.ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except ValueError as exc:
        from proxykeep.web.auth import AuthError, SpellingError
        if isinstance(exc, AuthError):            # a mangled ADMIN_PASSWORD_HASH, or ADMIN_USER in another spelling
            variable = "ADMIN_USER" if isinstance(exc, SpellingError) else "ADMIN_PASSWORD_HASH"
            print(f"configuration error: {variable}: {exc}", file=sys.stderr)
            return EXIT_CONFIG
        raise
    except Exception as exc:
        from proxykeep.db.migrate import SchemaOutdated
        if isinstance(exc, SchemaOutdated):
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_SCHEMA
        raise
