# SPDX-License-Identifier: GPL-3.0-or-later
"""The roll-out without a person (stage 4d) against a real NPM (CI job `npm-live`, prepared by
setup_npm.py). An order whose certificate has arrived is written into the table (the CA's part is
measured in test_acme_live.py); then one look of the background job brings it into NPM, onto the
proxy hosts of the main certificate with the TLS probe. Undo and deleting the certificate leave
NPM as it was."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from test_switch_live import ORIGIN, TLS, URL, expect, form_token, npm_client, pytestmark, served  # noqa: F401

from proxykeep import certs, config, runs
from proxykeep.acme import account, orders, rollout
from proxykeep.web.app import create_app

NAMES = ("*.example.org", "example.org")


def issue(key) -> tuple[str, str]:
    """Certificate for the order's key by a CA of its own, longer than the main one, and the CA."""
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Roll-out CI CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
          .not_valid_after(now + timedelta(days=900))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAMES[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=400))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in NAMES]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return tuple(c.public_bytes(serialization.Encoding.PEM).decode() for c in (cert, ca))


def test_rollout(expect, tmp_path):  # noqa: F811
    data = {
        "DATA_DIR": str(tmp_path), "NPM_URL": URL, "NPM_USER": os.environ["PROXYKEEP_LIVE_NPM_USER"],
        "NPM_PASSWORD": os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"], "DNS_PROVIDER": "none", "NPM_TLS_PROBE": TLS,
        "EXTRA_CA_FILE": str(tmp_path / "ca.pem"), "ACME_DIRECTORY": "https://acme.example.org/directory",
        "ACME_KEY_SECRET": "s" * 40, "ACME_NAMES": ",".join(NAMES), "ACME_DNS_PROVIDER": "ionos",
        "IONOS_API_KEY": "public.secret", "ACME_RENEW_DAYS": "365", "ACME_ROLLOUT": "auto"}
    (tmp_path / "ca.pem").touch()
    keys = account.store(config.load({**data, "EXTRA_CA_FILE": ""}))
    keys.create_account(data["ACME_DIRECTORY"])
    chain = issue(keys.create_order("1"))
    (tmp_path / "ca.pem").write_text(chain[1] + expect["ca_pem"])          # the undo checks the old one

    app = create_app(config.load(data), spawn=lambda work: work())
    c = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    c.headers["Origin"] = ORIGIN
    r = c.post("/setup", data={"csrf_token": form_token(c.get("/setup").text, "/setup"), "name": "admin",
                               "code": app.state.pk.setup_code, "password": "a-good-long-password",
                               "confirm": "a-good-long-password"})
    assert r.status_code == 303
    engine, now = app.state.pk.engine, datetime.now(UTC)
    i = orders.start(engine, names=NAMES, directory=data["ACME_DIRECTORY"], store=keys.store_id(), actor="",
                     automatic=True)
    info = certs.info(certs.load_all(chain[0])[0])
    with engine.connect() as conn:
        o = orders.get(conn, i)
    orders.end(engine, o, now, orders.FETCHED, certificate="".join(chain), sha256=info.sha256, not_after=info.not_after)

    main = expect["main_id"]
    with npm_client() as npm:
        before = {h.id: h.certificate_id for h in npm.proxy_hosts()}
        known = {x.id for x in npm.certificates()}
    app.state.pk.worker.tick()
    with engine.connect() as conn:
        roll, o = rollout.get(conn, i), orders.get(conn, i)
        run = runs.get(conn, roll.run_id)
        rows = runs.hosts_of(conn, roll.run_id)
    print(f"\nroll-out: {roll.status} {roll.error} {roll.params}; run {run.status} {run.hosts_done} of "
          f"{run.hosts_planned} {run.message}, {[x.duration_ms for x in rows]} ms")
    try:
        assert (roll.status, run.status, run.message) == ("done", "ok", None)        # None: the probe ran and passed
        assert o.npm_cert_id not in known and served("app.example.org") == info.sha256
        with npm_client() as npm:
            after = {h.id: h.certificate_id for h in npm.proxy_hosts()}
        moved = {h for h in before if before[h] != after[h]}
        assert moved and all(before[h] == main and after[h] == o.npm_cert_id for h in moved)
        assert len(moved) + roll.params.get("left", 0) == sum(v == main for v in before.values())
        page = c.get(f"/runs/{run.id}").text
        assert c.post(f"/runs/{run.id}/undo",
                      data={"csrf_token": form_token(page, f"/runs/{run.id}/undo")}).status_code == 303
        with npm_client() as npm:
            assert {h.id: h.certificate_id for h in npm.proxy_hosts()} == before
        app.state.pk.worker._auto_at = None
        app.state.pk.worker.tick()                                                   # the undo is the last word
        with npm_client() as npm:
            assert {h.id: h.certificate_id for h in npm.proxy_hosts()} == before
    finally:
        with npm_client() as npm:
            for x in npm.certificates():
                if x.id not in known:
                    npm.delete_certificate(x.id)
