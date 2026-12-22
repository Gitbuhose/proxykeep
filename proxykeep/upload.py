# SPDX-License-Identifier: GPL-3.0-or-later
"""Upload of an own certificate into NPM, and clean-up of expired ones (stage 2b).

check() looks at the three fields of the form before anything goes to NPM:
- the first certificate in the certificate field is the server certificate (a CA there is
  an error); every further certificate there or in the chain field counts as chain, so a
  whole `fullchain.pem` may go into one field;
- exactly one private key, without a password, of a supported type (RSA from 2048 bits,
  EC P-256 or P-384), matching the certificate (same public key);
- valid now, and the chain leads to a trust anchor like before a switch
  (certcheck.verify_chain: system CAs plus EXTRA_CA_FILE).
What goes to NPM is cleaned up: the certificate and the chain in the order of the path
that was found, a self-signed root left out (the anchor takes its place). Hints that do
not stop the upload: not valid longer than the main certificate (the switch still asks
for that), the same certificate is already in NPM, chain reordered, root left out, covers
no proxy host.

run() then: log row → POST certificates → id into the log → POST …/upload (multipart
from memory; NPM's answer holds the key and is never decoded) → read the entry back
(certificate and chain must be what was sent). If anything fails after the entry was
created – an unexpected exception included – the entry is deleted again.

The key lives in a Secret and only in memory; it is never logged, stored or returned.
"""

from __future__ import annotations

import logging
import re
import threading
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from sqlalchemy import Engine

from proxykeep import certactions, certcheck, certs
from proxykeep.certcheck import Problem
from proxykeep.providers import HTTP, NOT_FOUND, PROTOCOL, TIMEOUT, ProviderError
from proxykeep.providers.npm import NpmClient
from proxykeep.secret import Secret

log = logging.getLogger("proxykeep.upload")
UPLOAD_LOCK = threading.Lock()

MAX_FIELD = 64 * 1024            # characters per field (a fullchain.pem is 5–8 KB)
MAX_NAME = 100
MAX_KEY_BLOCK = 8 * 1024         # an RSA-8192 key in PEM is about 6.4 KB
MIN_RSA = 2048
MAX_RSA = 8192                   # loading checks the key: 8192 bits took 3.5 s, more is not worth it
EC_CURVES = {"secp256r1": "P-256", "secp384r1": "P-384"}

ANY_KEY_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]{0,40}PRIVATE KEY)-----")


@dataclass(frozen=True)
class Checked:
    problems: list[Problem]
    hints: list[Problem] = field(default_factory=list)
    leaf: x509.Certificate | None = None
    info: certs.CertInfo | None = None
    certificate_pem: str | None = None          # what goes to NPM
    chain_pem: str | None = None
    key: Secret | None = field(default=None, repr=False)
    name: str = ""
    path: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.problems


def normalise(text: str) -> str:
    return text.replace("﻿", "").replace("\r\n", "\n").replace("\r", "\n").strip()


def public_text(text: str) -> str:
    """What may go back into the form after an error: certificate blocks only (a key
    pasted into the wrong field is dropped)."""
    return "\n".join(certs.pem_blocks(normalise(text)))


def default_name(info: certs.CertInfo) -> str:
    base = next((n for n in info.names), "") or info.subject_cn or "certificate"
    base = base[2:] if base.startswith("*.") else base
    return f"{base}_{info.not_before.astimezone(UTC):%Y-%m-%d}"[:MAX_NAME]


def clean_name(text: str) -> str:
    """Control and format characters (bidi overrides, zero width) become spaces."""
    return " ".join("".join(" " if unicodedata.category(ch) in ("Cc", "Cf") else ch for ch in text).split())


def name_shows_pem(text: str) -> bool:
    """A name that holds PEM text: a key pasted into the wrong field. Never echoed or used."""
    return "-----BEGIN" in text or "PRIVATE KEY" in text.upper()


def _load_key(key_text: str) -> tuple[object | None, str | None, Problem | None]:
    """Find the key block in linear time (a regular expression spanning BEGIN to END is
    quadratic on crafted input) and load it."""
    starts = []
    for m in ANY_KEY_RE.finditer(key_text):
        starts.append(m)
        if len(starts) > 1:
            return None, None, Problem("key_many")
    if not starts:
        return None, None, Problem("key_missing")
    m = starts[0]
    end_marker = f"-----END {m.group(1)}-----"
    end = key_text.find(end_marker, m.end())
    if end < 0:
        return None, None, Problem("key_unreadable")
    block = key_text[m.start():end + len(end_marker)]
    if len(block) > MAX_KEY_BLOCK:
        return None, None, Problem("key_large", {"max": MAX_RSA})
    try:
        key = serialization.load_pem_private_key(block.encode("ascii"), password=None)
    except TypeError:                                  # "password was not given but the key is encrypted"
        return None, None, Problem("key_encrypted")
    except Exception:  # noqa: BLE001 - any unreadable key: one message, never the key in it
        return None, None, Problem("key_unreadable")
    return key, block + "\n", None


def _key_problem(key) -> Problem | None:
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size > MAX_RSA:
            return Problem("key_large", {"max": MAX_RSA})
        return Problem("key_weak", {"bits": key.key_size}) if key.key_size < MIN_RSA else None
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return None if key.curve.name in EC_CURVES else Problem("key_type", {"type": f"EC {key.curve.name}"})
    return Problem("key_type", {"type": type(key).__name__.removeprefix("_").replace("PrivateKey", "") or "?"})


def _marked_ca(cert: x509.Certificate) -> bool:
    """basicConstraints CA:TRUE. (A self-signed server certificate without the extension
    is not a CA here, unlike in the chain check, which accepts old roots without it.)"""
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except (x509.ExtensionNotFound, *certs.BROKEN):
        return False


def _spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _key_of(cert: x509.Certificate) -> bytes | None:
    """The certificate's public key, or None if it cannot be read (unknown curve, …)."""
    try:
        return _spki(cert.public_key())
    except Exception:  # noqa: BLE001
        return None


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def check(name: str, certificate: str, chain: str, key: Secret, trust: certcheck.TrustStore, inv=None,
          now: datetime | None = None) -> Checked:
    """All checks before NPM sees anything. `inv` (inventory.Inventory) gives the hints
    about the main certificate, duplicates and covered hosts."""
    now = now or datetime.now(UTC)
    problems: list[Problem] = []
    for fname, value in (("name", name), ("certificate", certificate), ("chain", chain),
                         ("key", key.reveal())):
        if len(value) > MAX_FIELD:
            problems.append(Problem("field_too_large", {"field": fname}))
    if problems:
        return Checked(problems)
    name = clean_name(name)
    certificate, chain, key_text = normalise(certificate), normalise(chain), normalise(key.reveal())
    if ANY_KEY_RE.search(certificate) or ANY_KEY_RE.search(chain):
        problems.append(Problem("key_wrong_field"))
    if name_shows_pem(name):
        problems.append(Problem("name_pem"))
        name = ""
    if len(name) > MAX_NAME:
        problems.append(Problem("name_long", {"max": MAX_NAME}))

    first = certs.load_all(certificate)
    more = certs.load_all(chain)
    if not certs.pem_blocks(certificate):
        problems.append(Problem("cert_missing"))
    elif not first or (certs.pem_blocks(chain) and not more):
        problems.append(Problem("cert_unreadable"))
    private, block, kp = _load_key(key_text)
    if kp:
        problems.append(kp)
    if not first:
        return Checked(problems)

    leaf, pool = first[0], first[1:] + more
    try:
        info = certs.info(leaf)
        leaf_public = leaf.public_key()
    except Exception:  # noqa: BLE001 - unknown key type or a broken extension
        return Checked([*problems, Problem("cert_unreadable")])
    if _marked_ca(leaf):
        problems.append(Problem("cert_is_ca"))
    elif not certcheck.for_servers(leaf):
        problems.append(Problem("not_server"))
    if private is not None:
        p = _key_problem(private)
        if p:
            problems.append(p)
        elif _spki(private.public_key()) != _spki(leaf_public):
            problems.append(Problem("key_mismatch"))
    if now < info.not_before:
        problems.append(Problem("not_yet_valid", {"date": info.not_before}))
    if now >= info.not_after:
        problems.append(Problem("expired", {"date": info.not_after}))
    try:
        result = certcheck.verify_chain(leaf, pool, trust, now)
    except Exception:  # noqa: BLE001 - an odd certificate is a problem, never a crash
        result = certcheck.ChainResult("unreadable")
    if result.state != "ok":
        problems.append(Problem(f"chain_{result.state}", {"path": " → ".join(result.path)}))

    hints: list[Problem] = []
    send_chain: list[x509.Certificate] = []
    if result.state == "ok":
        used = list(result.certs)
        dropped = extra = False
        path_keys = {(c.subject, _key_of(c)) for c in used}
        path_keys |= {(r.subject, _key_of(r)) for r in trust.roots
                      if any(u.issuer == r.subject for u in [leaf, *used])}
        path_keys.discard(None)
        for c in certcheck._unique(pool):
            if c in used or c == leaf:
                continue
            if c.issuer == c.subject:
                dropped = True                        # a root: the anchor takes its place
            elif (_key_of(c) is not None and (c.subject, _key_of(c)) in path_keys
                  and not certcheck._expired(c, now) and certcheck.ca_for_servers(c)):
                used.append(c)                        # a cross-sign of a CA on the path: kept, at the end
            else:
                extra = True                          # same name as a CA, but not its key, expired,
                                                      # or not for servers (the receiver refuses that)
        send_chain = used
        if result.reordered:
            hints.append(Problem("reordered"))
        if dropped:
            hints.append(Problem("root_dropped"))
        if extra:
            hints.append(Problem("extra_dropped"))
    if inv is not None and getattr(inv, "npm_ok", False):
        main = inv.main_cert
        if main is not None and main.not_after is not None and info.not_after <= main.not_after:
            hints.append(Problem("shorter", {"date": info.not_after, "current": main.not_after}))
        same = [c for c in inv.certs.values() if c.info is not None and c.info.sha256 == info.sha256]
        if same:
            hints.append(Problem("duplicate", {"name": same[0].npm.name or f"#{same[0].npm.id}",
                                               "id": same[0].npm.id}))
        domains = [d for h in inv.hosts for d in h.host.domains]
        if domains and not any(info.covers(d) for d in domains):
            hints.append(Problem("covers_none"))
    return Checked(problems, hints, leaf, info, _pem(leaf),
                   "".join(_pem(c) for c in send_chain) or None,
                   Secret(block) if block else None, name or default_name(info), result.path)


# --- upload ------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Result:
    ok: bool
    action_id: int
    npm_id: int | None
    message: str
    params: dict


def _error(exc: Exception) -> dict:
    if isinstance(exc, ProviderError):
        return {"error": exc.kind, "status": exc.status or ""}
    return {"error": "internal", "status": ""}


def _sent_matches(back, checked: Checked) -> bool:
    leaf = certs.load_all(back.certificate_pem)
    if not leaf or certs.info(leaf[0]).sha256 != checked.info.sha256:
        return False
    want = certs.pem_blocks(checked.chain_pem)
    got = certs.pem_blocks(back.chain_pem)
    if len(leaf) > 1:                                 # an NPM version that hands out one combined field
        got = [*certs.pem_blocks(back.certificate_pem)[1:], *got]
    return [b.split() for b in got] == [b.split() for b in want]


def _finish(engine: Engine, action_id: int, status: str, message: str, params: dict) -> None:
    """Log the end; if the database fails now, the result still goes back to the browser
    (the row stays `running` and names the NPM entry)."""
    try:
        certactions.finish(engine, action_id, status, message=message, params=params)
    except Exception:  # noqa: BLE001
        log.error("certificate action %d: could not log its end (%s)", action_id, message)


def _orphans(npm: NpmClient, name: str, known: set[int]) -> list[int]:
    """Entries NPM created although its answer was lost: new since the page was read,
    with our name, own and still empty."""
    return [c.id for c in npm.certificates()
            if c.id not in known and c.name == name and c.provider == "other" and not c.certificate_given]


def _remove(npm: NpmClient, cid: int) -> str:
    try:
        npm.delete_certificate(cid)
    except ProviderError as exc:
        return "removed" if exc.kind == NOT_FOUND else "failed"
    except Exception:  # noqa: BLE001
        return "failed"
    return "removed"


def run(engine: Engine, open_npm: Callable[[], NpmClient], checked: Checked, actor: str,
        known: set[int] | None = None) -> Result:
    """Create the entry, upload the files, read it back. Call only with checked.ok.
    `known` are the certificate ids NPM listed before (to find an entry whose creation
    answer was lost). One upload at a time in this process: a double click must not let
    one upload's clean-up of a lost entry take the other's entry with the same name."""
    with UPLOAD_LOCK:
        return _run(engine, open_npm, checked, actor, known)


def _run(engine: Engine, open_npm: Callable[[], NpmClient], checked: Checked, actor: str,
         known: set[int] | None) -> Result:
    hints = {"hints": [{"key": h.key, "params": {k: (v.isoformat() if isinstance(v, datetime) else v)
                                                  for k, v in h.params.items()}} for h in checked.hints]}
    action_id = certactions.start(engine, kind=certactions.UPLOAD, name=checked.name, actor=actor,
                                  sha256=checked.info.sha256, not_after=checked.info.not_after, params=hints)
    npm_id: int | None = None
    with open_npm() as npm:
        try:
            npm_id = npm.create_certificate(checked.name)
        except Exception as exc:  # noqa: BLE001 - nothing was created, or NPM's answer was lost
            params = _error(exc)
            if known is not None and isinstance(exc, ProviderError) and exc.kind in (TIMEOUT, PROTOCOL):
                try:
                    lost = _orphans(npm, checked.name, known)
                except Exception:  # noqa: BLE001
                    lost = []
                if lost:
                    params["id"] = lost[0]
                    params["cleanup"] = "removed" if all(_remove(npm, c) == "removed" for c in lost) else "failed"
            log.warning("certificate upload by %r: NPM did not create the entry (%s)", actor, params["error"])
            _finish(engine, action_id, certactions.ERROR, "upload.msg.create_failed", params)
            return Result(False, action_id, None, "upload.msg.create_failed", params)
        step = "upload.msg.refused"
        try:
            certactions.set_npm_id(engine, action_id, npm_id)
            npm.upload_certificate(npm_id, checked.certificate_pem, checked.key, checked.chain_pem)
            step = "upload.msg.read_back"
            back = npm.certificate(npm_id)
            if not _sent_matches(back, checked):
                step = "upload.msg.mismatch"
                raise ValueError("read back")
        except Exception as exc:  # noqa: BLE001 - whatever failed after creating: take the entry out again
            params = {**_error(exc), "id": npm_id}
            if step == "upload.msg.mismatch":
                params["error"] = "mismatch"
            params["cleanup"] = _remove(npm, npm_id)
            wrote = step != "upload.msg.refused" or params["error"] == TIMEOUT      # NPM may have written them
            if wrote and params["cleanup"] == "removed":
                params["files_left"] = 1              # its delete leaves the files with the key
            log.warning("certificate upload by %r failed at %s (%s), NPM entry %d %s", actor, step,
                        params["error"], npm_id, params["cleanup"])
            _finish(engine, action_id, certactions.ERROR, step, params)
            return Result(False, action_id, npm_id, step, params)
    _finish(engine, action_id, certactions.OK, "upload.msg.ok", {"id": npm_id})
    log.info("certificate %r uploaded by %r as NPM certificate %d", checked.name, actor, npm_id)
    return Result(True, action_id, npm_id, "upload.msg.ok", {"id": npm_id})


# --- clean-up ----------------------------------------------------------------------------------

def delete_problem(view, main_id: int | None, now: datetime | None = None) -> str | None:
    """Why a certificate (inventory.CertView) may not be deleted, or None. Only own
    certificates (Let's Encrypt ones NPM would revoke), expired according to the
    certificate itself, used by no proxy host and not the main certificate. Valid ones
    stay until they expire: they are the way back for an undo."""
    now = now or datetime.now(UTC)
    if view is None:
        return "delete.err.gone"
    if view.npm.provider != "other":
        return "delete.err.provider"
    if view.info is None:
        return "delete.err.unreadable"
    if not view.info.expired(now):
        return "delete.err.valid"
    if view.hosts:
        return "delete.err.in_use"
    if main_id is not None and view.npm.id == main_id:
        return "delete.err.main"
    return None


def delete(engine: Engine, open_npm: Callable[[], NpmClient], view, actor: str) -> Result:
    action_id = certactions.start(engine, kind=certactions.DELETE, name=view.npm.name or f"#{view.npm.id}",
                                  actor=actor, npm_cert_id=view.npm.id, sha256=view.info.sha256,
                                  not_after=view.info.not_after)
    try:
        with open_npm() as npm:
            npm.delete_certificate(view.npm.id)
    except Exception as exc:  # noqa: BLE001
        params = {**_error(exc), "id": view.npm.id}
        # only NPM's 400 to the DELETE itself means "in use"; a refused sign-in is 400 too (kind auth)
        in_use = isinstance(exc, ProviderError) and exc.kind == HTTP and exc.status == 400
        message = "delete.msg.in_use" if in_use else "delete.msg.failed"
        _finish(engine, action_id, certactions.ERROR, message, params)
        log.warning("deleting NPM certificate %d by %r failed (%s)", view.npm.id, actor, params["error"])
        return Result(False, action_id, view.npm.id, message, params)
    _finish(engine, action_id, certactions.OK, "delete.msg.ok", {"id": view.npm.id})
    log.info("NPM certificate %d (%r) deleted by %r", view.npm.id, view.npm.name, actor)
    return Result(True, action_id, view.npm.id, "delete.msg.ok", {"id": view.npm.id})
