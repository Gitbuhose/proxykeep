# SPDX-License-Identifier: GPL-3.0-or-later
"""Push a certificate and its key to an SSH target (stage 3b).

The receiver runs a forced command (`restrict`, `from=`) that reads the PEM bundle from stdin
and answers with one line and an exit code; `docs/design.md` has the contract. This module
holds the client side:

- `limits_problem` – the limits of the contract, checked before the key leaves ProxyKeep;
- `bundle` – chain (leaf first) and key as one PEM text, kept in a Secret;
- `load_client_key` – the one client key from SSH_KEY_FILE (Ed25519, no passphrase);
- `scan_host_key` – the host key a target shows, for pinning it once;
- `push` – connect with the pinned host key only, write the bundle, read the answer line;
- `interpret` – exit code and line → green / red / yellow.

ProxyKeep asks the receiver for the command `false`. With a forced command sshd runs the
forced command instead; a target without one runs `false`, which reads nothing and ends with
exit 1 and no line – red, "answer not understood" – so the key never reaches a shell.

The connection uses public-key authentication with the given key only: no agent, no
`~/.ssh/config`, no `known_hosts` file, no forwarding. Each call opens its own connection;
nothing is retried. The key is held in memory for the call only and never logged.
"""

from __future__ import annotations

import asyncio
import logging
import re
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from proxykeep.certcheck import Problem
from proxykeep.secret import Secret

log = logging.getLogger("proxykeep.sshpush")

CONNECT_TIMEOUT = 5.0           # TCP, key exchange and authentication
PUSH_DEADLINE = 75.0            # the whole push: the receiver may take 30 s + 30 s
MAX_BUNDLE = 64 * 1024          # bytes on stdin
MAX_BLOCKS = 9                  # PEM blocks (certificates + key)
MAX_CERTS = 8                   # follows from MAX_BLOCKS and the one key
MIN_RSA, MAX_RSA = 2048, 4096
EC_CURVES = ("secp256r1", "secp384r1")
MAX_ANSWER = 4096               # bytes read from stdout at most
LINE_MAX = 200                  # characters of the line shown
REMOTE_COMMAND = "false"        # see the module docstring
# host key algorithms offered when a key is scanned, the strongest first; without this list
# asyncssh takes RSA when the server has RSA and Ed25519 keys (measured)
SCAN_ALGS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "rsa-sha2-512", "rsa-sha2-256")

GREEN, RED, YELLOW = "green", "red", "yellow"

ANY_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{1,40}-----")
OK_RE = re.compile(r"(ok|unchanged) (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) ([0-9a-f]{64})")
RETRY_PREFIXES = {1: "refused: no complete input within ", 2: "error: installing did not finish within "}
ANSWER_PREFIXES = {1: "refused: ", 2: "error: "}
KINDS = {1: "refused", 2: "error"}


def _asyncssh():
    """asyncssh, imported on first use: its import warns about DSA in cryptography, which
    ProxyKeep never uses."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            from cryptography.utils import CryptographyDeprecationWarning
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        except ImportError:  # pragma: no cover - older cryptography
            pass
        import asyncssh
    return asyncssh


# --- what is sent --------------------------------------------------------------------------------

def bundle(certificate_pem: str, chain_pem: str | None, key: Secret) -> Secret:
    """Leaf, chain and key as one PEM text, every block ending with a newline."""
    parts = [certificate_pem, chain_pem or "", key.reveal()]
    return Secret("".join(p if p.endswith("\n") or not p else p + "\n" for p in parts))


def _key_ok(key) -> bool:
    if isinstance(key, rsa.RSAPrivateKey):
        return MIN_RSA <= key.key_size <= MAX_RSA
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.curve.name in EC_CURVES
    return False


def limits_problem(payload: Secret) -> Problem | None:
    """The receiver's limits, so a pair it must refuse is not sent: size, number of PEM
    blocks and certificates, key type and size."""
    text = payload.reveal()
    if len(text.encode("utf-8")) > MAX_BUNDLE:
        return Problem("ssh_large", {"max": MAX_BUNDLE // 1024})
    # with exactly one key (checked below) at most 9 blocks means at most 8 certificates
    if len(ANY_BEGIN_RE.findall(text)) > MAX_BLOCKS:
        return Problem("ssh_blocks", {"blocks": MAX_BLOCKS, "certs": MAX_CERTS})
    m = re.search(r"-----BEGIN ([A-Z ]{0,10}PRIVATE KEY)-----", text)
    if not m:
        return Problem("ssh_key")
    end_marker = f"-----END {m.group(1)}-----"
    end = text.find(end_marker, m.end())
    key = None
    if end >= 0:
        try:
            key = serialization.load_pem_private_key(text[m.start():end + len(end_marker)].encode("ascii"),
                                                     password=None)
        except Exception:  # noqa: BLE001 - never the key in a message
            key = None
    if key is None or not _key_ok(key):
        return Problem("ssh_key")
    return None


# --- keys ------------------------------------------------------------------------------------------

class ClientKeyError(Exception):
    """SSH_KEY_FILE is missing, unreadable, protected by a passphrase or not Ed25519.
    `code` is the reason for the interface (`ssh_key_<code>`)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ClientKey:
    key: object = None            # asyncssh.SSHKey; repr hides it
    public: str = ""              # OpenSSH line for authorized_keys
    fingerprint: str = ""

    def __repr__(self) -> str:
        return f"ClientKey({self.fingerprint})"


def load_client_key(path: str | None) -> ClientKey:
    if not path:
        raise ClientKeyError("missing")
    asyncssh = _asyncssh()
    try:
        with open(path, "rb") as fh:
            data = fh.read(64 * 1024)
    except OSError:
        raise ClientKeyError("unreadable") from None
    try:
        key = asyncssh.import_private_key(data)
    except asyncssh.KeyImportError as exc:
        code = "encrypted" if "passphrase" in str(exc).lower() else "invalid"
        raise ClientKeyError(code) from None
    except Exception:  # noqa: BLE001 - whatever the file holds, one message
        raise ClientKeyError("invalid") from None
    finally:
        del data
    if key.get_algorithm() != "ssh-ed25519":
        raise ClientKeyError("type")
    public = key.export_public_key("openssh").decode("ascii").split()
    return ClientKey(key, f"{public[0]} {public[1]} proxykeep", key.get_fingerprint("sha256"))


def parse_host_key(text: str):
    """A pasted host key (`ssh-ed25519 AAAA… [comment]`, as in /etc/ssh/*.pub) → its
    canonical `type base64` form and SHA-256 fingerprint, or None."""
    asyncssh = _asyncssh()
    text = (text or "").strip()
    if not text or "\n" in text or len(text) > 16 * 1024:
        return None
    try:
        key = asyncssh.import_public_key(text)
    except Exception:  # noqa: BLE001
        return None
    if key.get_algorithm() not in SCAN_ALGS and key.get_algorithm() != "ssh-rsa":
        return None
    canon = key.export_public_key("openssh").decode("ascii").split()
    return f"{canon[0]} {canon[1]}", key.get_fingerprint("sha256")


@dataclass(frozen=True)
class Target:
    name: str
    host: str
    port: int
    user: str
    host_key: str                 # pinned: `type base64`


# --- answers ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Outcome:
    color: str                    # green | red | yellow
    kind: str                     # see KIND_* in the interface: ok, unchanged, refused, error, retry,
    #                               unparsed, transport, timeout, lost, unreachable, host_key, auth, client_key
    line: str = ""                # the receiver's line, cleaned
    exit_status: int | None = None
    not_after: datetime | None = None
    sha256: str | None = None

    @property
    def sent(self) -> bool:
        """Whether the key may have reached the target."""
        return self.kind not in ("unreachable", "host_key", "auth", "client_key")


def clean_line(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace").rstrip("\r\n")
    text = "".join(c if c.isprintable() and c.isascii() else "?" for c in text)
    return text[:LINE_MAX]


def interpret(exit_status: int | None, raw: bytes) -> Outcome:
    """Exit code and stdout of the receiver → the result shown (table in docs/design.md)."""
    if exit_status not in (0, 1, 2):
        return Outcome(YELLOW, "transport", clean_line(raw.split(b"\n", 1)[0]), exit_status)
    body = raw.rstrip(b"\r\n")
    line = clean_line(body)
    if b"\n" in body or len(raw) > MAX_ANSWER:
        return Outcome(RED, "unparsed", line, exit_status)
    if exit_status == 0:
        m = OK_RE.fullmatch(line)
        if not m:
            return Outcome(RED, "unparsed", line, exit_status)
        not_after = datetime.strptime(m.group(2), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        return Outcome(GREEN, m.group(1), line, 0, not_after, m.group(3))
    if line.startswith(RETRY_PREFIXES[exit_status]):
        return Outcome(YELLOW, "retry", line, exit_status)
    if line.startswith(ANSWER_PREFIXES[exit_status]):
        return Outcome(RED, KINDS[exit_status], line, exit_status)
    return Outcome(RED, "unparsed", line, exit_status)


# --- connecting ------------------------------------------------------------------------------------

def _options(asyncssh, client_key, pinned) -> dict:
    return dict(
        # known_hosts holds only the pinned key; asyncssh then offers only its algorithms, so a
        # target pinned to RSA is not refused for showing Ed25519 first (measured)
        client_keys=[client_key], known_hosts=([pinned], [], []),
        config=None, agent_path=None, agent_forwarding=False, password=None, kbdint_auth=False,
        gss_auth=False, host_based_auth=False, preferred_auth="publickey", ignore_encrypted=True,
        connect_timeout=CONNECT_TIMEOUT, keepalive_interval=0,
    )


async def _read_capped(stream) -> bytes:
    data = b""
    while len(data) <= MAX_ANSWER:
        chunk = await stream.read(1024)
        if not chunk:
            break
        data += chunk
    return data


async def _push(target: Target, client_key: ClientKey, payload: Secret) -> Outcome:
    asyncssh = _asyncssh()
    try:
        pinned = asyncssh.import_public_key(target.host_key)
    except Exception:  # noqa: BLE001 - a broken row: treated like a wrong key
        return Outcome(RED, "host_key")
    sent = False
    try:
        async with asyncio.timeout(PUSH_DEADLINE):
            try:
                conn = await asyncssh.connect(target.host, target.port, username=target.user,
                                              **_options(asyncssh, client_key.key, pinned))
            except asyncssh.HostKeyNotVerifiable:
                return Outcome(RED, "host_key")
            except asyncssh.PermissionDenied:
                return Outcome(RED, "auth")
            except (OSError, asyncssh.Error, TimeoutError):
                return Outcome(YELLOW, "unreachable")
            async with conn:
                proc = await conn.create_process(REMOTE_COMMAND, encoding=None, stderr=asyncssh.DEVNULL)
                sent = True
                try:
                    proc.stdin.write(payload.reveal().encode("utf-8"))
                    proc.stdin.write_eof()
                except (BrokenPipeError, asyncssh.Error):
                    pass                     # the receiver ended without reading: its exit code tells
                raw = await _read_capped(proc.stdout)
                if len(raw) > MAX_ANSWER:
                    proc.close()
                    return Outcome(RED, "unparsed", clean_line(raw.split(b"\n", 1)[0]), proc.exit_status)
                await proc.wait_closed()
                return interpret(proc.exit_status, raw)
    except TimeoutError:
        return Outcome(YELLOW, "timeout" if sent else "unreachable")
    except (OSError, asyncssh.Error):
        return Outcome(YELLOW, "lost" if sent else "unreachable")


def push(target: Target, client_key: ClientKey, payload: Secret) -> Outcome:
    """One push, blocking; call it from a worker thread (no running event loop)."""
    outcome = asyncio.run(_push(target, client_key, payload))
    log.info("push to target %r: %s (%s)", target.name, outcome.color, outcome.kind)
    return outcome


@dataclass(frozen=True)
class Scanned:
    host_key: str                 # `type base64`
    fingerprint: str              # SHA256:…


async def _scan(host: str, port: int) -> Scanned | None:
    asyncssh = _asyncssh()
    try:
        async with asyncio.timeout(CONNECT_TIMEOUT + 1):
            key = await asyncssh.get_server_host_key(host, port, config=None,
                                                     server_host_key_algs=list(SCAN_ALGS))
    except (OSError, asyncssh.Error, TimeoutError):
        return None
    if key is None:
        return None
    canon = key.export_public_key("openssh").decode("ascii").split()
    return Scanned(f"{canon[0]} {canon[1]}", key.get_fingerprint("sha256"))


def scan_host_key(host: str, port: int) -> Scanned | None:
    """The host key a target shows now, for the person to confirm; None if unreachable."""
    return asyncio.run(_scan(host, port))
