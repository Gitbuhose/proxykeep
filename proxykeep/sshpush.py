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
exit 1 and no line – red, "answer not understood" – so the key never reaches a shell. That
relies on the target's login shell running the command it is given (`sh -c false`); a
target whose shell ignores the command and reads stdin instead (some appliance CLIs) must
have the forced command.

The connection uses public-key authentication with the given key only: no agent, no
`~/.ssh/config`, no `known_hosts` file, no X.509 trust files, no forwarding; the host key
must be the pinned one, offered with the pinned key's algorithms only (never SHA-1 RSA).
Each call opens its own connection; nothing is retried. The key is held in memory for the
call only and never logged.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import socket
import stat
import threading
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from proxykeep.certcheck import Problem
from proxykeep.secret import Secret

log = logging.getLogger("proxykeep.sshpush")

CONNECT_TIMEOUT = 5.0           # TCP, key exchange and authentication, per address
CONNECT_BUDGET = 10.0           # all addresses (and a follow-up scan) together: 65 s stay for the receiver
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
HOST_KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
MIN_HOST_RSA = 2048
PEM_KEY_LABELS = ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")   # what the receiver takes

GREEN, RED, YELLOW = "green", "red", "yellow"

BEGIN_RE = re.compile(r"-----BEGIN ([^\r\n-]{0,64})-----")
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


WHITE = " \t\r\n"


def _blocks(text: str) -> list[tuple[str, int, int]] | None:
    """The PEM blocks in order as (label, start, end), or None if anything but blanks, tabs
    and line breaks stands between them (an unclosed block included), as the receiver
    requires. Linear: each block is searched from where the last one ended."""
    blocks: list[tuple[str, int, int]] = []
    pos = 0
    while (m := BEGIN_RE.search(text, pos)) is not None:
        end_marker = f"-----END {m.group(1)}-----"
        end = text.find(end_marker, m.end())
        if text[pos:m.start()].strip(WHITE) or end < 0:
            return None
        pos = end + len(end_marker)
        blocks.append((m.group(1), m.start(), pos))
    return blocks if not text[pos:].strip(WHITE) else None


def limits_problem(payload: Secret) -> Problem | None:
    """The receiver's limits, so a pair it must refuse is not sent: size, the form (only
    certificates and exactly one unencrypted private key, at least one certificate), the
    number of PEM blocks, key type and size."""
    try:
        data = payload.reveal().encode("ascii")
    except UnicodeEncodeError:
        return Problem("ssh_form")
    if len(data) > MAX_BUNDLE:
        return Problem("ssh_large", {"max": MAX_BUNDLE // 1024})
    text = data.decode("ascii")
    blocks = _blocks(text)
    if blocks is None:
        return Problem("ssh_form")
    if len(blocks) > MAX_BLOCKS:         # one key, so at most 8 certificates
        return Problem("ssh_blocks", {"blocks": MAX_BLOCKS, "certs": MAX_CERTS})
    keys = [b for b in blocks if b[0] in PEM_KEY_LABELS]
    certs = [b for b in blocks if b[0] == "CERTIFICATE"]
    if len(keys) != 1 or not certs or len(keys) + len(certs) != len(blocks):
        return Problem("ssh_form")
    _label, start, end = keys[0]                 # the key block as counted, not a text search
    try:
        key = serialization.load_pem_private_key(text[start:end].encode("ascii"), password=None)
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
    loose: bool = False           # group or others may read the file (a warning, not an error)

    def __repr__(self) -> str:
        return f"ClientKey({self.fingerprint})"


def load_client_key(path: str | None) -> ClientKey:
    if not path:
        raise ClientKeyError("missing")
    asyncssh = _asyncssh()
    try:
        # O_NONBLOCK: a FIFO in place of the file must not hang the page (measured in review)
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        raise ClientKeyError("unreadable") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ClientKeyError("unreadable")
        loose = bool(st.st_mode & 0o077)
        data = os.read(fd, 64 * 1024)
    except OSError:
        raise ClientKeyError("unreadable") from None
    finally:
        os.close(fd)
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
    return ClientKey(key, f"{public[0]} {public[1]} proxykeep", key.get_fingerprint("sha256"), loose)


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
    if key.get_algorithm() not in HOST_KEY_TYPES:
        return None
    if key.get_algorithm() == "ssh-rsa" and key.pyca_key.key_size < MIN_HOST_RSA:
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
    kind: str                     # ok, unchanged, refused, error, retry, unparsed, transport, timeout, lost,
    #                               unreachable, host_key, auth, session, target
    line: str = ""                # the receiver's line, cleaned
    exit_status: int | None = None
    not_after: datetime | None = None
    sha256: str | None = None

    @property
    def sent(self) -> bool:
        """Whether the key may have reached the target."""
        return self.kind not in ("unreachable", "host_key", "auth", "session", "target")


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
        try:
            not_after = datetime.strptime(m.group(2), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        except ValueError:                   # e.g. 2027-02-30
            return Outcome(RED, "unparsed", line, exit_status)
        return Outcome(GREEN, m.group(1), line, 0, not_after, m.group(3))
    if line.startswith(RETRY_PREFIXES[exit_status]):
        return Outcome(YELLOW, "retry", line, exit_status)
    if line.startswith(ANSWER_PREFIXES[exit_status]):
        return Outcome(RED, KINDS[exit_status], line, exit_status)
    return Outcome(RED, "unparsed", line, exit_status)


# --- connecting ------------------------------------------------------------------------------------

def host_key_algs(pinned) -> list[str]:
    """The algorithms offered for the pinned key: the target is asked for exactly that key
    (a server with RSA and Ed25519 keys shows the pinned one, measured), and RSA never with
    SHA-1."""
    return [a for a in (x.decode("ascii") for x in pinned.sig_algorithms) if a in SCAN_ALGS]


def _options(asyncssh, client_key, pinned) -> dict:
    return dict(
        client_keys=[client_key], known_hosts=([pinned], [], []), server_host_key_algs=host_key_algs(pinned),
        # without these asyncssh reads ~/.ssh/ca-bundle.crt and ~/.ssh/crt/ (HOME is /data in the
        # image) and, with pyOpenSSL installed, accepts an X.509 host certificate from such a CA
        # instead of the pinned key (measured in review)
        x509_trusted_certs=None, x509_trusted_cert_paths=None,
        config=None, agent_path=None, agent_forwarding=False, password=None, kbdint_auth=False,
        gss_auth=False, host_based_auth=False, preferred_auth="publickey", ignore_encrypted=True,
        connect_timeout=CONNECT_TIMEOUT, keepalive_interval=0,
    )


MAX_ADDRESSES = 4


def resolve(host: str, port: int, timeout: float) -> list[str]:
    """The addresses of `host`, IPv4 first (a name with an AAAA record that is not routable
    from a container must still work), at most MAX_ADDRESSES; [] if the lookup fails or
    takes longer than `timeout`. asyncssh resolves in the event loop's thread pool, outside
    its connect deadline, and asyncio.run() waits for that thread at the end (measured: a
    resolver hanging 12 s held push and scan 12 s). Here the lookup runs in a daemon thread
    that is left behind if it hangs. An address – also a scoped IPv6 one – is kept as given."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    result: list = []

    def look() -> None:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError, ValueError):
            infos = []
        ordered = sorted(infos, key=lambda i: 0 if i[0] == socket.AF_INET else 1)
        result.append(list(dict.fromkeys(i[4][0] for i in ordered))[:MAX_ADDRESSES])

    worker = threading.Thread(target=look, name="proxykeep-resolve", daemon=True)
    worker.start()
    worker.join(timeout)
    return result[0] if result else []


def _target_problem(target: Target) -> bool:
    """Values asyncssh would raise on instead of failing (checked again where targets are saved)."""
    return not (1 <= target.port <= 65535 and target.user and target.user.isascii() and target.user.isprintable()
                and target.host and target.host.isascii() and target.host.isprintable())


async def _read_capped(stream) -> bytes:
    data = b""
    while len(data) <= MAX_ANSWER:
        chunk = await stream.read(1024)
        if not chunk:
            break
        data += chunk
    return data


async def _other_host_key(asyncssh, address: str, port: int, pinned) -> bool:
    """After a connection that ended during the key exchange: does the target show another
    key now? Both sides abort a failed key exchange at once, so asyncssh reports either
    KeyExchangeFailed or ConnectionLost (measured in review: 5 of 60). First ask for the
    pinned key's type: if the target shows the pinned key, nothing changed (a passing drop).
    Only if it has no key of that type, a key of another type means a changed host key."""
    canon = " ".join(pinned.export_public_key("openssh").decode("ascii").split()[:2])
    algs = host_key_algs(pinned)
    same_type = await _scan_one(asyncssh, address, port, algs)
    if same_type is not None:
        return same_type.host_key != canon
    if await _scan_one(asyncssh, address, port) is None:
        return False
    # the target shows some key: ask for the pinned type once more, as the first ask may have
    # been a drop as well (measured in review); still none of that type → changed
    again = await _scan_one(asyncssh, address, port, algs)
    return again is None or again.host_key != canon


async def _push(target: Target, client_key: ClientKey, payload: Secret, addresses: list[str]) -> Outcome:
    asyncssh = _asyncssh()
    try:
        pinned = asyncssh.import_public_key(target.host_key)
    except Exception:  # noqa: BLE001 - a broken row: treated like a wrong key
        return Outcome(RED, "host_key")
    if not host_key_algs(pinned):
        return Outcome(RED, "host_key")
    if _target_problem(target):
        return Outcome(RED, "target")
    sent = False
    try:
        async with asyncio.timeout(PUSH_DEADLINE):
            conn = None
            loop = asyncio.get_running_loop()
            budget = loop.time() + CONNECT_BUDGET
            for address in addresses:
                remaining = budget - loop.time()
                if remaining <= 0:
                    break
                try:
                    async with asyncio.timeout(remaining):
                        try:
                            conn = await asyncssh.connect(address, target.port, username=target.user,
                                                          **_options(asyncssh, client_key.key, pinned))
                            break
                        except asyncssh.HostKeyNotVerifiable:
                            return Outcome(RED, "host_key")
                        except asyncssh.KeyExchangeFailed:
                            return Outcome(RED, "host_key")    # no key of the pinned type (any more)
                        except asyncssh.PermissionDenied:
                            return Outcome(RED, "auth")
                        except (asyncssh.ConnectionLost, asyncssh.DisconnectError):
                            if await _other_host_key(asyncssh, address, target.port, pinned):
                                return Outcome(RED, "host_key")
                        except (OSError, asyncssh.Error, ValueError):
                            pass                               # the next address, if any
                except TimeoutError:
                    pass                                       # this address took its share of the budget
            if conn is None:
                return Outcome(YELLOW, "unreachable")
            async with conn:
                try:
                    proc = await conn.create_process(REMOTE_COMMAND, encoding=None, stderr=asyncssh.DEVNULL)
                except asyncssh.ChannelOpenError:
                    return Outcome(RED, "session")  # signed in, but no session for this key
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
    addresses = resolve(target.host, target.port, CONNECT_TIMEOUT) if not _target_problem(target) else [target.host]
    if not addresses:
        outcome = Outcome(YELLOW, "unreachable")
    else:
        outcome = asyncio.run(_push(target, client_key, payload, addresses))
    log.info("push to target %r: %s (%s)", target.name, outcome.color, outcome.kind)
    return outcome


@dataclass(frozen=True)
class Scanned:
    host_key: str                 # `type base64`
    fingerprint: str              # SHA256:…


async def _scan_one(asyncssh, address: str, port: int, algs: list[str] | None = None) -> Scanned | None:
    try:
        async with asyncio.timeout(CONNECT_TIMEOUT + 1):
            # no client key at all (without client_keys=None asyncssh opens ~/.ssh/id_* – HOME is
            # /data in the image – and fails on a broken one, measured in review), no agent, no
            # ssh config, no X.509 trust files
            key = await asyncssh.get_server_host_key(
                address, port, server_host_key_algs=list(algs or SCAN_ALGS),
                options=asyncssh.SSHClientConnectionOptions(
                    client_keys=None, agent_path=None, config=None, known_hosts=None,
                    x509_trusted_certs=None, x509_trusted_cert_paths=None))
    except (OSError, asyncssh.Error, TimeoutError, ValueError):
        return None
    if key is None:
        return None
    canon = key.export_public_key("openssh").decode("ascii").split()
    return Scanned(f"{canon[0]} {canon[1]}", key.get_fingerprint("sha256"))


async def _scan(addresses: list[str], port: int) -> Scanned | None:
    """The first address that shows a key; all addresses together within CONNECT_BUDGET."""
    asyncssh = _asyncssh()
    try:
        async with asyncio.timeout(CONNECT_BUDGET):
            for address in addresses:
                scanned = await _scan_one(asyncssh, address, port)
                if scanned is not None:
                    return scanned
    except TimeoutError:
        pass
    return None


def scan_host_key(host: str, port: int) -> Scanned | None:
    """The host key a target shows now, for the person to confirm; None if unreachable."""
    if not isinstance(port, int) or not 1 <= port <= 65535 or not host or not host.isascii():
        return None
    addresses = resolve(host, port, CONNECT_TIMEOUT)
    return asyncio.run(_scan(addresses, port)) if addresses else None
