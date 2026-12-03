# SPDX-License-Identifier: GPL-3.0-or-later
"""TLS probe: which certificate does NPM serve for a name right now?

After the first host of a switch, NPM must serve exactly the new certificate for that
host's name (SHA-256 of the server certificate). That proves the key belongs to the
certificate and nginx was reloaded – nothing else can show this, because NPM never hands
out the key. The certificate is pinned by its fingerprint, so no CA check is needed and
an own CA works the same way.

Target: NPM_TLS_PROBE (host:port), by default the host of NPM_URL on port 443. A plain
socket ignores proxy variables, like every other client of ProxyKeep.
"""

from __future__ import annotations

import hashlib
import socket
import ssl

TIMEOUT = 5.0


class ProbeError(RuntimeError):
    def __init__(self, kind: str):
        self.kind = kind                   # unreachable, timeout, tls, name
        super().__init__(f"tls probe: {kind}")


def fingerprint(der: bytes) -> str:
    """Same spelling as certs.CertInfo.sha256: upper-case hex pairs with colons."""
    fp = hashlib.sha256(der).hexdigest().upper()
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))


def served_sha256(host: str, port: int, server_name: str, timeout: float = TIMEOUT) -> str:
    """The timeout holds for each step (connect, handshake), so a probe takes at most a
    few times TIMEOUT."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE        # pinned by fingerprint below; the chain is checked before the run
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=server_name) as tls:
            der = tls.getpeercert(binary_form=True)
    except (UnicodeError, ValueError):
        raise ProbeError("name") from None     # not a name that can go out as SNI (IDNA)
    except TimeoutError:
        raise ProbeError("timeout") from None
    except ssl.SSLError:
        raise ProbeError("tls") from None
    except OSError:
        raise ProbeError("unreachable") from None
    if not der:
        raise ProbeError("tls")
    return fingerprint(der)
