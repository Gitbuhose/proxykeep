# SPDX-License-Identifier: GPL-3.0-or-later
"""The set-up line of an agent target and the script it runs.

    PROXYKEEP_CODE=<id>.<code> sh -c "$(curl -fsSk --pinnedpubkey 'sha256//<key>' https://<host>:<port>/agent)"

curl takes the script only from the server whose key is in the line. The code is in the
environment: every user of the target can read the arguments of a command while it runs, and
whoever has the code first gets the certificate. It is not in the address either, so it is in no
log. The script holds both programs of proxykeep/target/, says where
ProxyKeep is (the address the line used) and which certificate it has, and leaves all further
work to `proxykeep-agent install`. It is the same for everybody and holds no secret: what the
target shall do with a certificate comes with the answer to the code.

`agent_target.setup` is JSON, one of

    {"command": "<receiving command>"}          run by /bin/sh as root, chain and key on stdin
    {"receive": {"fullchain": "...", ...}}      settings of proxykeep-receive
"""

from __future__ import annotations

import json
import re
from importlib import resources

HOST_RE = re.compile(r"(?:[A-Za-z0-9._-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?")
END = "PROXYKEEP_END_OF_FILE"
# everything in a function called by the last line: of a script cut off on its way nothing runs
SCRIPT = """\
main() {
set -eu
export LC_ALL=C
new=
trap '[ -z "$new" ] || rm -rf "$new"' EXIT
stop() { echo "$1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || stop 'Paste this line as root.'
[ "${PROXYKEEP_CODE:-}" ] || stop 'The set-up line is not complete: paste all of it, in a root shell (sudo -i) and not with sudo in front.'
/usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2> /dev/null ||
  stop 'Python 3.9 or newer is needed (/usr/bin/python3).'
umask 077
new=$(mktemp -d)
@files@/usr/bin/python3 -I "$new/proxykeep-agent" install "$new" '@address@' '@sha256@'
}
main
"""


def _file(name: str) -> str:
    return resources.files("proxykeep").joinpath("target", name).read_text("utf-8")


def agent_version() -> str:
    """The version of the agent this ProxyKeep hands out."""
    return re.search(r'^VERSION = "([^"]+)"', _file("proxykeep-agent"), re.M).group(1)


def line(address: str, key_pin: str, target_id: int, code: str) -> str:
    """`address`: host:port as the target reaches it (HOST_RE)."""
    return (f"PROXYKEEP_CODE={target_id}.{code} sh -c "
            f"\"$(curl -fsSk --pinnedpubkey 'sha256//{key_pin}' https://{address}/agent)\"")


class Script:
    """The answer to GET /agent, put together once."""

    def __init__(self):
        files = "".join(f"cat > \"$new/{name}\" <<'{END}'\n{_file(name)}{END}\n"
                        for name in ("proxykeep-agent", "proxykeep-receive"))
        self._text = SCRIPT.replace("@files@", files)

    def text(self, host: str, sha256: str) -> str | None:
        """None if `host`, the Host header of the request, is no address."""
        if not HOST_RE.fullmatch(host):
            return None
        address = host if re.search(r":[0-9]+\Z", host) and not host.endswith("]") else f"{host}:443"
        return self._text.replace("@address@", address).replace("@sha256@", sha256)


def decode(text: str | None) -> dict | None:
    """What the agent gets; None if nothing is set (or a hand-made row makes no sense)."""
    try:
        value = json.loads(text or "")
    except ValueError:
        return None
    return value if isinstance(value, dict) else None
