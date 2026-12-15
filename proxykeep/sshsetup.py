# SPDX-License-Identifier: GPL-3.0-or-later
"""The setup block of an SSH target (stage 3c): shell text to paste on the target as root.

It enters ProxyKeep's public key into the target user's `authorized_keys` with a forced
command and prints the host key fingerprints. It asks nothing and can run again: the lines
that end with ProxyKeep's key comment are replaced, all others stay as they are.

How it is built:

- The steps run in a shell of their own that reads them from a quoted here-document, so
  nothing in them is expanded by the shell they are pasted into, and an error ends that
  shell, not the session.
- For another user than root that shell runs as this user (`su`): root never writes into a
  folder the user controls, and the files belong to the user without a `chown`.
- The new file is written beside the old one and renamed over it, so a full disk cannot
  leave a half-written `authorized_keys`. A symbolic link is followed, not replaced (on a
  Proxmox VE node root's file links into the cluster file system).
- Plain POSIX sh with awk, mktemp and readlink, as in Debian, Ubuntu and Alpine.
"""

from __future__ import annotations

import re
import shlex

from proxykeep.certcheck import Problem

DEFAULT_RECEIVER = "/usr/local/sbin/proxykeep-receive"
MAX_RECEIVER = 255
# printable ASCII; `"` would end the option in authorized_keys and `\` escape its end
RECEIVER_RE = re.compile(r'[ !#-\[\]-~]+')
COMMENT = "proxykeep"                       # the comment of ClientKey.public
DELIMITER = "PROXYKEEP"


def check_receiver(text: str) -> tuple[str | None, list[Problem]]:
    """The receiving command of a target; empty: none known."""
    text = text.strip(" ")
    if not text:
        return None, []
    if len(text) > MAX_RECEIVER:
        return text, [Problem("targets.err.receiver_long", {"max": MAX_RECEIVER})]
    if not RECEIVER_RE.fullmatch(text):
        return text, [Problem("targets.err.receiver")]
    return text, []


def options(source: str, receiver: str) -> str:
    """The options in front of the key in `authorized_keys`."""
    return f'from="{source}",restrict,command="{receiver}"'


BODY = """\
set -eu
from={source}
{guard}if [ "$(id -un)" != {user} ]; then echo 'Nothing changed: run this block as root.' >&2; exit 1; fi
umask 077
home=$(getent passwd {user} | cut -d: -f6)
mkdir -p "${{home:=$HOME}}/.ssh"
keys=$(readlink -f "$home/.ssh/authorized_keys")
new=$(mktemp "$keys.XXXXXX")
trap 'rm -f "$new"' EXIT
if [ -e "$keys" ]; then awk '/^[ \\t]*#/ || $NF != "{comment}"' "$keys" > "$new"; fi
printf 'from="%s",%s\\n' "$from" {rest} >> "$new"
mv "$new" "$keys"
echo "$keys: $(grep -c . "$keys") lines, $(grep -c ' {comment}$' "$keys") for ProxyKeep"
for k in /etc/ssh/ssh_host_*_key.pub; do if [ -e "$k" ]; then ssh-keygen -lf "$k"; fi; done
"""
GUARD = """\
case $from in '<'*) echo 'Nothing changed: enter the address behind from= first.' >&2; exit 1;; esac
"""


def block(user: str, receiver: str, public: str, source: str | None, placeholder: str) -> str:
    """The block for one target. `public` is the line of the client key with its comment.
    Without `source` the block holds `<placeholder>` in its place and does nothing until
    that is replaced."""
    shell = "sh" if user == "root" else f"su -s /bin/sh {shlex.quote(user)}"
    body = BODY.format(source=shlex.quote(source or f"<{placeholder}>"), guard="" if source else GUARD,
                       user=shlex.quote(user), comment=COMMENT,
                       rest=shlex.quote(f'restrict,command="{receiver}" {public}'))
    return f"{shell} <<'{DELIMITER}'\n{body}{DELIMITER}\n"
