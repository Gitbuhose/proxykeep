# SPDX-License-Identifier: GPL-3.0-or-later
"""The setup block of an SSH target (stage 3c): shell text to paste on the target as root.

It prints the host key fingerprints and enters ProxyKeep's public key into the target user's
`authorized_keys` with a forced command. It asks nothing and can run again: lines with this
key, or with a key whose whole comment is `proxykeep`, are replaced (and printed), all others
stay as they are. Whatever goes wrong, it says "Nothing changed".

How it is built:

- The steps run in a shell of their own that reads them from a quoted here-document, so
  nothing in them is expanded by the shell they are pasted into, and an error ends that
  shell, not the session.
- For another user than root that shell runs as this user (`su`): root never writes into a
  folder the user controls, and the files belong to the user without a `chown`.
- The new file is written beside the old one, read back, and renamed over it: a full disk
  must not cost a key (busybox awk ends with 0 after a failed write, found in review). A
  symbolic link is followed, not replaced (on a Proxmox VE node root's file links into the
  cluster file system).
- A receiving command given by its path must be there already, so a working line is never
  replaced by one that cannot run.
- Plain POSIX sh with awk, mktemp and readlink, as in Debian, Ubuntu and Alpine.
"""

from __future__ import annotations

import re
import shlex

from proxykeep import __version__
from proxykeep.certcheck import Problem

DEFAULT_RECEIVER = "/usr/local/sbin/proxykeep-receive"
# the file proxykeep/target/proxykeep-receive of this version (tests compare it)
RECEIVER_SHA256 = "39b19989d6a20e8375e31ff42d3a2b0ab9b89d8ac7099f43ccff56ab9c74f5ab"
RECEIVER_URL = "https://raw.githubusercontent.com/gitbuhose/proxykeep/{tag}/proxykeep/target/proxykeep-receive"
MAX_RECEIVER = 255
# printable ASCII; `"` would end the option in authorized_keys and `\` escape its end
RECEIVER_RE = re.compile(r'[ !#-\[\]-~]+')
PATH_RE = re.compile(r"/[A-Za-z0-9._/+ -]+")
USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,31}")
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


BODY = """\
export LC_ALL=C
for k in /etc/ssh/ssh_host_*_key.pub; do [ ! -e "$k" ] || ssh-keygen -lf "$k" || :; done
set -eu
new= ok=
trap '[ -z "$new" ] || rm -f "$new"; [ "$ok" ] || echo "Nothing changed." >&2' EXIT
stop() {{ echo "$1" >&2; exit 1; }}
from={source}
{guard}[ "$(id -u)" = "$(id -u {user})" ] || stop 'Run this block as root.'
{present}umask 077
home=$(getent passwd {user} | cut -d: -f6)
mkdir -p "${{home:=$HOME}}/.ssh"
keys=$(readlink -f "$home/.ssh/authorized_keys") || stop "$home/.ssh/authorized_keys leads nowhere."
text=
if [ -e "$keys" ]; then
  [ -f "$keys" ] || stop "$keys is no file."
  text=$(awk '{{ line = $0; sub(/[ \\t\\r]+$/, ""); gsub(/[ \\t]+/, " ") }}
    !/^ ?#/ && (index(" " $0 " ", " {key} ") || $NF == "{comment}" && $(NF-1) ~ /^AAAA/) {{
      print "replaced: " line | "cat >&2"; next }}
    {{ print line }}' "$keys")
fi
text="${{text:+$text
}}from=\\"$from\\","{rest}
new=$(mktemp "$keys.XXXXXX")
printf '%s\\n' "$text" > "$new"
[ "$(cat "$new")" = "$text" ] || stop "$new could not be written."
mv "$new" "$keys"
ok=1
echo "$keys: $(grep -c . "$keys") lines, one of them for ProxyKeep."
"""
GUARD = """\
case $from in ''|*[!0-9A-Fa-f.:/,]*) stop 'Enter the address after from= first.';; esac
"""
PRESENT = """\
[ -x {path} ] || stop {message}
"""


def _path(receiver: str) -> str | None:
    """The program of a receiving command that starts with an absolute path; None also where
    the shell would make something else of it (`/x;y`, `/x$HOME`)."""
    try:
        words = shlex.split(receiver)
    except ValueError:
        return None
    return words[0] if words and PATH_RE.fullmatch(words[0]) else None


def block(user: str, receiver: str, public: str, source: str | None, placeholder: str) -> str | None:
    """The block for one target. `public` is the line of the client key with its comment.
    Without `source` the block holds `<placeholder>` in its place and does nothing until
    that is replaced. None for a user or command the forms would refuse: a line break in a
    value (a database changed by hand) must not end the here-document."""
    if not USER_RE.fullmatch(user) or not RECEIVER_RE.fullmatch(receiver):
        return None
    path = _path(receiver)
    present = PRESENT.format(path=shlex.quote(path), message=shlex.quote(
        f"The receiving command is not there (or not executable): {path}")) if path else ""
    shell = "sh" if user == "root" else f"su -s /bin/sh {shlex.quote(user)}"
    body = BODY.format(source=shlex.quote(source or f"<{placeholder}>"), guard="" if source else GUARD,
                       user=shlex.quote(user), comment=COMMENT, present=present,
                       key=" ".join(public.split()[:2]),
                       rest=shlex.quote(f'restrict,command="{receiver}" {public}'))
    return f"{shell} <<'{DELIMITER}'\n{body}{DELIMITER}\n"


INSTALL = """\
sh <<'{delimiter}'
set -eu
new={path}.new ok=
trap 'rm -f "$new"; [ "$ok" ] || echo "Nothing changed." >&2' EXIT
stop() {{ echo "$1" >&2; exit 1; }}
[ "$(id -u)" = 0 ] || stop 'Run this block as root.'
/usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || stop 'Python 3.9 or newer is needed.'
command -v curl > /dev/null || stop 'curl is needed.'
umask 022
mkdir -p "${{new%/*}}"
curl -fsSL -o "$new" {url}
echo "{sha}  $new" | sha256sum -c -
chmod 755 "$new"
mv "$new" {path}
ok=1
[ -e /etc/proxykeep-receive.conf ] || {path} --init
{delimiter}
"""


def release_tag(version: str = __version__) -> str:
    """The git tag of a version: 0.3.0 → v0.3.0, 0.3.0rc1 → v0.3.0-rc.1."""
    return "v" + re.sub(r"rc(\d+)$", r"-rc.\1", version)


def install_block(receiver: str | None) -> str | None:
    """The text that installs the generic receiver of this version, for a target that uses it.
    A build between two releases has no tag of its own: the download or the checksum stops it."""
    if not receiver or _path(receiver) != DEFAULT_RECEIVER:
        return None
    return INSTALL.format(delimiter=DELIMITER, path=DEFAULT_RECEIVER, sha=RECEIVER_SHA256,
                          url=RECEIVER_URL.format(tag=release_tag()))
