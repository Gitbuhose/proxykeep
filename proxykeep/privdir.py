# SPDX-License-Identifier: GPL-3.0-or-later
"""A folder under DATA_DIR for files that hold keys: mode 700, files 600, links refused.

Shared by the ACME keys (`acme/keystore.py`) and the parcels for agents (`agents/vault.py`).
What goes in is encrypted by them; this part sees to whole files and to nobody else
reading or swapping them.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import secrets
import stat
from pathlib import Path

log = logging.getLogger("proxykeep.privdir")

STORE_RE = re.compile(r"[0-9a-f]{32}")
MAX_FILE = 16 * 1024

# KeyStoreError codes
MISSING, UNREADABLE, LOCKED, EXISTS, UNWRITABLE = "missing", "unreadable", "locked", "exists", "unwritable"


class KeyStoreError(RuntimeError):
    """`code`: missing, unreadable (no such permission, no PEM), locked (another secret or
    token), exists, unwritable. Never holds anything of a file."""

    def __init__(self, code: str, name: str):
        self.code, self.name = code, name
        super().__init__(f"{name}: {code}")


class PrivateDir:
    def __init__(self, folder: Path, max_file: int = MAX_FILE):
        self._dir, self._max = folder, max_file

    def _write(self, path: Path, data: bytes, name: str, *, replace: bool = False) -> None:
        """Whole or not at all: written beside its place, synced, then moved there. Without
        `replace` never over an existing file (link() fails if the name is taken, rename()
        would not)."""
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
        try:
            self._make_dir()
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                if replace:
                    os.replace(tmp, path)
                else:
                    os.link(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
            self._sync(self._dir)
        except FileExistsError:
            raise KeyStoreError(EXISTS, name) from None
        except OSError as exc:
            log.error("cannot write %s (%s)", path, exc.strerror)
            raise KeyStoreError(UNWRITABLE, name) from None

    def _make_dir(self) -> None:
        """The folder itself, not a link to one, and for nobody else (mode 700 also when it
        was there before)."""
        try:
            self._dir.mkdir(mode=0o700)
            self._sync(self._dir.parent)       # or a power cut takes the folder with the key
        except FileExistsError:
            pass
        fd = os.open(self._dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
                os.fchmod(fd, 0o700)
        finally:
            os.close(fd)

    @staticmethod
    def _sync(folder: Path) -> None:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _read(self, path: Path, name: str) -> bytes:
        """A plain file in the folder itself: links are refused, a pipe would block without
        O_NONBLOCK."""
        fds: list[int] = []
        data = b""
        try:
            fds.append(os.open(self._dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
            fds.append(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fds[0]))
            if not stat.S_ISREG(os.fstat(fds[1]).st_mode):
                raise KeyStoreError(UNREADABLE, name)
            while len(data) <= self._max and (part := os.read(fds[1], self._max + 1)):
                data += part
        except FileNotFoundError:
            raise KeyStoreError(MISSING, name) from None
        except OSError as exc:
            log.error("cannot read %s (%s)", path, exc.strerror)
            raise KeyStoreError(UNREADABLE, name) from None
        finally:
            for fd in fds:
                os.close(fd)
        if len(data) > self._max:
            raise KeyStoreError(UNREADABLE, name)
        return data

    def store_id(self) -> str:
        """A random name of this folder, made on first use. Two containers may share the
        database but not /data: an order goes on only where its key is."""
        path = self._dir / "store"
        for _ in range(2):
            try:
                text = self._read(path, "store").decode("ascii", "replace").strip()
            except KeyStoreError as exc:
                if exc.code != MISSING:
                    raise
            else:
                if not STORE_RE.fullmatch(text):
                    raise KeyStoreError(UNREADABLE, "store")
                return text
            try:
                self._write(path, (secrets.token_hex(16) + "\n").encode(), "store")
            except KeyStoreError as exc:
                if exc.code != EXISTS:                 # somebody else was quicker: read theirs
                    raise
        raise KeyStoreError(MISSING, "store")

    def _delete(self, file: str, name: str) -> None:
        """A file and any copy a stop in the middle of writing it left behind. Gone already is
        fine."""
        try:
            fd = os.open(self._dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        except OSError as exc:
            log.error("cannot delete the key %s (%s)", name, exc.strerror)
            raise KeyStoreError(UNWRITABLE, name) from None
        try:
            for left in os.listdir(fd):
                if left == file or left.startswith(f".{file}."):
                    with contextlib.suppress(FileNotFoundError):       # somebody else was quicker
                        os.unlink(left, dir_fd=fd)
            os.fsync(fd)
        except OSError as exc:
            log.error("cannot delete the key %s (%s)", name, exc.strerror)
            raise KeyStoreError(UNWRITABLE, name) from None
        finally:
            os.close(fd)
