# SPDX-License-Identifier: GPL-3.0-or-later
"""The set-up line pasted for real: as root, with the systemd of this machine. It installs into
/usr/local and /etc and removes it again, so it runs only where it is asked for, on a machine
that is thrown away (the CI): PROXYKEEP_TEST_SYSTEMD=1, otherwise conftest.py leaves it out."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from test_agents import port  # noqa: F401 - fixture

from proxykeep.agents import setup, targets

DROP_IN = Path("/etc/systemd/system/proxykeep-agent.timer.d")


def sh(*args, text=None):
    r = subprocess.run(args if text is None else ["/bin/sh", "-c", text], capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def test_the_whole_way(port, tmp_path):  # noqa: F811
    site, _, state = port
    folder = Path("/etc/ssl/proxykeep-test")
    folder.mkdir()
    left = tmp_path / "left"                                # a service that the reload starts anew by itself
    (tmp_path / "reload").write_text(f"#!/bin/sh\nsleep 300 > /dev/null 2>&1 &\necho $! > {left}\n")
    (tmp_path / "reload").chmod(0o755)
    try:
        targets.edit(site.engine, site.target, "svc", True, json.dumps({"receive": {
            "fullchain": f"{folder}/full.pem", "key": f"{folder}/key.pem", "reload": str(tmp_path / "reload")}}))
        text = setup.line(f"127.0.0.1:{state.settings.agent_port}", state.agents.identity().key_pin, site.target,
                          targets.new_code(site.engine, site.target))
        code, said = sh(text=text)
        assert code == 0 and "First look: nothing waits" in said and "systemd starts it" in said, said
        assert sh("systemctl", "is-enabled", "proxykeep-agent.timer")[1] == "enabled\n"
        assert sh("systemctl", "is-active", "proxykeep-agent.timer")[1] == "active\n"
        assert "proxykeep-agent.service" in sh("systemctl", "list-timers", "--no-pager")[1]
        code, said = sh("systemd-analyze", "verify", "/etc/systemd/system/proxykeep-agent.service",
                        "/etc/systemd/system/proxykeep-agent.timer")
        assert code == 0 and "proxykeep-agent" not in said, said

        [delivery], _, sha = site.offer(now=targets.now_utc())              # the timer fetches it, only faster here
        DROP_IN.mkdir()
        (DROP_IN / "fast.conf").write_text("[Timer]\nOnCalendar=\nOnCalendar=*:*:0/2\nRandomizedDelaySec=0\n"
                                           "AccuracySec=1s\n")
        sh("systemctl", "daemon-reload")
        sh("systemctl", "restart", "proxykeep-agent.timer")
        end = time.monotonic() + 60
        while site.log(delivery).status != "done" and time.monotonic() < end:
            time.sleep(0.5)
        # ProxyKeep knows the result before the agent writes its line: let the run end, and the journal take it
        while sh("systemctl", "is-active", "proxykeep-agent.service")[1] == "activating\n" and time.monotonic() < end:
            time.sleep(0.2)
        sh("journalctl", "--sync")
        journal = sh("journalctl", "-u", "proxykeep-agent.service", "--no-pager")[1]
        assert site.log(delivery).color == "green", journal
        assert sha in journal and "PRIVATE KEY" not in journal
        os.kill(int(left.read_text()), signal.SIGTERM)      # still there after the run, or this raises
        assert (folder / "key.pem").stat().st_mode & 0o777 == 0o600
    finally:
        shutil.rmtree(DROP_IN, ignore_errors=True)
        code, said = sh("/usr/local/sbin/proxykeep-agent", "uninstall")
        shutil.rmtree(folder)
    assert code == 0, said
    for path in ("/usr/local/sbin/proxykeep-agent", "/usr/local/lib/proxykeep-agent", "/etc/proxykeep-agent",
                 "/etc/systemd/system/proxykeep-agent.timer", "/etc/systemd/system/proxykeep-agent.service"):
        assert not os.path.exists(path)
    assert sh("systemctl", "is-active", "proxykeep-agent.timer")[1] == "inactive\n"
