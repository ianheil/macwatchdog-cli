"""SSH authorized_keys audit.

Checks ~/.ssh/authorized_keys for the current user, root (/var/root on macOS),
and all accounts under /Users/. Any populated authorized_keys file grants
passwordless SSH access and is a high-priority finding.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from ..result import CheckResult
from ..severity import Severity


def _home_dirs() -> list[Path]:
    candidates: list[Path] = [
        Path.home(),
        Path("/var/root"),          # root on macOS (not /root)
    ]
    users = Path("/Users")
    if users.is_dir():
        for d in sorted(users.iterdir()):
            if d.is_dir() and not d.name.startswith(".") and d not in candidates:
                candidates.append(d)
    return candidates


_MAX_KEYS_BYTES = 1 << 20


def _read_keys(home: Path) -> list[str] | None:
    """Read non-comment lines from ``home/.ssh/authorized_keys``.

    This check runs as root in the elevated scan over directories users
    control, so ``.ssh`` and the file are opened with O_NOFOLLOW, the file
    must be a regular file owned by the home's owner or root, and the read
    is capped. Returns None if there is no such file. Raises
    PermissionError if it exists but cannot be read, so callers can surface
    it rather than treat it as empty.
    """
    try:
        home_uid = os.stat(home).st_uid
        ssh_fd = os.open(home / ".ssh", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except PermissionError:
        raise
    except OSError:
        return None  # .ssh is a symlink or not a directory
    try:
        try:
            fd = os.open("authorized_keys", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=ssh_fd)
        except FileNotFoundError:
            return None
        except PermissionError:
            raise
        except OSError:
            return None  # symlink
    finally:
        os.close(ssh_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (home_uid, 0):
            return None
        data = os.read(fd, _MAX_KEYS_BYTES)
    finally:
        os.close(fd)
    text = data.decode("utf-8", errors="replace")
    return [
        ln.strip() for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def check_authorized_keys() -> CheckResult:
    findings: list[str] = []
    unreadable: list[str] = []

    for home in _home_dirs():
        ak = home / ".ssh" / "authorized_keys"
        try:
            keys = _read_keys(home)
        except PermissionError:
            # File exists but is unreadable (likely root's directory).
            # Surface as a note rather than silently skipping it.
            unreadable.append(str(ak))
            continue
        except OSError:
            continue
        if not keys:
            continue
        findings.append(f"{ak}  [{len(keys)} key(s)]")
        for key in keys[:3]:
            preview = key[:100] + ("…" if len(key) > 100 else "")
            findings.append(f"  {preview}")
        if len(keys) > 3:
            findings.append(f"  … and {len(keys) - 3} more")

    if findings:
        return CheckResult(
            label="SSH Authorized Keys",
            status="ALERT",
            severity=Severity.HIGH,
            info=findings,
            tip="Each key in authorized_keys grants passwordless SSH login. Remove any you don't recognise.",
        )

    if unreadable:
        return CheckResult(
            label="SSH Authorized Keys",
            status="UNKNOWN",
            severity=Severity.LOW,
            info=[f"# Could not read all key files"] + [f"  {p}" for p in unreadable],
            tip="macWatchdog checked the current user's SSH keys. Other accounts' keys couldn't be read on this scan.",
        )

    return CheckResult(
        label="SSH Authorized Keys",
        status="OK",
        info="none found",
    )
