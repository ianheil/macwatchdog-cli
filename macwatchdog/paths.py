"""Filesystem paths used by macWatchdog.

Runtime data (quarantine backups, snapshots, timeline log, MDM state) is stored
under macOS's Application Support directory by default so the source tree stays
clean and the data survives reinstalls.

Tests or users who want to override the location can set the
``MACWATCHDOG_DATA_DIR`` environment variable to any writable directory.
"""

from __future__ import annotations

import atexit
import os
import pwd
import stat
from pathlib import Path

_ownership_hook_registered = False

# Components of the default data dir below the user's home directory.
_DATA_SUBPATH = ("Library", "Application Support", "macwatchdog")


def _owner_uid_gid(base: Path) -> tuple[int, int] | None:
    """Return the (uid, gid) the data tree should belong to when running as root.

    Elevated runs (``sudo``, or the GUI's ``do shell script ... with
    administrator privileges``) keep the invoking user's ``$HOME`` and would
    otherwise leave root-owned files that the user's later runs cannot write.
    Prefer ``SUDO_UID``/``SUDO_GID``; otherwise inherit from the nearest
    existing ancestor of ``base`` (normally ``~/Library/Application Support``).
    The uid only selects who receives ownership; which files are touched is
    decided by :func:`_open_data_dir_nofollow`, never by the environment.
    """
    sudo_uid = os.environ.get("SUDO_UID", "")
    if sudo_uid.isascii() and sudo_uid.isdecimal() and 0 < int(sudo_uid) < 2**31:
        # The gid comes from the user database, never from SUDO_GID.
        try:
            return int(sudo_uid), pwd.getpwuid(int(sudo_uid)).pw_gid
        except KeyError:
            return None
    probe = base
    while probe != probe.parent:
        if probe.exists():
            try:
                st = probe.stat()
            except OSError:
                return None
            if st.st_uid != 0:
                return (st.st_uid, st.st_gid)
            # Root-owned ancestors are exactly the damage this repairs:
            # keep ascending until we reach a directory the user owns.
            # A genuine root HOME never yields a non-root owner and
            # correctly falls through to None.
        probe = probe.parent
    return None


def _home_for_uid(uid: int) -> Path | None:
    """Home directory from the user database, not from ``$HOME``."""
    try:
        return Path(pwd.getpwuid(uid).pw_dir)
    except KeyError:
        return None


def _open_data_dir_nofollow(home: Path, create: bool) -> int | None:
    """Open ``home/Library/Application Support/macwatchdog`` without following
    a symlink at any component below ``home``. Returns a directory fd, or
    None if any component is missing (and ``create`` is False), is a symlink,
    or is not a directory. Missing components are created as root and are
    chowned back by the caller's walk."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None
    for name in _DATA_SUBPATH:
        try:
            if create:
                try:
                    os.mkdir(name, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            nxt = os.open(name, flags, dir_fd=fd)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = nxt
    return fd


def _chown_entry(name: str, dir_fd: int, uid: int, gid: int) -> None:
    """fchown one directory entry if it is a real directory, or a regular
    file with no other hard links. Symlinks are never followed (O_NOFOLLOW)
    and a hard-linked file could be an alias for a root-owned file elsewhere,
    so both are skipped."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError:
        return
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1):
            os.fchown(fd, uid, gid)
    except (OSError, OverflowError, ValueError):
        pass
    finally:
        os.close(fd)


def _restore_ownership(home: Path, uid: int, gid: int) -> None:
    """chown the data dir under ``home`` and everything in it to ``uid:gid``.

    Runs as root over a user-writable tree, so it works only through file
    descriptors: the path to the data dir is opened component by component
    with O_NOFOLLOW, the walk uses ``os.fwalk`` (which refuses to descend
    into a directory swapped for a symlink), and each entry is opened with
    O_NOFOLLOW and fchown'd only after fstat. Never raises."""
    base_fd = _open_data_dir_nofollow(home, create=False)
    if base_fd is None:
        return
    try:
        os.fchown(base_fd, uid, gid)
        for _root, dirs, files, root_fd in os.fwalk(".", dir_fd=base_fd, follow_symlinks=False):
            for name in dirs + files:
                _chown_entry(name, root_fd, uid, gid)
    except (OSError, OverflowError, ValueError):
        pass
    finally:
        os.close(base_fd)


def _root_data_dir() -> Path:
    """Data dir for a root run: always the invoking user's default location,
    resolved from the user database. ``MACWATCHDOG_DATA_DIR`` and ``$HOME``
    are ignored as root because the environment of an elevated run can come
    from a less-privileged process."""
    global _ownership_hook_registered
    env_home = Path(os.environ.get("HOME") or "/var/root")
    owner = _owner_uid_gid(env_home.joinpath(*_DATA_SUBPATH))
    home = _home_for_uid(owner[0]) if owner else None
    if owner is None or home is None:
        # Genuine root session: root's own data dir, nothing to hand back.
        base = Path("/var/root").joinpath(*_DATA_SUBPATH)
        base.mkdir(parents=True, exist_ok=True)
        return base
    fd = _open_data_dir_nofollow(home, create=True)
    if fd is None:
        raise PermissionError(
            f"Refusing to use {home.joinpath(*_DATA_SUBPATH)} as root: a component "
            "is a symlink or not a directory."
        )
    os.close(fd)
    if not _ownership_hook_registered:
        _ownership_hook_registered = True
        uid, gid = owner
        _restore_ownership(home, uid, gid)
        atexit.register(_restore_ownership, home, uid, gid)
    return home.joinpath(*_DATA_SUBPATH)


def data_dir() -> Path:
    """Return the root directory for persistent macWatchdog data.

    Precedence (non-root):
        1. ``MACWATCHDOG_DATA_DIR`` environment variable
        2. ``~/Library/Application Support/macwatchdog``
    As root, see :func:`_root_data_dir`.
    The directory is created on first access.
    """
    if os.geteuid() == 0:
        return _root_data_dir()
    override = os.environ.get("MACWATCHDOG_DATA_DIR")
    if override:
        base = Path(override).expanduser()
    else:
        base = Path.home().joinpath(*_DATA_SUBPATH)
    base.mkdir(parents=True, exist_ok=True)
    return base


def quarantine_dir() -> Path:
    path = data_dir() / "quarantine"
    path.mkdir(parents=True, exist_ok=True)
    return path


def agents_quarantine_dir() -> Path:
    path = quarantine_dir() / "agents"
    path.mkdir(parents=True, exist_ok=True)
    return path


def login_items_quarantine_dir() -> Path:
    path = quarantine_dir() / "login_items"
    path.mkdir(parents=True, exist_ok=True)
    return path


def ports_quarantine_dir() -> Path:
    path = quarantine_dir() / "ports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def kexts_quarantine_dir() -> Path:
    path = quarantine_dir() / "kexts"
    path.mkdir(parents=True, exist_ok=True)
    return path


def snapshots_dir() -> Path:
    path = data_dir() / "snapshots"
    path.mkdir(parents=True, exist_ok=True)
    return path


def timeline_log() -> Path:
    return data_dir() / "timeline.jsonl"


def mdm_state_file() -> Path:
    return data_dir() / "mdm_state.json"


def watchlist_file() -> Path:
    return data_dir() / "auto_remove_watchlist.json"


def scan_history_file() -> Path:
    return data_dir() / "scan_history.json"
