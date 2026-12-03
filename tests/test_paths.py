import os
from pathlib import Path

from macwatchdog import paths


def test_data_dir_respects_env(tmp_path, monkeypatch):
    monkeypatch.setenv("MACWATCHDOG_DATA_DIR", str(tmp_path / "custom"))
    result = paths.data_dir()
    assert result == tmp_path / "custom"
    assert result.exists()


def test_subdirectories_are_created(tmp_path, monkeypatch):
    monkeypatch.setenv("MACWATCHDOG_DATA_DIR", str(tmp_path))
    assert paths.quarantine_dir().exists()
    assert paths.agents_quarantine_dir().exists()
    assert paths.login_items_quarantine_dir().exists()
    assert paths.ports_quarantine_dir().exists()
    assert paths.snapshots_dir().exists()


def test_non_dir_helpers_return_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("MACWATCHDOG_DATA_DIR", str(tmp_path))
    assert isinstance(paths.timeline_log(), Path)
    assert isinstance(paths.mdm_state_file(), Path)
    assert isinstance(paths.watchlist_file(), Path)


def test_restore_ownership_noop_when_not_root(tmp_path, monkeypatch):
    from macwatchdog import paths

    monkeypatch.setenv("MACWATCHDOG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(paths, "_ownership_hook_registered", False)
    calls = []
    monkeypatch.setattr(paths, "_restore_ownership", lambda *a: calls.append(a))
    monkeypatch.setattr(paths.os, "geteuid", lambda: 501)
    paths.data_dir()
    assert calls == []


def _as_root(monkeypatch, home):
    monkeypatch.setattr(paths, "_ownership_hook_registered", False)
    monkeypatch.setattr(paths.os, "geteuid", lambda: 0)
    monkeypatch.setattr(paths, "_home_for_uid", lambda uid: home)
    monkeypatch.setenv("SUDO_UID", "501")
    monkeypatch.setenv("SUDO_GID", "20")


def test_root_uses_user_db_home_and_ignores_env_override(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    _as_root(monkeypatch, home)
    monkeypatch.setenv("MACWATCHDOG_DATA_DIR", str(tmp_path / "attacker"))
    calls = []
    monkeypatch.setattr(paths, "_restore_ownership", lambda *a: calls.append(a))
    monkeypatch.setattr(paths.atexit, "register", lambda *a: calls.append(("atexit",) + a[1:]))
    base = paths.data_dir()
    assert base == home / "Library" / "Application Support" / "macwatchdog"
    assert base.is_dir()
    assert not (tmp_path / "attacker").exists()
    assert (home, 501, 20) in calls
    assert ("atexit", home, 501, 20) in calls


def test_root_refuses_symlinked_component(tmp_path, monkeypatch):
    import pytest

    home = tmp_path / "home"
    home.mkdir()
    target = tmp_path / "etc"
    target.mkdir()
    (home / "Library").symlink_to(target)
    _as_root(monkeypatch, home)
    with pytest.raises(PermissionError):
        paths.data_dir()
    assert list(target.iterdir()) == []


def _record_fchown(monkeypatch):
    seen = []
    monkeypatch.setattr(paths.os, "fchown", lambda fd, u, g: seen.append(os.fstat(fd).st_ino))
    return seen


def test_restore_ownership_does_not_escape_via_links(tmp_path, monkeypatch):
    home = tmp_path / "home"
    base = home / "Library" / "Application Support" / "macwatchdog"
    (base / "sub").mkdir(parents=True)
    (base / "a.json").write_text("x")
    (base / "sub" / "b.json").write_text("x")
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret"
    secret.write_text("root only")
    (base / "link_dir").symlink_to(outside)
    (base / "link_file").symlink_to(secret)
    os.link(secret, base / "hard")

    seen = _record_fchown(monkeypatch)
    paths._restore_ownership(home, os.getuid(), os.getgid())

    ino = lambda p: os.lstat(p).st_ino
    assert ino(base) in seen
    assert ino(base / "sub") in seen
    assert ino(base / "a.json") in seen
    assert ino(base / "sub" / "b.json") in seen
    assert ino(secret) not in seen
    assert ino(outside) not in seen


def test_restore_ownership_refuses_symlinked_base(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "Library" / "Application Support").mkdir(parents=True)
    outside = tmp_path / "etc"
    outside.mkdir()
    (outside / "pam").write_text("x")
    (home / "Library" / "Application Support" / "macwatchdog").symlink_to(outside)

    seen = _record_fchown(monkeypatch)
    paths._restore_ownership(home, os.getuid(), os.getgid())
    assert seen == []


def test_owner_uid_from_parent_when_no_sudo(tmp_path, monkeypatch):
    from macwatchdog import paths

    monkeypatch.delenv("SUDO_UID", raising=False)
    base = tmp_path / "Application Support" / "macwatchdog"
    st = tmp_path.stat()
    expected = None if st.st_uid == 0 else (st.st_uid, st.st_gid)
    assert paths._owner_uid_gid(base) == expected


def test_owner_uid_skips_root_owned_existing_base(tmp_path, monkeypatch):
    """A data dir already left root-owned by an earlier elevated run must
    still resolve to the owner of the enclosing user directory."""
    import pathlib

    monkeypatch.delenv("SUDO_UID", raising=False)
    base = tmp_path / "macwatchdog"
    base.mkdir()

    real_stat = pathlib.Path.stat

    def fake_stat(self, **kwargs):
        st = real_stat(self, **kwargs)
        if self == base:
            return os.stat_result(
                (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0,
                 st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
            )
        return st

    monkeypatch.setattr(pathlib.Path, "stat", fake_stat)
    parent = tmp_path.stat()
    expected = None if parent.st_uid == 0 else (parent.st_uid, parent.st_gid)
    assert paths._owner_uid_gid(base) == expected


def test_sudo_env_garbage_does_not_crash_or_choose_gid(tmp_path, monkeypatch):
    monkeypatch.setattr(paths.os, "geteuid", lambda: 0)
    for bad in ("\u00b2", "99999999999999999999", "-1", "abc", "0"):
        monkeypatch.setenv("SUDO_UID", bad)
        paths._owner_uid_gid(tmp_path / "x")  # must not raise
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    monkeypatch.setenv("SUDO_GID", "4294967295")
    import pwd
    assert paths._owner_uid_gid(tmp_path) == (os.getuid(), pwd.getpwuid(os.getuid()).pw_gid)
