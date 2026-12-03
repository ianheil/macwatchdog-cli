"""Tests for kext quarantine/restore, focused on the root restore path.

restore_kexts() runs as root in real use, and the .meta sidecar it reads
lives in a user-writable directory — a crafted original_path must never
redirect the move outside /Library/Extensions/.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from macwatchdog import paths
from macwatchdog.managers import kexts


def _quarantined_kext(name: str, original_path: str) -> Path:
    backup = paths.kexts_quarantine_dir() / "backup_20260101-000000"
    backup.mkdir(parents=True, exist_ok=True)
    src = backup / name
    src.write_text("payload")
    meta = src.with_suffix(src.suffix + ".meta")
    meta.write_text(json.dumps({"original_path": original_path}))
    return src


@pytest.fixture
def moves(monkeypatch):
    """Record shutil.move calls instead of touching the filesystem."""
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        kexts.shutil, "move", lambda src, dst: calls.append((src, dst))
    )
    return calls


def test_restore_honest_meta(moves):
    src = _quarantined_kext("Good.kext", "/Library/Extensions/Good.kext")
    restored, failed = kexts.restore_kexts([src])
    assert restored == ["/Library/Extensions/Good.kext"]
    assert failed == []
    assert moves == [(str(src), "/Library/Extensions/Good.kext")]


@pytest.mark.parametrize(
    "evil",
    [
        "/Library/Extensions/../LaunchDaemons/evil.plist",
        "/Library/Extensions/../../etc/sudoers.d/evil",
        "/Library/LaunchDaemons/evil.plist",
        "/tmp/evil",
        "/Library/Extensions/sub/dir/evil.kext",
    ],
)
def test_restore_rejects_traversal_meta(moves, evil):
    src = _quarantined_kext("Evil.kext", evil)
    restored, failed = kexts.restore_kexts([src])
    assert restored == []
    assert len(failed) == 1
    assert moves == []


def test_restore_without_meta_uses_kext_dir(moves):
    src = _quarantined_kext("NoMeta.kext", "/Library/Extensions/NoMeta.kext")
    src.with_suffix(src.suffix + ".meta").unlink()
    restored, failed = kexts.restore_kexts([src])
    assert restored == ["/Library/Extensions/NoMeta.kext"]
    assert failed == []
