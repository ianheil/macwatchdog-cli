import os

from macwatchdog.audit import authorized_keys as ak


def test_symlinked_keys_file_not_followed(tmp_path):
    (tmp_path / ".ssh").mkdir()
    secret = tmp_path / "secret"
    secret.write_text("ROOTONLY line\n")
    (tmp_path / ".ssh" / "authorized_keys").symlink_to(secret)
    assert ak._read_keys(tmp_path) is None


def test_symlinked_ssh_dir_not_followed(tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    (other / "authorized_keys").write_text("ssh-ed25519 AAAA x\n")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".ssh").symlink_to(other)
    assert ak._read_keys(home) is None


def test_fifo_not_read(tmp_path):
    (tmp_path / ".ssh").mkdir()
    os.mkfifo(tmp_path / ".ssh" / "authorized_keys")
    assert ak._read_keys(tmp_path) is None


def test_regular_file_read(tmp_path):
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "authorized_keys").write_text("# c\nssh-ed25519 AAAA me\n")
    assert ak._read_keys(tmp_path) == ["ssh-ed25519 AAAA me"]
