from __future__ import annotations

from pathlib import Path

import pytest

from syrus.agent.host import HostAdapter, HostError


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / "notes.txt").write_text("hello")
    (tmp_path / "binary.dat").write_bytes(b"abc\x00def")
    (tmp_path / "subdir").mkdir()
    return tmp_path


def test_lists_and_reads_inside_root(root):
    h = HostAdapter([str(root)], {})
    listing = h.execute("fs.list", {"path": str(root)})
    assert {e["name"] for e in listing["entries"]} >= {"notes.txt", "subdir"}
    assert h.execute("fs.read", {"path": str(root / "notes.txt")})["content"] == "hello"


@pytest.mark.parametrize("path", ["C:\\Windows", "..", "subdir/../../outside"])
def test_path_escape_rejected(root, path):
    h = HostAdapter([str(root)], {})
    with pytest.raises(HostError):
        h.execute("fs.list", {"path": path})


def test_binary_read_and_unknown_command_rejected(root):
    h = HostAdapter([str(root)], {"hostname": ["hostname"]})
    with pytest.raises(HostError):
        h.execute("fs.read", {"path": str(root / "binary.dat")})
    with pytest.raises(HostError):
        h.execute("exec.run", {"command_id": "format"})
    result = h.execute("exec.run", {"command_id": "hostname"})
    assert result["exit_code"] == 0


def test_no_roots_means_no_fs_capabilities(tmp_path):
    h = HostAdapter([], {})
    assert "fs.read" not in h.offered()
    with pytest.raises(HostError):
        h.execute("fs.read", {"path": str(tmp_path)})
