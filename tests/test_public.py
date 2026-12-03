"""Public contract tests for the File System Access model."""

from __future__ import annotations

import pytest

from fsaccess import (
    close_session,
    create_handle,
    create_workspace,
    decode_handle,
    encode_handle,
    open_session,
    query_permission,
    request_permission,
    write_chunk,
)

ORIGIN = "https://example.com"
OTHER = "https://other.example.org"
PATH = "/docs/report.txt"
SPACED = "/docs/annual report.txt"


def _granted(mode: str = "readwrite", path: str = PATH) -> dict:
    handle = create_handle(ORIGIN, path)
    return request_permission(handle, mode, True)


def test_public_handle_creation() -> None:
    handle = create_handle(ORIGIN, PATH)
    assert handle == {
        "origin": ORIGIN,
        "path": PATH,
        "kind": "file",
        "mode": None,
        "state": "prompt",
    }
    assert create_handle(ORIGIN, "/a b", "directory")["kind"] == "directory"
    assert create_handle(ORIGIN, "/a b")["path"] == "/a b"
    for bad in (
        ("http://example.com", PATH),
        ("https://", PATH),
        ("https://example.com/docs", PATH),
        (ORIGIN, "docs/report.txt"),
        (ORIGIN, "/docs/../etc/passwd"),
        (ORIGIN, "/docs/"),
        (ORIGIN, "/docs/\x07name"),
    ):
        with pytest.raises(ValueError):
            create_handle(*bad)
    with pytest.raises(ValueError):
        create_handle(ORIGIN, PATH, "socket")


def test_public_permission_ladder() -> None:
    handle = create_handle(ORIGIN, PATH)
    assert query_permission(handle, "read") == "prompt"
    read_only = request_permission(handle, "read", True)
    assert read_only["state"] == "granted"
    assert read_only["mode"] == "read"
    assert query_permission(read_only, "read") == "granted"
    assert query_permission(read_only, "readwrite") == "prompt"
    upgraded = request_permission(read_only, "readwrite", True)
    assert upgraded["mode"] == "readwrite"
    assert query_permission(upgraded, "read") == "granted"
    assert query_permission(upgraded, "readwrite") == "granted"
    with pytest.raises(ValueError):
        request_permission(handle, "read", False)
    denied = dict(handle, state="denied")
    assert query_permission(denied, "read") == "denied"
    with pytest.raises(ValueError):
        request_permission(denied, "read", True)
    with pytest.raises(ValueError):
        query_permission(handle, "execute")


def test_public_session_gates() -> None:
    workspace = create_workspace(ORIGIN)
    handle = _granted()
    opened = open_session(workspace, handle, "readwrite")
    assert list(opened["sessions"]) == ["s0"]
    assert opened["locks"] == {PATH: "s0"}
    assert workspace["sessions"] == {}
    with pytest.raises(ValueError):
        open_session(workspace, create_handle(ORIGIN, PATH), "readwrite")
    with pytest.raises(ValueError):
        open_session(create_workspace(OTHER), handle, "readwrite")
    with pytest.raises(ValueError):
        open_session(opened, handle, "readwrite")
    read_handle = _granted("read", "/docs/notes.txt")
    reader = open_session(workspace, read_handle, "read")
    assert reader["locks"] == {}
    assert reader["sessions"]["s0"]["mode"] == "read"
    directory = create_handle(ORIGIN, "/docs", "directory")
    directory = request_permission(directory, "readwrite", True)
    with pytest.raises(ValueError):
        open_session(workspace, directory, "read")


def test_public_chunks_and_commit() -> None:
    workspace = create_workspace(ORIGIN)
    handle = _granted()
    opened = open_session(workspace, handle, "readwrite")
    opened = write_chunk(opened, "s0", 0, b"hello ")
    opened = write_chunk(opened, "s0", 6, b"world")
    assert opened["sessions"]["s0"]["position"] == 11
    with pytest.raises(ValueError):
        write_chunk(opened, "s0", 12, b"!")
    committed = close_session(opened, "s0", True)
    assert committed["files"][PATH] == b"hello world"
    assert committed["locks"] == {}
    assert committed["sessions"]["s0"]["state"] == "committed"
    with pytest.raises(ValueError):
        close_session(committed, "s0", True)
    rollback = close_session(opened, "s0", False)
    assert rollback["files"] == {}
    assert rollback["sessions"]["s0"]["state"] == "aborted"
    with pytest.raises(ValueError):
        write_chunk(committed, "s0", 11, b"!")


def test_public_handle_record() -> None:
    handle = _granted()
    assert encode_handle(handle) == "fsh1 https://example.com /docs/report.txt file readwrite granted"
    assert decode_handle(encode_handle(handle)) == handle
    prompt = create_handle(ORIGIN, SPACED)
    assert encode_handle(prompt) == "fsh1 https://example.com /docs/annual%20report.txt file - prompt"
    assert decode_handle(encode_handle(prompt)) == prompt
    for bad in (
        "FSH1 https://example.com /docs/report.txt file readwrite granted",
        "fsh1 https://example.com /docs/report.txt file readwrite",
        "fsh1 https://example.com /docs/report.txt file readwrite granted extra",
        "fsh1 http://example.com /docs/report.txt file - prompt",
        "fsh1 https://example.com docs/report.txt file - prompt",
        "fsh1 https://example.com /docs/report.txt file - granted",
        "fsh1 https://example.com /docs/report.txt file readwrite prompt",
    ):
        with pytest.raises(ValueError):
            decode_handle(bad)