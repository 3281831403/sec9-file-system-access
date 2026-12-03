"""File System Access permission and session model.

A workspace is bound to one secure origin.  Handles carry a permission state
that only a user activation can move from prompt to granted, and a write
session is a five stage path: resolve the handle, check the permission, take
the file lock, append chunks at the stream position, then commit or roll back.
"""

from __future__ import annotations

import re
from urllib.parse import quote, unquote

_ORIGIN = re.compile(r"^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?\Z")
_PATH = re.compile(r"^/[^\x00-\x1f\x7f]{0,127}\Z")
_MODES = ("read", "readwrite")
_KINDS = ("file", "directory")
_STATES = ("prompt", "granted", "denied")
_MAX_CHUNK = 1024
_MAX_FILE = 65536


def _check_origin(origin):
    if not isinstance(origin, str) or _ORIGIN.match(origin) is None:
        raise ValueError("invalid origin")
    return origin


def _check_path(path):
    if not isinstance(path, str) or _PATH.match(path) is None:
        raise ValueError("invalid path")
    if path.endswith("/") or ".." in path.split("/"):
        raise ValueError("invalid path")
    return path


def create_workspace(origin):
    """Stage one: bind a fresh workspace to one secure origin."""
    origin = _check_origin(origin)
    return {"origin": origin, "files": {}, "locks": {}, "sessions": {}, "next": 0}


def create_handle(origin, path, kind="file"):
    """Resolve an opaque handle for one path without granting anything."""
    origin = _check_origin(origin)
    path = _check_path(path)
    if kind not in _KINDS:
        raise ValueError("invalid kind")
    return {"origin": origin, "path": path, "kind": kind, "mode": None, "state": "prompt"}


def query_permission(handle, mode):
    """Report the effective permission for one requested mode."""
    if not isinstance(handle, dict) or handle.get("origin") is None:
        raise ValueError("invalid handle")
    if mode not in _MODES:
        raise ValueError("invalid mode")
    state = handle.get("state")
    if state == "denied":
        return "denied"
    if state != "granted":
        return "prompt"
    granted = handle.get("mode")
    if granted not in _MODES:
        raise ValueError("invalid handle")
    # A readwrite grant covers read; read never covers readwrite.
    if mode == "read":
        return "granted"
    return "granted" if granted == "readwrite" else "prompt"


def request_permission(handle, mode, activation):
    """Move a handle from prompt to granted, but only on user activation.

    A denial is irreversible: a denied handle can never be requested again.
    Read never downgrades a readwrite grant; readwrite covers read.
    """
    if not isinstance(handle, dict) or handle.get("state") not in _STATES:
        raise ValueError("invalid handle")
    if mode not in _MODES:
        raise ValueError("invalid mode")
    if handle["state"] == "denied":
        raise ValueError("permission denied")
    if activation is not True:
        raise ValueError("user activation required")
    granted = handle.get("mode")
    updated = dict(handle)
    if granted == "readwrite" or mode == "readwrite":
        updated["mode"] = "readwrite"
    else:
        updated["mode"] = "read"
    updated["state"] = "granted"
    return updated


def open_session(workspace, handle, mode):
    """Stage two and three: check the permission, then take the file lock."""
    if not isinstance(workspace, dict) or workspace.get("origin") is None:
        raise ValueError("invalid workspace")
    if not isinstance(handle, dict) or handle.get("origin") is None:
        raise ValueError("invalid handle")
    if mode not in _MODES:
        raise ValueError("invalid mode")
    # A handle is only valid inside the workspace of its own origin.
    if handle.get("origin") != workspace["origin"]:
        raise ValueError("origin mismatch")
    # Directory handles cannot open file sessions.
    if handle.get("kind") != "file":
        raise ValueError("invalid kind")
    if query_permission(handle, mode) != "granted":
        raise ValueError("permission not granted")
    path = _check_path(handle["path"])
    # One path allows at most one write session at a time; readers take no lock.
    if mode == "readwrite" and path in workspace.get("locks", {}):
        raise ValueError("file is locked")
    token = "s%d" % workspace["next"]
    updated = dict(workspace)
    updated["sessions"] = dict(workspace["sessions"])
    updated["locks"] = dict(workspace["locks"])
    if mode == "readwrite":
        updated["locks"][path] = token
    updated["next"] = workspace["next"] + 1
    updated["sessions"][token] = {
        "token": token,
        "path": path,
        "mode": mode,
        "position": 0,
        "buffer": b"",
        "state": "open",
    }
    return updated


def write_chunk(workspace, token, offset, data):
    """Stage four: append one chunk exactly at the current stream position."""
    if not isinstance(workspace, dict) or token not in workspace.get("sessions", {}):
        raise ValueError("invalid session")
    session = workspace["sessions"][token]
    if session["state"] != "open":
        raise ValueError("closed session")
    if session["mode"] != "readwrite":
        raise ValueError("read only session")
    if type(offset) is not int:
        raise ValueError("bad offset")
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid chunk")
    data = bytes(data)
    if not (1 <= len(data) <= _MAX_CHUNK):
        raise ValueError("invalid chunk")
    # The offset must match the current stream position exactly; a stale
    # cursor is rejected instead of silently appending to the end.
    if offset != session["position"]:
        raise ValueError("offset mismatch")
    existing = len(workspace["files"].get(session["path"], b""))
    if existing + len(session["buffer"]) + len(data) > _MAX_FILE:
        raise ValueError("file too large")
    updated = dict(workspace)
    updated["sessions"] = dict(workspace["sessions"])
    updated["sessions"][token] = dict(session)
    updated["sessions"][token]["buffer"] = session["buffer"] + data
    updated["sessions"][token]["position"] = session["position"] + len(data)
    return updated


def close_session(workspace, token, commit):
    """Stage five: commit the buffer or roll the session back."""
    if not isinstance(workspace, dict) or token not in workspace.get("sessions", {}):
        raise ValueError("invalid session")
    session = workspace["sessions"][token]
    # A finished session can never be finished or written to again.
    if session["state"] != "open":
        raise ValueError("closed session")
    updated = dict(workspace)
    updated["sessions"] = dict(workspace["sessions"])
    updated["locks"] = dict(workspace["locks"])
    if session["mode"] == "readwrite":
        updated["locks"].pop(session["path"], None)
    if commit:
        updated["files"] = dict(workspace["files"])
        previous = workspace["files"].get(session["path"], b"")
        updated["files"][session["path"]] = previous + session["buffer"]
        updated["sessions"][token] = dict(session, state="committed", buffer=b"")
    else:
        updated["sessions"][token] = dict(session, state="aborted", buffer=b"")
    return updated


def encode_handle(handle):
    """Render one handle as a fixed field canonical record."""
    if not isinstance(handle, dict):
        raise ValueError("invalid handle")
    origin = handle.get("origin")
    path = handle.get("path")
    kind = handle.get("kind")
    mode = handle.get("mode")
    state = handle.get("state")
    if _ORIGIN.match(origin or "") is None:
        raise ValueError("invalid handle")
    _check_path(path or "")
    if kind not in _KINDS or state not in _STATES:
        raise ValueError("invalid handle")
    if state == "granted":
        if mode not in _MODES:
            raise ValueError("invalid handle")
    elif mode is not None:
        raise ValueError("invalid handle")
    return "fsh1 %s %s %s %s %s" % (
        origin,
        quote(path),
        kind,
        mode or "-",
        state,
    )


def decode_handle(text):
    """Parse one canonical handle record and re-validate every field."""
    if not isinstance(text, str):
        raise ValueError("invalid handle")
    parts = text.split(" ")
    if len(parts) != 6 or parts[0] != "fsh1":
        raise ValueError("invalid handle")
    origin = _check_origin(parts[1])
    path = _check_path(unquote(parts[2]))
    kind = parts[3]
    mode = None if parts[4] == "-" else parts[4]
    state = parts[5]
    if kind not in _KINDS or state not in _STATES:
        raise ValueError("invalid handle")
    if state == "granted":
        if mode not in _MODES:
            raise ValueError("invalid handle")
    elif mode is not None:
        raise ValueError("invalid handle")
    return {"origin": origin, "path": path, "kind": kind, "mode": mode, "state": state}
