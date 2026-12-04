import grp
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.checkpoint_client import (
    CheckpointMismatch,
    CheckpointUnavailable,
    _request,
)
from app.core import checkpoint_service
from app.core.checkpoint_service import (
    CheckpointError,
    CheckpointServer,
    CheckpointStore,
)
from app.core.config import settings


def _events():
    first = {
        "sequence": 1,
        "record_type": "audit",
        "record_id": 11,
        "signature": "1" * 64,
        "previous_signature": None,
    }
    second = {
        "sequence": 2,
        "record_type": "custody",
        "record_id": 12,
        "signature": "2" * 64,
        "previous_signature": first["signature"],
    }
    return [first, second]


def _secure_socket_parent(path: Path, gid: int | None = None) -> tuple[Path, str]:
    parent = path / "socket-parent"
    parent.mkdir()
    socket_gid = os.getegid() if gid is None else gid
    group_name = grp.getgrgid(socket_gid).gr_name
    os.chown(parent, os.geteuid(), socket_gid)
    os.chmod(parent, 0o710)
    return parent, group_name


def _store(path: Path) -> CheckpointStore:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chown(path.parent, os.geteuid(), os.getegid())
    os.chmod(path.parent, 0o700)
    return CheckpointStore(
        path,
        expected_owner_uid=os.geteuid(),
        expected_group_gid=os.getegid(),
    )


def test_checkpoint_verifies_exact_chain_and_idempotent_append(tmp_path):
    store = _store(tmp_path / "history" / "history.jsonl")
    events = _events()
    store.bootstrap(events)

    assert store.verify(
        {"sequence": 2, "signature": events[-1]["signature"]}
    )["sequence"] == 2
    assert store.append(events)["signature"] == events[-1]["signature"]
    third = {
        "sequence": 3,
        "record_type": "audit",
        "record_id": 13,
        "signature": "4" * 64,
        "previous_signature": events[-1]["signature"],
    }
    assert store.append([third])["sequence"] == 3
    assert store.append([third])["sequence"] == 3


def test_checkpoint_rejects_skipped_sequence(tmp_path):
    store = _store(tmp_path / "history" / "history.jsonl")
    events = _events()
    store.bootstrap(events)
    skipped = {
        "sequence": 4,
        "record_type": "audit",
        "record_id": 14,
        "signature": "4" * 64,
        "previous_signature": events[-1]["signature"],
    }

    with pytest.raises(CheckpointError, match="skips a sequence"):
        store.append([skipped])


def test_checkpoint_detects_missing_trailing_record(tmp_path):
    store = _store(tmp_path / "history" / "history.jsonl")
    events = _events()
    store.bootstrap(events)

    with pytest.raises(CheckpointError, match="does not match"):
        store.verify(
            {"sequence": 1, "signature": events[0]["signature"]}
        )

    assert store.head()["sequence"] == 2


def test_checkpoint_rejects_modified_signature_and_broken_link(tmp_path):
    store = _store(tmp_path / "history" / "history.jsonl")
    events = _events()
    store.bootstrap(events)
    modified = [dict(item) for item in events]
    modified[-1]["signature"] = "3" * 64

    with pytest.raises(CheckpointError, match="does not match"):
        store.verify(
            {"sequence": 2, "signature": modified[-1]["signature"]}
        )

    broken_link = _events()
    broken_link[1]["previous_signature"] = "f" * 64
    other_store = _store(tmp_path / "other" / "other.jsonl")
    with pytest.raises(CheckpointError, match="previous-signature"):
        other_store.bootstrap(broken_link)


def test_checkpoint_rejects_conflicting_update_and_bootstrap_reset(tmp_path):
    store = _store(tmp_path / "history" / "history.jsonl")
    events = _events()
    store.bootstrap(events)
    conflicting = [dict(item) for item in events]
    conflicting[0]["signature"] = "3" * 64
    conflicting[1]["previous_signature"] = conflicting[0]["signature"]

    with pytest.raises(CheckpointError, match="conflicts"):
        store.append(conflicting)
    with pytest.raises(CheckpointError, match="already initialized"):
        store.bootstrap([])


def test_checkpoint_refuses_partial_or_insecure_history(tmp_path):
    history = tmp_path / "history" / "history.jsonl"
    history.parent.mkdir()
    os.chown(history.parent, os.geteuid(), os.getegid())
    os.chmod(history.parent, 0o700)
    history.write_text('{"partial": true}')
    history.chmod(0o600)

    with pytest.raises(CheckpointError, match="invalid at line 1"):
        CheckpointStore(
            history,
            expected_owner_uid=os.geteuid(),
            expected_group_gid=os.getegid(),
        )


@pytest.mark.parametrize("unsafe_mode", [0o750, 0o770, 0o755])
def test_checkpoint_rejects_unsafe_history_directory_mode(tmp_path, unsafe_mode):
    history_dir = tmp_path / "history"
    history_dir.mkdir()
    os.chown(history_dir, os.geteuid(), os.getegid())
    os.chmod(history_dir, unsafe_mode)

    with pytest.raises(CheckpointError, match="mode 0700"):
        CheckpointStore(
            history_dir / "history.jsonl",
            expected_owner_uid=os.geteuid(),
            expected_group_gid=os.getegid(),
        )
    assert not (history_dir / "history.jsonl").exists()


def test_checkpoint_rejects_history_directory_with_wrong_owner_uid(tmp_path):
    history_dir = tmp_path / "history"
    history_dir.mkdir()
    os.chown(history_dir, os.geteuid(), os.getegid())
    os.chmod(history_dir, 0o700)

    with pytest.raises(CheckpointError, match="service-owned"):
        CheckpointStore(
            history_dir / "history.jsonl",
            expected_owner_uid=os.geteuid() + 1,
            expected_group_gid=os.getegid(),
        )
    assert not (history_dir / "history.jsonl").exists()


def test_checkpoint_rejects_history_directory_with_wrong_group(tmp_path):
    history_dir = tmp_path / "history"
    history_dir.mkdir()
    os.chown(history_dir, os.geteuid(), os.getegid())
    os.chmod(history_dir, 0o700)

    with pytest.raises(CheckpointError, match="group-owned"):
        CheckpointStore(
            history_dir / "history.jsonl",
            expected_owner_uid=os.geteuid(),
            expected_group_gid=os.getegid() + 1,
        )
    assert not (history_dir / "history.jsonl").exists()


def test_checkpoint_rejects_missing_history_directory(tmp_path):
    with pytest.raises(CheckpointError, match="must be pre-created"):
        CheckpointStore(
            tmp_path / "missing" / "history.jsonl",
            expected_owner_uid=os.geteuid(),
            expected_group_gid=os.getegid(),
        )


def test_checkpoint_client_treats_missing_service_as_unavailable(monkeypatch, tmp_path):
    monkeypatch.setattr(
        settings,
        "integrity_checkpoint_socket",
        tmp_path / "missing.sock",
    )

    with pytest.raises(CheckpointUnavailable, match="unavailable"):
        _request("verify", [])


def test_checkpoint_client_detects_service_chain_mismatch():
    with pytest.raises(CheckpointMismatch, match="does not match"):
        _request(
            "verify",
            head={"sequence": 2, "signature": _events()[-1]["signature"]},
        )


def test_socket_parent_permissions_and_socket_mode_are_secure(tmp_path):
    socket_base = Path(tempfile.mkdtemp(prefix="lv-", dir="/tmp"))
    parent, group_name = _secure_socket_parent(socket_base)
    socket_path = parent / "checkpoint.sock"
    server = CheckpointServer(
        socket_path,
        _store(tmp_path / "history" / "history.jsonl"),
        socket_group=group_name,
    )
    try:
        server.start()
        parent_stat = parent.stat()
        socket_stat = socket_path.stat()

        assert parent_stat.st_uid == os.geteuid()
        assert parent_stat.st_gid == grp.getgrnam(group_name).gr_gid
        assert parent_stat.st_mode & 0o777 == 0o710
        assert socket_stat.st_uid == os.geteuid()
        assert socket_stat.st_gid == grp.getgrnam(group_name).gr_gid
        assert socket_stat.st_mode & 0o777 == 0o660
    finally:
        server.close()
        parent.rmdir()
        socket_base.rmdir()


@pytest.mark.parametrize("unsafe_mode", [0o750, 0o770, 0o700])
def test_socket_server_rejects_unsafe_parent_permissions(tmp_path, unsafe_mode):
    parent, group_name = _secure_socket_parent(tmp_path)
    os.chmod(parent, unsafe_mode)
    server = CheckpointServer(
        parent / "checkpoint.sock",
        _store(tmp_path / "history" / "history.jsonl"),
        socket_group=group_name,
    )

    with pytest.raises(CheckpointError, match="mode 0710"):
        server.start()
    assert not (parent / "checkpoint.sock").exists()


def test_socket_server_rejects_wrong_parent_group(tmp_path, monkeypatch):
    parent, group_name = _secure_socket_parent(tmp_path)
    monkeypatch.setattr(
        checkpoint_service.grp,
        "getgrnam",
        lambda _name: SimpleNamespace(gr_gid=os.getegid() + 1),
    )
    server = CheckpointServer(
        parent / "checkpoint.sock",
        _store(tmp_path / "history" / "history.jsonl"),
        socket_group=group_name,
    )

    with pytest.raises(CheckpointError, match="group-owned"):
        server.start()
    assert not (parent / "checkpoint.sock").exists()


def test_socket_server_rejects_wrong_parent_owner(tmp_path, monkeypatch):
    parent, group_name = _secure_socket_parent(tmp_path)
    parent_stat = parent.stat()
    assert parent_stat.st_gid == grp.getgrnam(group_name).gr_gid
    assert parent_stat.st_mode & 0o777 == 0o710
    store = _store(tmp_path / "history" / "history.jsonl")
    monkeypatch.setattr(checkpoint_service.os, "geteuid", lambda: parent_stat.st_uid + 1)
    server = CheckpointServer(
        parent / "checkpoint.sock",
        store,
        socket_group=group_name,
    )

    with pytest.raises(CheckpointError, match="service-owned"):
        server.start()
    assert not (parent / "checkpoint.sock").exists()
