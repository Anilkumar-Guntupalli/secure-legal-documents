import argparse
import grp
import json
import os
import pwd
import signal
import socket
import stat
import threading
from pathlib import Path
from types import FrameType
from typing import Any


class CheckpointError(Exception):
    """Checkpoint service rejected a request or its stored history."""


def _validate_event(event: dict[str, Any], expected_sequence: int, previous: str | None):
    if event.get("sequence") != expected_sequence:
        raise CheckpointError("Checkpoint sequence mismatch.")
    if event.get("previous_signature") != previous:
        raise CheckpointError("Checkpoint previous-signature link mismatch.")
    signature = event.get("signature")
    if not isinstance(signature, str) or len(signature) != 64:
        raise CheckpointError("Invalid checkpoint signature format.")
    try:
        int(signature, 16)
    except ValueError as error:
        raise CheckpointError("Invalid checkpoint signature format.") from error
    if not isinstance(event.get("record_type"), str) or not isinstance(
        event.get("record_id"), int
    ):
        raise CheckpointError("Invalid checkpoint record identity.")


class CheckpointStore:
    """Append-only application-level journal for an independent chain head."""

    def __init__(
        self,
        history_path: Path,
        *,
        expected_owner_uid: int | None = None,
        expected_group_gid: int | None = None,
    ):
        self.history_path = history_path
        self.initialized_path = history_path.with_suffix(
            history_path.suffix + ".initialized"
        )
        try:
            service_uid = (
                pwd.getpwnam("lexvault-checkpoint").pw_uid
                if expected_owner_uid is None
                else expected_owner_uid
            )
            service_gid = (
                grp.getgrnam("lexvault-checkpoint").gr_gid
                if expected_group_gid is None
                else expected_group_gid
            )
            directory_stat = self.history_path.parent.lstat()
        except KeyError as error:
            raise CheckpointError(
                "Checkpoint service account or group does not exist."
            ) from error
        except FileNotFoundError as error:
            raise CheckpointError(
                "Checkpoint history directory must be pre-created."
            ) from error
        if (
            not stat.S_ISDIR(directory_stat.st_mode)
            or stat.S_ISLNK(directory_stat.st_mode)
            or directory_stat.st_uid != service_uid
            or directory_stat.st_gid != service_gid
            or stat.S_IMODE(directory_stat.st_mode) != 0o700
        ):
            raise CheckpointError(
                "Checkpoint history directory must be service-owned, "
                "group-owned, and mode 0700."
            )
        marker_exists = self.initialized_path.exists()
        self._lock = threading.RLock()
        self.events: list[dict[str, Any]] = []
        if self.history_path.exists():
            history_stat = self.history_path.lstat()
            if not stat.S_ISREG(history_stat.st_mode) or stat.S_ISLNK(
                history_stat.st_mode
            ):
                raise CheckpointError("Checkpoint history must be a regular file.")
            if history_stat.st_uid != os.geteuid() or history_stat.st_mode & 0o077:
                raise CheckpointError(
                    "Checkpoint history must be service-owned and private."
                )
            self._load_history()
        else:
            if marker_exists:
                raise CheckpointError(
                    "Initialized checkpoint history is missing; refusing to recreate it."
                )
            descriptor = os.open(
                self.history_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            os.close(descriptor)

    def _load_history(self) -> None:
        if self.initialized_path.exists():
            marker = self.initialized_path.lstat()
            if (
                not stat.S_ISREG(marker.st_mode)
                or stat.S_ISLNK(marker.st_mode)
                or marker.st_uid != os.geteuid()
                or marker.st_mode & 0o077
            ):
                raise CheckpointError("Checkpoint initialization marker is not protected.")
            if self.initialized_path.read_text(encoding="utf-8") != "initialized\n":
                raise CheckpointError("Checkpoint initialization marker is invalid.")
        previous = None
        with self.history_path.open("r", encoding="utf-8") as history:
            for line_number, line in enumerate(history, 1):
                try:
                    if not line.endswith("\n"):
                        raise CheckpointError(
                            "Checkpoint history has a partial entry."
                        )
                    event = json.loads(line)
                    _validate_event(event, line_number, previous)
                except (json.JSONDecodeError, CheckpointError) as error:
                    raise CheckpointError(
                        f"Checkpoint history is invalid at line {line_number}."
                    ) from error
                self.events.append(event)
                previous = event["signature"]

    def head(self) -> dict[str, Any]:
        with self._lock:
            if not self.events:
                return {"sequence": 0, "signature": None}
            event = self.events[-1]
            return {
                "sequence": event["sequence"],
                "signature": event["signature"],
            }

    def append(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            if not self.initialized_path.exists():
                raise CheckpointError(
                    "Checkpoint requires explicit bootstrap before appends."
                )
            return self._append_locked(events)

    def _append_locked(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        if not events:
            return self.head()

        start_sequence = events[0].get("sequence")
        if not isinstance(start_sequence, int) or start_sequence < 1:
            raise CheckpointError("Invalid checkpoint sequence.")
        if start_sequence > len(self.events) + 1:
            raise CheckpointError("Checkpoint update skips a sequence.")
        previous = (
            None
            if start_sequence == 1
            else self.events[start_sequence - 2]["signature"]
        )
        for offset, event in enumerate(events):
            _validate_event(event, start_sequence + offset, previous)
            previous = event["signature"]

        overlap = min(len(events), len(self.events) - start_sequence + 1)
        existing = self.events[start_sequence - 1 : start_sequence - 1 + overlap]
        if events[:overlap] != existing:
            raise CheckpointError("Checkpoint conflicts with stored history.")
        new_events = events[overlap:]

        descriptor = os.open(self.history_path, os.O_WRONLY | os.O_APPEND)
        try:
            for event in new_events:
                encoded = (
                    json.dumps(event, sort_keys=True, separators=(",", ":"))
                    + "\n"
                ).encode("utf-8")
                view = memoryview(encoded)
                while view:
                    written = os.write(descriptor, view)
                    view = view[written:]
                os.fsync(descriptor)
                self.events.append(event)
        finally:
            os.close(descriptor)
        return self.head()

    def verify(self, expected_head: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if not self.initialized_path.exists():
                raise CheckpointError("Checkpoint has not been bootstrapped.")
            if expected_head != self.head():
                raise CheckpointError(
                    "Database chain does not match the independent checkpoint."
                )
            return self.head()

    def bootstrap(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            if self.initialized_path.exists():
                raise CheckpointError(
                    "Checkpoint is already initialized; refusing to reset it."
                )
            if self.events:
                if events != self.events:
                    raise CheckpointError(
                        "Bootstrap data conflicts with existing checkpoint history."
                    )
            else:
                self._append_locked(events)
            descriptor = os.open(
                self.initialized_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            try:
                os.write(descriptor, b"initialized\n")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            return self.head()


class CheckpointServer:
    def __init__(
        self,
        socket_path: Path,
        store: CheckpointStore,
        socket_group: str,
    ):
        self.socket_path = socket_path
        self.store = store
        self.socket_group = socket_group
        self.server: socket.socket | None = None

    def start(self) -> None:
        try:
            parent_stat = self.socket_path.parent.lstat()
        except FileNotFoundError as error:
            raise CheckpointError(
                "Socket parent directory must be pre-created securely."
            ) from error
        if (
            not stat.S_ISDIR(parent_stat.st_mode)
            or stat.S_ISLNK(parent_stat.st_mode)
            or parent_stat.st_uid != os.geteuid()
            or parent_stat.st_gid != grp.getgrnam(self.socket_group).gr_gid
            or stat.S_IMODE(parent_stat.st_mode) != 0o710
        ):
            raise CheckpointError(
                "Socket parent must be service-owned, group-owned, and mode 0710."
            )
        if os.path.lexists(self.socket_path):
            raise CheckpointError("Refusing to replace an existing socket path.")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound = False
        try:
            server.bind(str(self.socket_path))
            bound = True
            group_id = grp.getgrnam(self.socket_group).gr_gid
            os.chown(self.socket_path, -1, group_id)
            os.chmod(self.socket_path, 0o660)
            server.listen(8)
            self.server = server
        except Exception:
            server.close()
            if bound:
                self.socket_path.unlink(missing_ok=True)
            raise

    def serve_forever(self, stop_event: threading.Event | None = None) -> None:
        if self.server is None:
            self.start()
        assert self.server is not None
        self.server.settimeout(0.25)
        while True:
            if stop_event is not None and stop_event.is_set():
                return
            try:
                connection, _ = self.server.accept()
            except socket.timeout:
                continue
            with connection:
                self._handle(connection)

    def _handle(self, connection: socket.socket) -> None:
        try:
            request = bytearray()
            while b"\n" not in request:
                chunk = connection.recv(65536)
                if not chunk:
                    raise CheckpointError("Incomplete checkpoint request.")
                request.extend(chunk)
                if len(request) > 64 * 1024 * 1024:
                    raise CheckpointError("Checkpoint request is too large.")
            message = json.loads(request.split(b"\n", 1)[0])
            action = message.get("action")
            if action == "head":
                result = self.store.head()
            elif action == "verify":
                result = self.store.verify(message["head"])
            elif action == "append":
                result = self.store.append(message["events"])
            elif action == "bootstrap":
                result = self.store.bootstrap(message["events"])
            else:
                raise CheckpointError("Unsupported checkpoint operation.")
            response = {"ok": True, "result": result}
        except (
            CheckpointError,
            KeyError,
            TypeError,
            ValueError,
            json.JSONDecodeError,
        ) as error:
            response = {"ok": False, "error": str(error)}
        connection.sendall(
            json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n"
        )

    def close(self) -> None:
        if self.server is not None:
            self.server.close()
            self.server = None
        self.socket_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="LexVault checkpoint service")
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--group")
    parser.add_argument(
        "--demo-local-user",
        action="store_true",
        help=(
            "Use the current account and primary group for an isolated local "
            "demo; this does not provide production service-account isolation."
        ),
    )
    args = parser.parse_args()
    if args.demo_local_user:
        if args.group:
            parser.error("--group cannot be combined with --demo-local-user")
        group_id = os.getegid()
        group_name = grp.getgrgid(group_id).gr_name
        store = CheckpointStore(
            args.history,
            expected_owner_uid=os.geteuid(),
            expected_group_gid=group_id,
        )
    else:
        if not args.group:
            parser.error("--group is required outside demo mode")
        group_name = args.group
        store = CheckpointStore(args.history)
    server = CheckpointServer(args.socket, store, socket_group=group_name)
    server.start()
    stop_event = threading.Event()

    def stop_service(_signal_number: int, _frame: FrameType | None) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, stop_service)
    signal.signal(signal.SIGINT, stop_service)
    try:
        server.serve_forever(stop_event)
    finally:
        server.close()


if __name__ == "__main__":
    main()
