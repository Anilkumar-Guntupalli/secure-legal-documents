import argparse
import getpass
import hashlib
import json
import os
import secrets
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

from sqlalchemy.engine import URL


def _private_directory(path: Path, mode: int) -> None:
    created = False
    try:
        path.mkdir(mode=mode)
        created = True
    except FileExistsError:
        pass

    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise RuntimeError(f"Demo directory is not safely owned: {path}")
    if created:
        os.chown(path, os.geteuid(), os.getegid())
        path.chmod(mode)
        info = path.lstat()
    if info.st_gid != os.getegid():
        raise RuntimeError(f"Demo directory has an unexpected group: {path}")
    if not created and stat.S_IMODE(info.st_mode) != mode:
        raise RuntimeError(f"Demo directory permissions must be {mode:o}: {path}")


def _demo_keys(path: Path) -> dict[str, str]:
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise RuntimeError("Demo key file is not safely protected.")
        values = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(values, dict) or set(values) != {
            "jwt_secret_key",
            "integrity_hmac_key",
        }:
            raise RuntimeError("Demo key file has an invalid format.")
        for value in values.values():
            if (
                not isinstance(value, str)
                or len(value) != 64
                or any(character not in "0123456789abcdef" for character in value)
            ):
                raise RuntimeError("Demo key file has an invalid key value.")
        return values

    values = {
        "jwt_secret_key": secrets.token_hex(32),
        "integrity_hmac_key": secrets.token_hex(32),
    }
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as key_file:
            json.dump(values, key_file)
            key_file.write("\n")
            key_file.flush()
            os.fsync(key_file.fileno())
    except OSError:
        path.unlink(missing_ok=True)
        raise
    path.chmod(0o600)
    return values


def _demo_socket_path(demo_root: Path) -> Path:
    root_hash = hashlib.sha256(os.fsencode(demo_root)).hexdigest()[:10]
    socket_dir = Path("/tmp") / f"lv-{os.geteuid()}-{root_hash}"
    return socket_dir / "checkpoint.sock"


def configure_demo_environment() -> Path:
    demo_root = Path(
        os.environ.get(
            "LEXVAULT_DEMO_DIR",
            Path.home() / ".lexvault-demo",
        )
    ).expanduser().absolute()
    _private_directory(demo_root, 0o700)

    checkpoint_dir = demo_root / "checkpoint"
    upload_dir = demo_root / "uploads"
    _private_directory(checkpoint_dir, 0o700)
    _private_directory(upload_dir, 0o700)

    keys = _demo_keys(demo_root / "keys.json")
    database_path = demo_root / "lexvault-demo.sqlite3"
    if database_path.is_symlink():
        raise RuntimeError("Demo database path must not be a symbolic link.")
    if database_path.exists() and not database_path.is_file():
        raise RuntimeError("Demo database path is not a regular file.")

    socket_path = _demo_socket_path(demo_root)
    os.environ["DATABASE_URL"] = URL.create(
        "sqlite",
        database=str(database_path),
    ).render_as_string(hide_password=False)
    os.environ["JWT_SECRET_KEY"] = keys["jwt_secret_key"]
    os.environ["INTEGRITY_HMAC_KEY"] = keys["integrity_hmac_key"]
    os.environ["INTEGRITY_CHECKPOINT_SOCKET"] = str(socket_path)
    os.environ["STORAGE_DIR"] = str(upload_dir)
    return demo_root


def _start_checkpoint_service(demo_root: Path) -> subprocess.Popen:
    socket_path = _demo_socket_path(demo_root)
    history_path = demo_root / "checkpoint" / "history.jsonl"
    _private_directory(socket_path.parent, 0o710)
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "app.core.checkpoint_service",
            "--socket",
            str(socket_path),
            "--history",
            str(history_path),
            "--demo-local-user",
        ]
    )
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Demo checkpoint service exited during startup.")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(0.2)
                connection.connect(str(socket_path))
                connection.sendall(b'{"action":"head"}\n')
                if b"\n" in connection.recv(4096):
                    return process
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, OSError):
            time.sleep(0.1)
    process.terminate()
    process.wait()
    raise RuntimeError("Demo checkpoint service did not become ready.")


def _create_demo_admin(db, User, hash_password) -> str:
    from sqlalchemy import select

    username = "demo_admin"
    existing = db.scalar(select(User).where(User.username == username))
    if existing is not None:
        if not existing.is_active or existing.role != "admin":
            raise RuntimeError(
                "Existing demo_admin account is not an active administrator; "
                "refusing to alter it automatically."
            )
        return username

    while True:
        password = getpass.getpass(
            "Choose a password for demo_admin (12+ characters, hidden): "
        )
        confirmation = getpass.getpass("Confirm demo password (hidden): ")
        if password != confirmation:
            print("Passwords did not match; please try again.")
            continue
        try:
            password_hash = hash_password(password)
        except ValueError as error:
            print(error)
            continue
        break

    db.add(
        User(
            username=username,
            email="demo-admin@example.com",
            password_hash=password_hash,
            role="admin",
            is_active=True,
        )
    )
    db.flush()
    return username


def _seed_demo_records(db, demo_root: Path, username: str) -> None:
    from sqlalchemy import select

    from app.api.documents import _audit
    from app.core.integrity_signatures import sign_record
    from app.models import (
        Asset,
        AssetLifecycleEvent,
        Case,
        CustodyRecord,
        Document,
        DocumentVersion,
    )

    case = db.scalar(
        select(Case).where(Case.case_number == "DEMO-CASE-001")
    )
    if case is None:
        case = Case(
            case_number="DEMO-CASE-001",
            title="Synthetic evidence demonstration",
            description="Fictional records created solely for a local demonstration.",
        )
        db.add(case)
        db.flush()
        _audit(
            db,
            actor=username,
            action="CASE_CREATED",
            entity_type="case",
            entity_id=case.id,
            details="Synthetic demonstration case created.",
        )

    document = db.scalar(
        select(Document).where(
            Document.case_id == case.id,
            Document.title == "Synthetic incident report",
        )
    )
    if document is None:
        document = Document(
            case_id=case.id,
            title="Synthetic incident report",
            document_type="Demonstration",
            current_version=1,
            created_by=username,
        )
        db.add(document)
        db.flush()

    version = db.scalar(
        select(DocumentVersion).where(
            DocumentVersion.document_id == document.id,
            DocumentVersion.version_number == 1,
        )
    )
    if version is None:
        content = (
            b"SYNTHETIC DEMONSTRATION EVIDENCE\n"
            b"No real people, cases, or evidence are represented.\n"
        )
        file_path = demo_root / "uploads" / "synthetic-incident-report.txt"
        if not file_path.exists():
            with file_path.open("xb") as evidence_file:
                evidence_file.write(content)

        version = DocumentVersion(
            document_id=document.id,
            version_number=1,
            file_name="synthetic-incident-report.txt",
            storage_path=str(file_path),
            sha256_hash=hashlib.sha256(content).hexdigest(),
            file_size_bytes=len(content),
            uploaded_by=username,
        )
        db.add(version)
        db.flush()
        sign_record(db, version)

        custody = CustodyRecord(
            document_version_id=version.id,
            action="UPLOADED",
            from_person=None,
            to_person=username,
            notes="Synthetic demonstration evidence; SHA-256 recorded.",
            recorded_by=username,
        )
        db.add(custody)
        sign_record(db, custody)
        _audit(
            db,
            actor=username,
            action="DOCUMENT_UPLOADED",
            entity_type="document",
            entity_id=document.id,
            details=(
                f"version_id={version.id}; "
                f"sha256={version.sha256_hash}; bytes={version.file_size_bytes}"
            ),
        )

    asset = db.scalar(
        select(Asset).where(Asset.asset_tag == "DEMO-PROPERTY-001")
    )
    if asset is None:
        asset = Asset(
            asset_tag="DEMO-PROPERTY-001",
            case_id=case.id,
            name="Synthetic mobile phone",
            category="Electronic device",
            description="Fictional property record for the local demonstration.",
            current_status="RECEIVED",
            current_holder="Evidence intake",
            storage_location="Demonstration locker A-1",
            created_by=username,
        )
        db.add(asset)
        db.flush()
        sign_record(db, asset)
        lifecycle_event = AssetLifecycleEvent(
            asset_id=asset.id,
            from_status=None,
            to_status="RECEIVED",
            from_holder=None,
            to_holder=asset.current_holder,
            from_location=None,
            to_location=asset.storage_location,
            notes="Synthetic asset registered for demonstration.",
            recorded_by=username,
        )
        db.add(lifecycle_event)
        sign_record(db, lifecycle_event)
        _audit(
            db,
            actor=username,
            action="ASSET_REGISTERED",
            entity_type="police_asset",
            entity_id=asset.id,
            details=f"asset_tag={asset.asset_tag}; case_id={asset.case_id}",
        )


def _initialize_demo(demo_root: Path) -> None:
    from sqlalchemy import func, select

    from app.core.checkpoint_client import (
        bootstrap_checkpoint,
        checkpoint_committed_ledger,
        require_checkpoint_matches,
    )
    from app.core.database import Base, SessionLocal, engine
    from app.core.security import hash_password
    from app.models import (
        AuditLog,
        Asset,
        AssetLifecycleEvent,
        Case,
        CustodyRecord,
        Document,
        DocumentVersion,
        IntegrityAttestation,
        User,
    )

    marker = demo_root / "checkpoint" / "history.jsonl.initialized"
    database_path = demo_root / "lexvault-demo.sqlite3"
    if (
        not marker.exists()
        and database_path.exists()
        and database_path.stat().st_size > 0
    ):
        raise RuntimeError(
            "Demo database exists without its checkpoint marker; "
            "refusing to alter it."
        )
    Base.metadata.create_all(bind=engine)

    with SessionLocal() as db:
        if marker.exists():
            require_checkpoint_matches(db)
        else:
            for model in (
                User,
                Asset,
                AssetLifecycleEvent,
                Case,
                Document,
                DocumentVersion,
                CustodyRecord,
                AuditLog,
                IntegrityAttestation,
            ):
                if db.scalar(select(func.count()).select_from(model)):
                    raise RuntimeError(
                        "Demo data exists without its checkpoint marker; "
                        "refusing to initialize or reconcile it automatically."
                    )
            bootstrap_checkpoint(db)

        username = _create_demo_admin(db, User, hash_password)
        _seed_demo_records(db, demo_root, username)
        db.commit()
        checkpoint_committed_ledger(db)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run an isolated LexVault demo.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()

    demo_root = configure_demo_environment()
    checkpoint_process = _start_checkpoint_service(demo_root)
    try:
        _initialize_demo(demo_root)
        from app.main import application
        import uvicorn

        print(f"LexVault local demo is ready at http://{args.host}:{args.port}")
        print("Demo sign-in username: demo_admin")
        print("Use the demo password you set at first startup.")
        print("Stop this demo with Control+C.")
        print(
            "Demo data and generated keys are stored privately at "
            f"{demo_root}; PostgreSQL .env settings are unchanged."
        )
        print(
            "Demo checkpoint mode runs as your account and is not production "
            "OS-account isolation."
        )
        uvicorn.run(application, host=args.host, port=args.port)
    finally:
        checkpoint_process.terminate()
        checkpoint_process.wait(timeout=5)


if __name__ == "__main__":
    main()
