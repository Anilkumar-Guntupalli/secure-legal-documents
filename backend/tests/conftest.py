import os
import grp
import threading
import tempfile
from pathlib import Path

os.environ["DATABASE_URL"] = "sqlite://"
os.environ["JWT_SECRET_KEY"] = "test-only-secret-key-with-more-than-32-characters"
os.environ["INTEGRITY_HMAC_KEY"] = "test-only-integrity-key-with-more-than-32-characters"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, get_db
from app.core.config import settings
from app.core.checkpoint_service import CheckpointServer, CheckpointStore
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models import User

test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestSession = sessionmaker(
    bind=test_engine,
    autoflush=False,
    autocommit=False,
)


@pytest.fixture(autouse=True)
def isolated_checkpoint_service(monkeypatch, tmp_path_factory):
    socket_dir = Path(tempfile.mkdtemp(prefix="lv-", dir="/tmp"))
    socket_path = socket_dir / "checkpoint.sock"
    socket_gid = os.getegid()
    socket_group = grp.getgrgid(socket_gid).gr_name
    os.chown(socket_dir, os.geteuid(), socket_gid)
    os.chmod(socket_dir, 0o710)
    checkpoint_dir = tmp_path_factory.mktemp("isolated-checkpoint")
    os.chown(checkpoint_dir, os.geteuid(), os.getegid())
    os.chmod(checkpoint_dir, 0o700)
    store = CheckpointStore(
        checkpoint_dir / "history.jsonl",
        expected_owner_uid=os.geteuid(),
        expected_group_gid=os.getegid(),
    )
    store.bootstrap([])
    server = CheckpointServer(socket_path, store, socket_group=socket_group)
    server.start()
    stop_event = threading.Event()
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"stop_event": stop_event},
        daemon=True,
    )
    thread.start()
    monkeypatch.setattr(settings, "integrity_checkpoint_socket", socket_path)
    try:
        yield
    finally:
        stop_event.set()
        thread.join(timeout=1)
        server.close()
        socket_dir.rmdir()


@pytest.fixture
def database():
    Base.metadata.create_all(bind=test_engine)
    try:
        yield
    finally:
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def db(database):
    with TestSession() as session:
        yield session


@pytest.fixture
def client(database):
    def override_get_db():
        with TestSession() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
def users(db):
    test_users = {
        role: User(
            username=role,
            email=f"{role}@example.com",
            password_hash=hash_password("correct-horse-battery"),
            role=role,
            is_active=True,
        )
        for role in ("admin", "investigator", "viewer")
    }
    test_users["inactive"] = User(
        username="inactive",
        email="inactive@example.com",
        password_hash=hash_password("correct-horse-battery"),
        role="investigator",
        is_active=False,
    )
    db.add_all(test_users.values())
    db.commit()
    return test_users


@pytest.fixture
def auth_headers():
    def headers_for(user: User):
        token = create_access_token(str(user.id), user.role)
        return {"Authorization": f"Bearer {token}"}

    return headers_for
