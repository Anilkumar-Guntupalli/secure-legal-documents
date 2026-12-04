from fastapi.testclient import TestClient

from app.core.database import get_db
from app.main import app, application


def test_cors_headers_are_added_to_unhandled_auth_errors():
    def broken_database_dependency():
        raise RuntimeError("Synthetic database failure")

    app.dependency_overrides[get_db] = broken_database_dependency
    try:
        with TestClient(application, raise_server_exceptions=False) as test_client:
            response = test_client.post(
                "/api/auth/login",
                data={
                    "username": "synthetic-user",
                    "password": "synthetic-invalid-password",
                },
                headers={"Origin": "http://localhost:5173"},
            )
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert response.status_code == 500
    assert response.headers["access-control-allow-origin"] == (
        "http://localhost:5173"
    )
