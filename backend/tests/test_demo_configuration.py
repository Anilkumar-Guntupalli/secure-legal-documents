import json
import os
import stat

from app.demo import configure_demo_environment


def test_demo_configuration_is_private_stable_and_uses_sqlite(
    monkeypatch, tmp_path
):
    demo_root = tmp_path / "lexvault-demo"
    monkeypatch.setenv("LEXVAULT_DEMO_DIR", str(demo_root))
    monkeypatch.setenv("DATABASE_URL", "postgresql://not-used")

    configure_demo_environment()
    key_path = demo_root / "keys.json"
    first_keys = json.loads(key_path.read_text(encoding="utf-8"))
    key_permissions = stat.S_IMODE(key_path.stat().st_mode)

    configure_demo_environment()
    second_keys = json.loads(key_path.read_text(encoding="utf-8"))

    assert os.environ["DATABASE_URL"].startswith("sqlite:///")
    assert first_keys == second_keys
    assert key_permissions == 0o600
    assert (demo_root / "checkpoint").is_dir()
    assert (demo_root / "uploads").is_dir()
    assert len(os.environ["INTEGRITY_CHECKPOINT_SOCKET"].encode()) < 100
