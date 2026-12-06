import os

os.environ["AEGISTHRA_SKIP_APP_INIT"] = "1"

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.main import create_app

TEST_OPERATOR_KEY = "test-operator-key-at-least-16-chars"


@pytest.fixture()
def app_instance(tmp_path: Path):
    db_file = tmp_path / "test_aegisthra.db"
    settings = Settings(
        aegisthra_env="test",
        aegisthra_database_url=f"sqlite:///{db_file.as_posix()}",
        aegisthra_operator_key=TEST_OPERATOR_KEY,
        aegisthra_key_id="test-kid-1",
    )
    app = create_app(custom_settings=settings, init_schema=True)
    return app


@pytest.fixture()
def client(app_instance):
    with TestClient(app_instance) as test_client:
        yield test_client


@pytest.fixture()
def op_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TEST_OPERATOR_KEY}"}
