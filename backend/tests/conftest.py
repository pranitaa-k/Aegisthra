import os

os.environ["AEGISTHRA_SKIP_APP_INIT"] = "1"

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.db import Base, build_engine
from app.main import create_app

TEST_OPERATOR_KEY = "test-operator-key-at-least-16-chars"


@pytest.fixture()
def app_instance(tmp_path: Path):
    pg_url = os.getenv("AEGISTHRA_TEST_POSTGRES_URL")
    if pg_url:
        pg_engine = build_engine(pg_url)
        Base.metadata.drop_all(bind=pg_engine)
        Base.metadata.create_all(bind=pg_engine)
        pg_engine.dispose()
        db_url = pg_url
    else:
        db_file = tmp_path / "test_aegisthra.db"
        db_url = f"sqlite:///{db_file.as_posix()}"

    settings = Settings(
        _env_file=None,
        aegisthra_env="test",
        aegisthra_database_url=db_url,
        aegisthra_operator_key=TEST_OPERATOR_KEY,
        aegisthra_key_id="test-kid-1",
        aegisthra_ai_mode="offline",
        aegisthra_openrouter_api_key=None,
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
