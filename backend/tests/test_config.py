import pytest

from backend.app.core import config


def test_private_service_configuration_overrides_root_file(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROJECT_ROOT", tmp_path)
    monkeypatch.delenv("PRIVATE_SERVICE_ENV_FILE", raising=False)
    monkeypatch.delenv("VERIFIER_URL", raising=False)
    (tmp_path / ".env").write_text(
        "PRIVATE_SERVICE_ENV_FILE=private.env\nVERIFIER_URL=http://localhost:1111\n"
    )
    (tmp_path / "private.env").write_text("VERIFIER_URL=http://localhost:2222\n")

    assert config.load_settings().VERIFIER_URL == "http://localhost:2222"
    monkeypatch.setenv("VERIFIER_URL", "http://localhost:3333")
    assert config.load_settings().VERIFIER_URL == "http://localhost:3333"


def test_missing_private_service_configuration_fails_startup(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROJECT_ROOT", tmp_path)
    monkeypatch.delenv("PRIVATE_SERVICE_ENV_FILE", raising=False)
    (tmp_path / ".env").write_text("PRIVATE_SERVICE_ENV_FILE=missing.env\n")

    with pytest.raises(FileNotFoundError, match="Private service configuration not found"):
        config.load_settings()


def test_existing_configuration_works_without_private_file(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROJECT_ROOT", tmp_path)
    monkeypatch.delenv("PRIVATE_SERVICE_ENV_FILE", raising=False)
    monkeypatch.delenv("VERIFIER_URL", raising=False)
    (tmp_path / ".env").write_text("VERIFIER_URL=http://localhost:1111\n")

    assert config.load_settings().VERIFIER_URL == "http://localhost:1111"
