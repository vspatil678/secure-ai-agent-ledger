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


def test_hardened_profile_rejects_missing_dependencies_and_debug():
    minimal = config.Settings(_env_file=None, REQUIRE_COMPLETE_EVIDENCE=True)
    with pytest.raises(ValueError, match="Complete evidence requires configuration"):
        config.validate_evidence_config(minimal)
    configured = minimal.model_copy(update={
        name: "configured" for name in (
            "DATABASE_URL", "KEY_STORE_DIR", "KEY_PASSPHRASE", "OBSERVER_URL",
            "OBSERVER_EXECUTE_TOKEN", "OBSERVER_PUBLIC_KEY", "CHECKPOINT_URL",
            "CHECKPOINT_WRITE_TOKEN", "CHECKPOINT_PUBLIC_KEY", "VERIFIER_URL",
            "VERIFIER_API_TOKEN", "ANCHOR_CONTRACT_ADDRESS", "ANCHOR_PRIVATE_KEY",
        )
    } | {"STORAGE_BACKEND": "postgres", "ANCHOR_BACKEND": "besu", "Secure_AI_Agent_Ledger_DEBUG": True})
    with pytest.raises(ValueError, match="Secure_AI_Agent_Ledger_DEBUG=false"):
        config.validate_evidence_config(configured)
    config.validate_evidence_config(configured.model_copy(update={"Secure_AI_Agent_Ledger_DEBUG": False}))


def test_persistent_memory_requires_a_key_and_durable_storage():
    from cryptography.fernet import Fernet

    config_value = config.Settings(_env_file=None, MEMORY_ENABLED=True)
    with pytest.raises(ValueError, match="MEMORY_ENCRYPTION_KEY"):
        config.validate_evidence_config(config_value)
    config_value = config_value.model_copy(update={"MEMORY_ENCRYPTION_KEY": Fernet.generate_key().decode()})
    with pytest.raises(ValueError, match="STORAGE_BACKEND=postgres"):
        config.validate_evidence_config(config_value)
