import os

# Unit tests must not use external storage, keys, or the configured anchor.
os.environ["STORAGE_BACKEND"] = "memory"
os.environ["KEY_STORE_DIR"] = ""
os.environ["ANCHOR_BACKEND"] = "none"
os.environ["CORS_ALLOW_ORIGINS"] = "http://localhost:4200"
os.environ["AUTH_JWT_SECRET"] = "test-only-secret-" + "x" * 32
os.environ["OBSERVER_URL"] = ""
os.environ["OBSERVER_EXECUTE_TOKEN"] = ""
os.environ["OBSERVER_PUBLIC_KEY"] = ""
os.environ["CHECKPOINT_URL"] = ""
os.environ["CHECKPOINT_WRITE_TOKEN"] = ""
os.environ["CHECKPOINT_PUBLIC_KEY"] = ""
os.environ["OBSERVER_CHECKPOINT_WRITE_TOKEN"] = ""
os.environ["OBSERVER_GATEWAY_PUBLIC_KEY"] = ""
os.environ["VERIFIER_REQUIRE_CHECKPOINTS"] = "false"
os.environ["VERIFIER_URL"] = ""
os.environ["VERIFIER_API_TOKEN"] = ""
os.environ["PRIVATE_SERVICE_ENV_FILE"] = ""
os.environ["REQUIRE_COMPLETE_EVIDENCE"] = "false"
os.environ["MEMORY_ENABLED"] = "false"
os.environ["MEMORY_ENCRYPTION_KEY"] = ""
os.environ["MEMORY_RETENTION_DAYS"] = "30"
os.environ["VERIFIER_OBSERVER_URL"] = ""
os.environ["VERIFIER_OBSERVER_READ_TOKEN"] = ""
os.environ["VERIFIER_OBSERVER_PUBLIC_KEY"] = ""
os.environ["VERIFIER_AGENT_PUBLIC_KEYS"] = ""
os.environ["VERIFIER_BESU_RPC_URL"] = ""
os.environ["VERIFIER_ANCHOR_CONTRACT_ADDRESS"] = ""


def pytest_configure(config):
    config.addinivalue_line("markers", "real_auth: run with real authentication, no override")
    config.addinivalue_line("markers", "real_observer: exercise observer transport and failure handling")
    config.addinivalue_line("markers", "real_verifier: exercise independent verifier integration")
