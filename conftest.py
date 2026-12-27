import os

# Unit tests must not use external storage, keys, or the configured anchor.
os.environ["STORAGE_BACKEND"] = "memory"
os.environ["KEY_STORE_DIR"] = ""
os.environ["ANCHOR_BACKEND"] = "none"
os.environ["CORS_ALLOW_ORIGINS"] = "http://localhost:4200"
os.environ["AUTH_JWT_SECRET"] = "test-only-secret-" + "x" * 32


def pytest_configure(config):
    config.addinivalue_line("markers", "real_auth: run with real authentication, no override")
