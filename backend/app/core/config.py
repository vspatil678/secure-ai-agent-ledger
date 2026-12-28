# This will serve as our centralized application configuration.
# PROJECT_ROOT points to the repository root, regardless of whether you start FastAPI from the backend directory.
# BaseSettings automatically loads configuration from environment variables and .env.

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]

class Settings(BaseSettings):
    APP_NAME: str = "Secure AI Agent Ledger"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = True
    CORS_ALLOW_ORIGINS: str = ""   # comma-separated exact origins; empty disables CORS

    LLM_PROVIDER: str = "ollama"

    GOOGLE_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"

    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3:latest"

    OBSERVER_URL: str = ""
    OBSERVER_EXECUTE_TOKEN: str = ""
    OBSERVER_PUBLIC_KEY: str = ""
    CHECKPOINT_URL: str = ""
    CHECKPOINT_WRITE_TOKEN: str = ""
    CHECKPOINT_PUBLIC_KEY: str = ""
    VERIFIER_URL: str = ""
    VERIFIER_API_TOKEN: str = ""
    PRIVATE_SERVICE_ENV_FILE: str = ""

    # "memory" (default, used by tests) or "postgres"
    STORAGE_BACKEND: str = "memory"
    DATABASE_URL: str = ""          # least-privilege app role
    DATABASE_ADMIN_URL: str = ""    # used only by database/init_db.py
    LEDGER_APP_PASSWORD: str = ""

    # Empty means keys are kept in memory only
    KEY_STORE_DIR: str = ""
    KEY_PASSPHRASE: str = ""

    ANCHOR_BACKEND: str = "none"          # "none" or "besu"
    BESU_RPC_URL: str = "http://127.0.0.1:8545"
    ANCHOR_PRIVATE_KEY: str = ""
    ANCHOR_CONTRACT_ADDRESS: str = ""


# authentication and authorization settings
    AUTH_JWT_SECRET: str = ""
    AUTH_JWT_ISSUER: str = "ai-agent-ledger"
    AUTH_TOKEN_TTL_MINUTES: int = 15
    LOGIN_MAX_FAILURES: int = 5
    LOGIN_LOCKOUT_SECONDS: int = 300

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


def load_settings() -> Settings:
    root_env = PROJECT_ROOT / ".env"
    base = Settings(_env_file=root_env)
    if not base.PRIVATE_SERVICE_ENV_FILE:
        return base
    private_env = Path(base.PRIVATE_SERVICE_ENV_FILE).expanduser()
    if not private_env.is_absolute():
        private_env = PROJECT_ROOT / private_env
    if not private_env.is_file():
        raise FileNotFoundError(f"Private service configuration not found: {private_env}")
    return Settings(_env_file=(root_env, private_env))


settings = load_settings()