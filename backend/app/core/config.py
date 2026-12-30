# This will serve as our centralized application configuration.
# PROJECT_ROOT points to the repository root, regardless of whether you start FastAPI from the backend directory.
# BaseSettings automatically loads configuration from environment variables and .env.

from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]

class Settings(BaseSettings):
    APP_NAME: str = "Secure AI Agent Ledger"
    APP_VERSION: str = "0.1.0"
    Secure_AI_Agent_Ledger_DEBUG: bool = True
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
    REQUIRE_COMPLETE_EVIDENCE: bool = False
    MEMORY_ENABLED: bool = False
    MEMORY_ENCRYPTION_KEY: str = ""
    MEMORY_RETENTION_DAYS: int = Field(default=30, ge=1, le=365)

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


def validate_evidence_config(config: Settings) -> None:
    if config.MEMORY_ENABLED:
        from cryptography.fernet import Fernet

        if not config.MEMORY_ENCRYPTION_KEY:
            raise ValueError("MEMORY_ENCRYPTION_KEY is required when memory is enabled")
        Fernet(config.MEMORY_ENCRYPTION_KEY.encode("ascii"))
        if config.STORAGE_BACKEND != "postgres":
            raise ValueError("Persistent memory requires STORAGE_BACKEND=postgres")
    if not config.REQUIRE_COMPLETE_EVIDENCE:
        return
    required = (
        "DATABASE_URL", "KEY_STORE_DIR", "KEY_PASSPHRASE",
        "OBSERVER_URL", "OBSERVER_EXECUTE_TOKEN", "OBSERVER_PUBLIC_KEY",
        "CHECKPOINT_URL", "CHECKPOINT_WRITE_TOKEN", "CHECKPOINT_PUBLIC_KEY",
        "VERIFIER_URL", "VERIFIER_API_TOKEN",
        "BESU_RPC_URL", "ANCHOR_CONTRACT_ADDRESS", "ANCHOR_PRIVATE_KEY",
    )
    missing = [name for name in required if not getattr(config, name)]
    if missing:
        raise ValueError("Complete evidence requires configuration: " + ", ".join(missing))
    if config.STORAGE_BACKEND != "postgres" or config.ANCHOR_BACKEND != "besu":
        raise ValueError("Complete evidence requires PostgreSQL and Besu anchoring")
    if config.Secure_AI_Agent_Ledger_DEBUG:
        raise ValueError("Complete evidence requires Secure_AI_Agent_Ledger_DEBUG=false")