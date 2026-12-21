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

    LLM_PROVIDER: str = "ollama"

    GOOGLE_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"

    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3:latest"

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()