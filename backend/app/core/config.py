from pydantic_settings import BaseSettings

# This will serve as our centralized application configuration.
class Settings(BaseSettings):
    APP_NAME: str = "Secure AI Agent Ledger"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = True


settings = Settings()