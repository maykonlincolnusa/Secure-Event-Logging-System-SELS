from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Secure Event Logging System"
    environment: str = "development"
    api_prefix: str = "/v1"

    db_path: Path = Path("data/sels.db")

    hmac_secret: str = "local-dev-secret-change-in-production"
    hmac_key_version: str = "v1"
    allow_tamper_endpoint: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="SELS_",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()

