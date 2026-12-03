"""Typed application configuration."""

from pathlib import Path
from typing import Literal

from platformdirs import user_data_path
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and a local .env file."""

    model_config = SettingsConfigDict(
        env_prefix="SECAGENT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "SecAgent"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    data_dir: Path = Field(
        default_factory=lambda: user_data_path(
            appname="secagent",
            appauthor="SecAgent",
            ensure_exists=False,
        )
    )
    google_api_key: SecretStr | None = Field(
        default=None,
        validation_alias="GOOGLE_API_KEY",
    )
    google_model: str = Field(
        default="gemini-2.5-flash-lite",
        validation_alias="GOOGLE_MODEL",
    )
    nvd_api_key: SecretStr | None = Field(
        default=None,
        validation_alias="NVD_API_KEY",
    )

    @property
    def audit_log_path(self) -> Path:
        return self.data_dir / "audit.jsonl"

    @property
    def has_google_api_key(self) -> bool:
        return self.google_api_key is not None and bool(self.google_api_key.get_secret_value())


settings = Settings()
