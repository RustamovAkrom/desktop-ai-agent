"""Typed application configuration."""

from pathlib import Path
from typing import Literal

from platformdirs import user_data_path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from SECAGENT_* environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="SECAGENT_",
        env_file=None,
        extra="ignore",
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

    @property
    def audit_log_path(self) -> Path:
        return self.data_dir / "audit.jsonl"


settings = Settings()
