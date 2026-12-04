from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Secure Legal Document Management System"
    app_env: str = "development"
    database_url: str = Field(repr=False)

    jwt_secret_key: SecretStr = Field(repr=False)
    integrity_hmac_key: SecretStr = Field(repr=False)
    integrity_checkpoint_socket: Path | None = None
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_expire_minutes: int = Field(default=30, ge=1)
    storage_dir: Path = Path("storage/uploads")

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret_key(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError(
                "JWT signing keys must contain at least 32 characters."
            )
        return value

    @field_validator("integrity_hmac_key")
    @classmethod
    def validate_integrity_hmac_key(cls, value: SecretStr) -> SecretStr:
        key = value.get_secret_value()
        if len(key) < 32 or key.lower().startswith("change_me"):
            raise ValueError(
                "Integrity HMAC keys must be generated locally and contain "
                "at least 32 characters."
            )
        return value

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )


settings = Settings()
