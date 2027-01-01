from typing import Literal
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # App
    app_name: str = "K12 Asset Guardian"
    environment: str = "development"

    # Database
    # NOTE: Overridden by docker-compose or .env in production
    database_url: str = "sqlite:///./k12_asset_guardian.db"

    # Security / Auth
    jwt_secret: SecretStr
    jwt_algorithm: Literal["HS256"] = "HS256"
    jwt_exp_minutes: int = Field(default=30, ge=1, le=60)
    jwt_issuer: str = "k12-asset-guardian"
    jwt_audience: str = "k12-asset-guardian-api"

    # Explicitly bind the legacy single Google credential to one school and customer.
    google_school_id: int | None = None
    google_customer_id: str | None = None

    @field_validator("jwt_secret")
    @classmethod
    def strong_secret(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must contain at least 32 randomly generated characters")
        return value

    # Email (alerts)
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "K12 Asset Guardian <no-reply@k12guardian.local>"

    class Config:
        env_prefix = ""
        case_sensitive = False


settings = Settings()
