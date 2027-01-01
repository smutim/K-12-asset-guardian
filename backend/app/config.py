from typing import Literal
from urllib.parse import urlsplit
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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

    # Browser sign-in uses a separate OAuth web application, NOT inventory service credentials.
    google_oauth_client_id: str | None = None
    google_oauth_client_secret: SecretStr | None = None
    google_oauth_redirect_uri: str | None = None
    google_session_minutes: int = Field(default=60, ge=5, le=480)
    google_login_attempt_minutes: int = Field(default=10, ge=1, le=15)

    @model_validator(mode="after")
    def validate_google_oauth(self):
        values = (self.google_oauth_client_id, self.google_oauth_client_secret, self.google_oauth_redirect_uri)
        if any(v is not None for v in values):
            if not all(v is not None for v in values) or not self.google_oauth_client_id.strip() or not self.google_oauth_client_secret.get_secret_value().strip():
                raise ValueError("Configure all three GOOGLE_OAUTH_* variables together")
            uri = urlsplit(self.google_oauth_redirect_uri)
            if (not uri.hostname or uri.username or uri.password or uri.query or uri.fragment
                    or uri.path != "/auth/google/callback"):
                raise ValueError("GOOGLE_OAUTH_REDIRECT_URI must end in /auth/google/callback")
            if uri.scheme != "https":
                if not (self.environment.lower() in {"development", "test"} and uri.scheme == "http"
                        and uri.hostname in {"localhost", "127.0.0.1", "::1"}):
                    raise ValueError("Google OAuth requires HTTPS except loopback development")
        return self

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

    model_config = SettingsConfigDict(env_prefix="", case_sensitive=False, hide_input_in_errors=True)


settings = Settings()
