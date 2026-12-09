"""Application configuration for SecureMailScope."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BASE_DIR.parent


class Settings(BaseSettings):
    """Typed environment settings with secure defaults."""

    model_config = SettingsConfigDict(
        env_file=(str(ROOT_DIR / ".env"), str(BASE_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SecureMailScope"
    app_env: str = "development"
    app_port: int = 8000
    frontend_origin: str = "http://127.0.0.1:8000"
    allowed_origins: List[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ]
    )
    extension_origins: List[str] = Field(default_factory=list)

    # Database: PostgreSQL (postgresql+psycopg://...) or SQLite local persistence
    database_url: str = f"sqlite:///{(BASE_DIR / 'securemailscope.db').as_posix()}"

    # Security / JWT / RBAC
    jwt_secret: str = "dev-only-ephemeral-secret-change-in-production-32chars"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 120
    require_auth: bool = False
    admin_bootstrap_email: str = ""

    @model_validator(mode="after")
    def _validate_production_security(self) -> "Settings":
        if self.app_env.strip().lower() == "production":
            weak_defaults = {
                "",
                "dev-only-ephemeral-secret-change-in-production-32chars",
                "replace_with_your_jwt_secret_min_32_chars",
            }
            if self.jwt_secret.strip() in weak_defaults or len(self.jwt_secret.strip()) < 32:
                raise ValueError(
                    "APP_ENV=production requires a strong unique JWT_SECRET (minimum 32 characters)."
                )
            if not self.require_auth:
                raise ValueError(
                    "APP_ENV=production requires REQUIRE_AUTH=true to enforce RBAC authentication."
                )
            weak_db_tokens = ("securemailscope_dev_pw", "your_db_password")
            if any(tok in self.database_url for tok in weak_db_tokens):
                raise ValueError(
                    "APP_ENV=production cannot use default placeholder PostgreSQL credentials."
                )
        return self

    # Brevo API v3
    brevo_api_key: str = ""
    brevo_sender_email: str = "security@example.com"
    brevo_sender_name: str = "SecureMailScope"

    # Ollama Local LLM
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.1:8b"
    ollama_timeout_seconds: float = 45.0

    # Network & Scanner Guardrails
    dns_timeout_seconds: float = 5.0
    smtp_timeout_seconds: float = 8.0
    http_timeout_seconds: float = 6.0
    rate_limit_scans_per_minute: int = 15
    allow_private_network_targets: bool = False
    max_upload_bytes: int = 2 * 1024 * 1024  # 2 MiB limit for cert/key/.eml uploads
    max_pcap_bytes: int = 10 * 1024 * 1024  # 10 MiB limit for PCAP/PCAPNG captures

    @property
    def database_backend(self) -> str:
        if self.database_url.startswith("postgresql"):
            return "postgresql"
        if self.database_url.startswith("sqlite"):
            return "sqlite"
        return "other"


@lru_cache
def get_settings() -> Settings:
    return Settings()
