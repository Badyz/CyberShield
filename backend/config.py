"""
config.py — Application settings loaded from environment / .env file.

Usage
-----
from config import settings

key = settings.vt_api_key   # raises if VT_API_KEY is missing from env
"""

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    # ── VirusTotal ─────────────────────────────────────────────────────────────
    # Set this in your .env file or as a shell environment variable.
    # NEVER hard-code the key here.
    vt_api_key: str = Field(
        ...,
        description="VirusTotal v3 API key (from https://www.virustotal.com/gui/my-apikey)"
    )

    # Free-tier cap: 4 requests per 60-second window.
    # Premium keys can raise this up to 500/min.
    vt_calls_per_minute: int = Field(
        default=4,
        ge=1, le=500,
        description="Maximum VirusTotal API requests allowed per 60-second window"
    )

    # ── Server ─────────────────────────────────────────────────────────────────
    host: str = Field(default="0.0.0.0", description="Uvicorn bind host")
    port: int = Field(default=8000, ge=1024, le=65535, description="Uvicorn bind port")
    debug: bool = Field(default=False, description="Enable FastAPI debug / reload mode")

    # ── Misc ───────────────────────────────────────────────────────────────────
    app_name: str = "CyberShield Backend"
    app_version: str = "1.0.0"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,   # VT_API_KEY and vt_api_key both work
    )


# Module-level singleton — import this everywhere instead of re-instantiating.
settings = Settings()  # type: ignore[call-arg]
