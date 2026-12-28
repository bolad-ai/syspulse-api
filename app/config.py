from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    gemini_api_key: SecretStr | None = None
    gemini_model: str = "gemini-3.8-flash"
    gemini_timeout_s: float = 30
    gemini_max_attempts: int = 3
    syspulse_api_key: SecretStr | None = None
    allowed_hosts: list[str] = ["localhost", "127.0.0.1", "testserver"]
    probe_urls: list[str] = ["https://example.com"]  # server-side only: no SSRF
    log_files: list[str] = []  # allowlist; callers cannot choose paths
    disk_path: str = "/"
    enable_docs: bool = False  # hide /docs, /redoc, and /openapi.json by default


@lru_cache
def get_settings() -> Settings:
    return Settings()
