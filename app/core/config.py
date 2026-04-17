from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = Field(default="Sistema de Seguranca", alias="APP_NAME")
    app_env: str = Field(default="development", alias="APP_ENV")
    app_debug: bool = Field(default=True, alias="APP_DEBUG")
    base_url: str = Field(default="http://localhost:8000", alias="BASE_URL")
    secret_key: str = Field(alias="SECRET_KEY")

    postgres_db: str = Field(alias="POSTGRES_DB")
    postgres_user: str = Field(alias="POSTGRES_USER")
    postgres_password: str = Field(alias="POSTGRES_PASSWORD")
    postgres_host: str = Field(alias="POSTGRES_HOST")
    postgres_port: int = Field(default=5432, alias="POSTGRES_PORT")

    scan_connect_timeout: int = Field(default=5, alias="SCAN_CONNECT_TIMEOUT")
    scan_read_timeout: int = Field(default=12, alias="SCAN_READ_TIMEOUT")
    scan_max_pages: int = Field(default=25, alias="SCAN_MAX_PAGES")
    scan_max_depth: int = Field(default=3, alias="SCAN_MAX_DEPTH")
    scan_max_requests: int = Field(default=80, alias="SCAN_MAX_REQUESTS")
    scan_timeout_seconds: int = Field(default=120, alias="SCAN_TIMEOUT_SECONDS")
    scan_max_redirects: int = Field(default=5, alias="SCAN_MAX_REDIRECTS")
    scan_concurrency: int = Field(default=4, alias="SCAN_CONCURRENCY")
    scan_max_findings_per_category: int = Field(default=10, alias="SCAN_MAX_FINDINGS_PER_CATEGORY")
    worker_poll_interval: int = Field(default=5, alias="WORKER_POLL_INTERVAL")
    allowed_external_hosts: str | None = Field(default=None, alias="ALLOWED_EXTERNAL_HOSTS")

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+psycopg2://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
