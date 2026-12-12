"""Static (environment) configuration.

Everything a user tunes day to day lives in the database and is edited in the
web UI (see ``identifiarr.settings_store``). Only bootstrap values live here.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="", case_sensitive=False)

    config_dir: Path = Path("/config")
    webui_port: int = 8484
    host: str = "0.0.0.0"
    log_level: str = "INFO"
    # Comma separated list of interfaces to use for L2 scanning/sniffing. Blank = auto.
    scan_interfaces: str = ""
    # Comma separated extra (routed) subnets to scan, e.g. "10.0.20.0/24,10.0.30.0/24"
    scan_subnets: str = ""
    # Disable background workers (used by tests)
    disable_workers: bool = False
    # Directory holding the built frontend
    static_dir: Path = Path(__file__).resolve().parent / "static"

    @property
    def db_path(self) -> Path:
        return self.config_dir / "identifiarr.db"

    @property
    def db_url(self) -> str:
        return f"sqlite+aiosqlite:///{self.db_path}"

    @property
    def interface_list(self) -> list[str]:
        return [i.strip() for i in self.scan_interfaces.split(",") if i.strip()]

    @property
    def subnet_list(self) -> list[str]:
        return [s.strip() for s in self.scan_subnets.split(",") if s.strip()]


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.config_dir.mkdir(parents=True, exist_ok=True)
    return s
