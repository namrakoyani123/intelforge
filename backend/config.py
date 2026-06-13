"""IntelForge configuration."""

import os
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "intelforge.db"

DATA_DIR.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    app_name: str = "IntelForge"
    app_version: str = "1.1.0"
    host: str = "127.0.0.1"
    port: int = 8000
    reload: bool = False
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:1b"
    ollama_timeout: float = 120.0
    nominatim_user_agent: str = "IntelForge-OSINT/1.0 (ethical-research)"
    request_timeout: float = 15.0
    crt_sh_timeout: float = 25.0
    hibp_api_key: str = ""

    # Web scanner limits
    scan_max_subdomains: int = 150
    scan_max_hosts: int = 10
    scan_live_subdomain_probes: int = 40
    scan_max_endpoints: int = 150
    scan_max_js_files: int = 20
    scan_max_cred_targets: int = 60
    scan_cred_hosts: int = 5
    scan_concurrency: int = 10

    # Deep scan settings (domain, email, username, location)
    username_profile_enrich_limit: int = 12
    username_batch_size: int = 3
    username_batch_delay_seconds: float = 3.0
    geo_max_query_variants: int = 8
    geo_nearby_queries: int = 8
    nominatim_delay_seconds: float = 1.1

    @model_validator(mode="after")
    def apply_platform_defaults(self) -> "Settings":
        # Cloud hosts (Render, Railway, Fly.io) inject PORT.
        if os.getenv("PORT"):
            self.port = int(os.environ["PORT"])
            self.host = "0.0.0.0"
        return self

    class Config:
        env_prefix = "INTELFORGE_"


settings = Settings()
