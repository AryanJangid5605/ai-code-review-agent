"""Configuration module for AI Code Review & Security Analysis Agent."""

from functools import lru_cache
from typing import Any, Dict, List
import os
from pathlib import Path
from pydantic import SecretStr

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict
except ImportError:
    try:
        from pydantic.v1 import BaseSettings  # type: ignore
        from pydantic.v1 import SecretStr  # type: ignore
        SettingsConfigDict = None  # type: ignore
    except ImportError:
        try:
            from pydantic import BaseSettings  # type: ignore
            SettingsConfigDict = None  # type: ignore
        except ImportError:
            from pydantic import BaseModel as BaseSettings  # type: ignore
            SettingsConfigDict = None  # type: ignore


class SeverityLevels(dict):
    """Mapping of severity levels to integer weights supporting dict and attribute access."""

    CRITICAL: int = 4
    HIGH: int = 3
    MEDIUM: int = 2
    LOW: int = 1
    INFO: int = 0

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if not self:
            self.update({
                "CRITICAL": 4,
                "HIGH": 3,
                "MEDIUM": 2,
                "LOW": 1,
                "INFO": 0,
            })

    def __getattr__(self, name: str) -> int:
        if name in self:
            return self[name]
        raise AttributeError(f"'SeverityLevels' object has no attribute '{name}'")


# Top-level constant for convenient direct access
SEVERITY_LEVELS: SeverityLevels = SeverityLevels()


class Settings(BaseSettings):
    """Application configuration settings for the AI Code Review platform."""

    APP_TITLE: str = "AI Code Review & Security Analysis Agent"
    MAX_FILE_SIZE_MB: int = 5
    SUPPORTED_LANGUAGES: List[str] = ["python", "java"]
    SUPPORTED_EXTENSIONS: List[str] = [".py", ".java"]
    CHROMA_COLLECTION_NAME: str = "secure_coding_kb"
    CHROMA_PERSIST_DIR: str = "./chroma_db"
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    CHUNK_SIZE: int = 500
    CHUNK_OVERLAP: int = 50
    TOP_K_RESULTS: int = 5
    GEMINI_MODEL: str = ""
    GEMINI_API_KEY: SecretStr = SecretStr("")
    GOOGLE_API_KEY: SecretStr = SecretStr("")
    SEVERITY_LEVELS: SeverityLevels = SeverityLevels()

    if SettingsConfigDict is not None:
        model_config = SettingsConfigDict(
            env_file=Path(__file__).with_name(".env"), env_file_encoding="utf-8-sig", extra="ignore"
        )
    else:
        class Config:
            env_file = Path(__file__).with_name(".env")
            env_file_encoding = "utf-8-sig"
            extra = "ignore"


@lru_cache()
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
