import base64
import hashlib
import os
from pathlib import Path

from dotenv import load_dotenv

SERVICE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=SERVICE_DIR / ".env")


def _normalize_fernet_key(raw_key: str) -> bytes:
    """Accept either a valid Fernet key or derive a 32-byte urlsafe key from any secret string."""
    raw_bytes = raw_key.strip().encode("utf-8")
    try:
        decoded = base64.urlsafe_b64decode(raw_bytes)
        if len(decoded) == 32:
            return raw_bytes
    except Exception:
        pass
    digest = hashlib.sha256(raw_bytes).digest()
    return base64.urlsafe_b64encode(digest)


class Settings:
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    UPSTREAM_BASE_URL: str = os.getenv("UPSTREAM_BASE_URL", "http://127.0.0.1:8001").rstrip("/")
    UPSTREAM_SERVICE_API_KEY: str = os.getenv("UPSTREAM_SERVICE_API_KEY", "dev-service-api-key-change-me")
    ENCRYPTION_KEY: bytes = _normalize_fernet_key(
        os.getenv("ENCRYPTION_KEY", "dev-encryption-secret-change-in-prod")
    )
    DB_PATH: Path = (SERVICE_DIR / os.getenv("DB_PATH", "./data/mcp_credentials.db")).resolve()

    def ensure_dirs(self) -> None:
        self.DB_PATH.parent.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()
