import hashlib
import secrets
import sqlite3
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet


def generate_pat() -> str:
    """Generate a random Personal Access Token (PAT) for an MCP client."""
    return f"mcp_pat_{secrets.token_urlsafe(32)}"


def hash_pat(pat: str) -> str:
    """Store only the SHA-256 hash of the PAT in SQLite, never the raw token."""
    return hashlib.sha256(pat.encode("utf-8")).hexdigest()


class CredentialStore:
    """SQLite store holding hashed PATs and Fernet-encrypted upstream passwords."""

    def __init__(self, db_path: Path, encryption_key: bytes) -> None:
        self.db_path = db_path
        self.fernet = Fernet(encryption_key)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pat_tokens (
                    pat_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    encrypted_password TEXT NOT NULL,
                    role TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                )
                """
            )

    def save_token(self, pat: str, username: str, password: str, role: str) -> None:
        pat_h = hash_pat(pat)
        enc_pw = self.fernet.encrypt(password.encode("utf-8")).decode("utf-8")
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO pat_tokens (pat_hash, username, encrypted_password, role, revoked) VALUES (?, ?, ?, ?, 0)",
                (pat_h, username, enc_pw, role),
            )

    def lookup_token(self, pat: str) -> Optional[dict]:
        pat_h = hash_pat(pat)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT username, encrypted_password, role, revoked FROM pat_tokens WHERE pat_hash = ?",
                (pat_h,),
            ).fetchone()
        if not row or row["revoked"]:
            return None
        password = self.fernet.decrypt(row["encrypted_password"].encode("utf-8")).decode("utf-8")
        return {"username": row["username"], "password": password, "role": row["role"]}

    def revoke_token(self, pat: str) -> bool:
        pat_h = hash_pat(pat)
        with self._connect() as conn:
            cur = conn.execute("UPDATE pat_tokens SET revoked = 1 WHERE pat_hash = ? AND revoked = 0", (pat_h,))
        return cur.rowcount > 0
