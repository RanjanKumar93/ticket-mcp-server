import time
from dataclasses import dataclass
from typing import Dict, Optional

import httpx
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import get_access_token

from crypto_store import CredentialStore, hash_pat


@dataclass
class CachedSession:
    jwt_token: str
    username: str
    role: str
    expires_at: float


class PATTokenVerifier(TokenVerifier):
    """
    Validates incoming Bearer PATs from MCP clients, logs into the upstream
    Ticket API behind the scenes, and caches/refreshes the upstream JWT.
    """

    def __init__(self, base_url: str, service_api_key: str, store: CredentialStore) -> None:
        super().__init__()
        self.base_url = base_url.rstrip("/")
        self.service_api_key = service_api_key
        self.store = store
        self._cache: Dict[str, CachedSession] = {}

    async def login_upstream(self, username: str, password: str) -> CachedSession:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{self.base_url}/auth/login",
                headers={"X-API-Key": self.service_api_key},
                json={"username": username, "password": password},
            )
        if resp.status_code != 200:
            raise PermissionError("Upstream authentication failed")
        data = resp.json()
        # Refresh 60 seconds before expiry
        expires_in = int(data.get("expires_in_seconds", 1800))
        return CachedSession(
            jwt_token=data["access_token"],
            username=data["username"],
            role=data["role"],
            expires_at=time.time() + max(30, expires_in - 60),
        )

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        creds = self.store.lookup_token(token)
        if not creds:
            return None

        pat_h = hash_pat(token)
        session = self._cache.get(pat_h)
        if not session or time.time() >= session.expires_at:
            try:
                session = await self.login_upstream(creds["username"], creds["password"])
                self._cache[pat_h] = session
            except Exception:
                return None

        return AccessToken(
            token=token,
            client_id=session.username,
            scopes=[session.role],
            claims={
                "username": session.username,
                "role": session.role,
                "upstream_jwt": session.jwt_token,
            },
        )

    def invalidate_cache(self, pat: str) -> None:
        self._cache.pop(hash_pat(pat), None)


class BearerForwardingAuth(httpx.Auth):
    """
    Attached to the shared httpx.AsyncClient used by FastMCP.from_openapi().
    For each incoming MCP tool call, reads that user's verified AccessToken
    and injects their personal upstream JWT + service X-API-Key.
    """

    def __init__(self, service_api_key: str) -> None:
        self.service_api_key = service_api_key

    def auth_flow(self, request: httpx.Request):
        request.headers["X-API-Key"] = self.service_api_key
        access_token = get_access_token()
        if access_token and access_token.claims:
            jwt_token = access_token.claims.get("upstream_jwt")
            if jwt_token:
                request.headers["Authorization"] = f"Bearer {jwt_token}"
        yield request
