import httpx
import uvicorn
from fastmcp import FastMCP
from fastmcp.server.openapi import RouteMap, RouteType
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from auth import BearerForwardingAuth, PATTokenVerifier
from config import settings
from crypto_store import CredentialStore, generate_pat


def fetch_openapi_spec(base_url: str) -> dict:
    resp = httpx.get(f"{base_url}/openapi.json", timeout=15.0)
    resp.raise_for_status()
    return resp.json()


def build_mcp_server() -> FastMCP:
    store = CredentialStore(settings.DB_PATH, settings.ENCRYPTION_KEY)
    verifier = PATTokenVerifier(
        base_url=settings.UPSTREAM_BASE_URL,
        service_api_key=settings.UPSTREAM_SERVICE_API_KEY,
        store=store,
    )

    spec = fetch_openapi_spec(settings.UPSTREAM_BASE_URL)
    upstream_client = httpx.AsyncClient(
        base_url=settings.UPSTREAM_BASE_URL,
        auth=BearerForwardingAuth(settings.UPSTREAM_SERVICE_API_KEY),
        timeout=15.0,
    )

    # Exclude /health and /auth/login from MCP tools (LLMs never log in with passwords)
    route_maps = [
        RouteMap(methods=["GET"], pattern=r"^/health$", route_type=RouteType.EXCLUDE),
        RouteMap(methods=["POST"], pattern=r"^/auth/login$", route_type=RouteType.EXCLUDE),
        RouteMap(route_type=RouteType.TOOL),
    ]

    mcp = FastMCP.from_openapi(
        openapi_spec=spec,
        client=upstream_client,
        name="Ticket MCP Server",
        route_maps=route_maps,
        auth=verifier,
        instructions=(
            "Tools for viewing, creating, and updating support tickets. "
            "Permissions are enforced per user role (admin, agent, viewer)."
        ),
    )

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"service": "ticket_mcp_server", "status": "ok"})

    @mcp.custom_route("/register", methods=["POST"])
    async def register(request: Request) -> JSONResponse:
        """One-time onboarding: verify username/password against Ticket API and issue a PAT."""
        body = await request.json()
        username = body.get("username", "").strip()
        password = body.get("password", "")
        if not username or not password:
            return JSONResponse({"detail": "username and password are required"}, status_code=400)

        try:
            session = await verifier.login_upstream(username, password)
        except PermissionError:
            return JSONResponse({"detail": "Invalid upstream credentials"}, status_code=401)

        pat = generate_pat()
        store.save_token(pat=pat, username=username, password=password, role=session.role)
        return JSONResponse(
            {
                "personal_access_token": pat,
                "username": session.username,
                "role": session.role,
                "note": "Save this PAT now. Use it as Authorization: Bearer <PAT> in your MCP client.",
            }
        )

    @mcp.custom_route("/revoke", methods=["POST"])
    async def revoke(request: Request) -> JSONResponse:
        """Log out: invalidate a Personal Access Token immediately."""
        auth_header = request.headers.get("Authorization", "")
        pat = auth_header.removeprefix("Bearer ").strip()
        if not pat:
            body = await request.json() if await request.body() else {}
            pat = body.get("personal_access_token", "").strip()
        if not pat:
            return JSONResponse({"detail": "Provide PAT in Authorization header or body"}, status_code=400)

        revoked = store.revoke_token(pat)
        verifier.invalidate_cache(pat)
        if not revoked:
            return JSONResponse({"detail": "Token not found or already revoked"}, status_code=404)
        return JSONResponse({"status": "revoked"})

    return mcp


def create_app():
    mcp = build_mcp_server()
    app = mcp.http_app(transport="sse")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    return app


if __name__ == "__main__":
    uvicorn.run(create_app(), host=settings.HOST, port=settings.PORT)
