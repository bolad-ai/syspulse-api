import secrets
from pathlib import Path

import truststore
from fastapi import Depends, FastAPI, HTTPException, Request, Security
from fastapi.responses import FileResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import collectors, gemini_client
from .config import Settings, get_settings
from .schemas import IncidentBrief, Snapshot, SummarizeRequest

STATIC_DIR = Path(__file__).parent / "static"
_settings = get_settings()
_api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Required for non-local callers. Localhost requests skip authentication.",
)
truststore.inject_into_ssl()

app = FastAPI(
    title="SysPulse",
        version="0.1.1",
    description="Host and network telemetry dashboard and incident brief service.",
    docs_url="/docs" if _settings.enable_docs else None,
    redoc_url="/redoc" if _settings.enable_docs else None,
    openapi_url="/openapi.json" if _settings.enable_docs else None,
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_settings.allowed_hosts)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def authorize(
    request: Request,
    x_api_key: str | None = Security(_api_key_header),
    settings: Settings = Depends(get_settings),
) -> None:
    host = request.client.host if request.client else ""
    if host in {"127.0.0.1", "::1"}:
        return
    expected = settings.syspulse_api_key
    if not expected or not secrets.compare_digest(
        (x_api_key or "").encode(), expected.get_secret_value().encode()
    ):
        raise HTTPException(401, "Valid X-API-Key required")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health", tags=["System"], summary="Service health check")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post(
    "/collect",
    tags=["Telemetry"],
    summary="Collect host and network snapshot",
    dependencies=[Depends(authorize)],
)
def collect(settings: Settings = Depends(get_settings)) -> Snapshot:
    return collectors.collect(settings)


@app.post(
    "/summarize",
    tags=["Incidents"],
    summary="Generate an AI incident brief",
    dependencies=[Depends(authorize)],
)
def summarize(
    body: SummarizeRequest, settings: Settings = Depends(get_settings)
) -> IncidentBrief:
    snapshot = body.snapshot or collectors.collect(settings)
    prompt = gemini_client.build_prompt(snapshot, body.log_excerpt)
    try:
        return gemini_client.summarize(prompt, settings)
    except gemini_client.GeminiError as exc:
        raise HTTPException(502, str(exc)) from exc
