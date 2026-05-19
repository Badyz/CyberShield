"""
main.py — CyberShield FastAPI backend.

Endpoints
─────────
  GET  /health          → service liveness + rate-limiter status
  GET  /threats         → list of past scan results (stub — extend with DB)
  POST /scan/hash       → VirusTotal hash scan (primary endpoint)
  POST /analyse         → backward-compatible wrapper for the Android client

Run
───
  # Development (auto-reload on file save):
  uvicorn main:app --host 0.0.0.0 --port 8000 --reload

  # Production:
  uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1

  NOTE: keep --workers 1.  The in-process SlidingWindowRateLimiter is not
  safe across multiple OS processes.  For multi-worker deployments, switch
  to a Redis-backed rate limiter.

Android emulator connectivity
──────────────────────────────
  The emulator reaches the host machine via 10.0.2.2.
  Run the server on 0.0.0.0 (all interfaces) so it listens on that address.
  The Retrofit base URL must be:  http://10.0.2.2:8000/
"""

from __future__ import annotations

import logging
import re
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, List

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from config import settings
from models import (
    AnalyseRequest,
    ErrorDetail,
    HashScanRequest,
    HashScanResponse,
    HealthResponse,
    ThreatDto,
    ThreatSeverity,
    Verdict,
)
from vt_client import (
    VirusTotalAuthError,
    VirusTotalNetworkError,
    VirusTotalParseError,
    VirusTotalRateLimitError,
    VirusTotalServerError,
    rate_limiter,
    scan_hash,
)

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────

logging.basicConfig(
    level   = logging.DEBUG if settings.debug else logging.INFO,
    format  = "%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    datefmt = "%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

# ─────────────────────────────────────────────────────────────────────────────
# Lifespan — startup / shutdown logic
# ─────────────────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Code before `yield` runs at startup; code after runs at shutdown.
    Use this to open DB connections, warm caches, etc.
    """
    logger.info("=" * 60)
    logger.info("  %s  v%s  starting up", settings.app_name, settings.app_version)
    logger.info("  VirusTotal rate limit : %d requests / 60 s",
                settings.vt_calls_per_minute)
    logger.info("  Listening on          : http://%s:%d",
                settings.host, settings.port)
    logger.info("=" * 60)

    # Sanity-check: verify the API key is present (not necessarily valid).
    if not settings.vt_api_key:
        logger.critical(
            "VT_API_KEY is empty!  Set it in .env before making scan requests."
        )

    yield   # ← server handles requests between yield and shutdown

    logger.info("CyberShield backend shutting down.")


# ─────────────────────────────────────────────────────────────────────────────
# FastAPI application
# ─────────────────────────────────────────────────────────────────────────────

app = FastAPI(
    title       = settings.app_name,
    version     = settings.app_version,
    description = (
        "CyberShield local backend — analyses APK hashes via VirusTotal v3.\n\n"
        "Android emulator base URL: `http://10.0.2.2:8000/`"
    ),
    lifespan    = lifespan,
)

# Allow the Android emulator and any local browser to reach the API.
app.add_middleware(
    CORSMiddleware,
    allow_origins  = ["*"],   # tighten in production
    allow_methods  = ["*"],
    allow_headers  = ["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# Global exception handlers
# ─────────────────────────────────────────────────────────────────────────────

@app.exception_handler(VirusTotalAuthError)
async def _vt_auth_handler(_: Request, exc: VirusTotalAuthError) -> JSONResponse:
    logger.error("VirusTotalAuthError: %s", exc)
    return JSONResponse(
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR,
        content     = ErrorDetail(
            error_code = "VT_AUTH_ERROR",
            message    = "Backend configuration error: invalid VirusTotal API key.",
            detail     = str(exc),
        ).model_dump(),
    )


@app.exception_handler(VirusTotalRateLimitError)
async def _vt_rate_limit_handler(_: Request, exc: VirusTotalRateLimitError) -> JSONResponse:
    logger.error("VirusTotalRateLimitError: %s", exc)
    return JSONResponse(
        status_code = status.HTTP_429_TOO_MANY_REQUESTS,
        content     = ErrorDetail(
            error_code = "VT_RATE_LIMIT",
            message    = "VirusTotal rate limit exceeded. Please retry in a moment.",
            detail     = str(exc),
        ).model_dump(),
        headers     = {"Retry-After": "60"},
    )


@app.exception_handler(VirusTotalNetworkError)
async def _vt_network_handler(_: Request, exc: VirusTotalNetworkError) -> JSONResponse:
    logger.error("VirusTotalNetworkError: %s", exc)
    return JSONResponse(
        status_code = status.HTTP_503_SERVICE_UNAVAILABLE,
        content     = ErrorDetail(
            error_code = "VT_NETWORK_ERROR",
            message    = "Could not reach VirusTotal. Check your internet connection.",
            detail     = str(exc),
        ).model_dump(),
    )


@app.exception_handler(VirusTotalServerError)
async def _vt_server_handler(_: Request, exc: VirusTotalServerError) -> JSONResponse:
    logger.error("VirusTotalServerError: %s", exc)
    return JSONResponse(
        status_code = status.HTTP_502_BAD_GATEWAY,
        content     = ErrorDetail(
            error_code = "VT_SERVER_ERROR",
            message    = "VirusTotal returned a server error.",
            detail     = str(exc),
        ).model_dump(),
    )


@app.exception_handler(VirusTotalParseError)
async def _vt_parse_handler(_: Request, exc: VirusTotalParseError) -> JSONResponse:
    logger.error("VirusTotalParseError: %s", exc)
    return JSONResponse(
        status_code = status.HTTP_502_BAD_GATEWAY,
        content     = ErrorDetail(
            error_code = "VT_PARSE_ERROR",
            message    = "Unexpected response format from VirusTotal.",
            detail     = str(exc),
        ).model_dump(),
    )


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

# ── GET /health ───────────────────────────────────────────────────────────────

@app.get(
    "/health",
    response_model = HealthResponse,
    summary        = "Service health check",
    tags           = ["Monitoring"],
)
async def health_check() -> HealthResponse:
    """
    Confirm the server is running and return the current rate-limiter config.
    Useful for the Android app to ping before sending scan requests.
    """
    return HealthResponse(
        status                          = "ok",
        version                         = settings.app_version,
        vt_rate_limit_calls_per_minute  = settings.vt_calls_per_minute,
        queue_depth                     = rate_limiter.queue_depth,
    )


# ── GET /threats ──────────────────────────────────────────────────────────────

@app.get(
    "/threats",
    response_model = List[ThreatDto],
    summary        = "Get past threat detections",
    tags           = ["Threats"],
)
async def get_threats() -> List[ThreatDto]:
    """
    Returns threats previously stored in the backend database.

    TODO: replace this stub with a real DB query once you wire up
          SQLAlchemy / a persistence layer on the Python side.
    """
    return []   # Android Room DB is the source of truth for now


# ── POST /scan/hash ───────────────────────────────────────────────────────────

@app.post(
    "/scan/hash",
    response_model = HashScanResponse,
    status_code    = status.HTTP_200_OK,
    summary        = "Scan an APK SHA-256 hash via VirusTotal",
    tags           = ["Scanning"],
    responses      = {
        400: {"model": ErrorDetail, "description": "Invalid SHA-256 format"},
        429: {"model": ErrorDetail, "description": "VT rate limit exceeded"},
        503: {"model": ErrorDetail, "description": "VirusTotal unreachable"},
    },
)
async def scan_apk_hash(body: HashScanRequest) -> HashScanResponse:
    """
    Primary scan endpoint called by the Android client.

    ### Flow
    1. Validates the `sha256_hash` field (must be 64 hex characters).
    2. Waits for a VirusTotal rate-limit slot (≤ 4 requests / 60 s on free tier).
       Concurrent requests are queued in FIFO order; the `queued_wait_secs`
       field in the response tells the client how long it waited.
    3. Queries `GET https://www.virustotal.com/api/v3/files/{hash}`.
    4. Calculates a `threat_score` (0–100) and maps it to a `verdict`.

    ### Verdict mapping
    | threat_score | verdict     |
    |--------------|-------------|
    | 0 % — < 5 % | CLEAN       |
    | 5 % — < 30 %| SUSPICIOUS  |
    | ≥ 30 %      | MALICIOUS   |
    | (not in VT) | UNKNOWN     |

    ### Android Kotlin example
    ```kotlin
    val response = apiService.scanHash(HashScanRequest(sha256Hash = "abc123…"))
    Log.d("CyberShield", "Score: \${response.threatScore}  Verdict: \${response.verdict}")
    ```
    """
    result = await scan_hash(
        sha256_hash  = body.sha256_hash,
        package_name = body.package_name,
    )
    return result


# ── POST /analyse ─────────────────────────────────────────────────────────────

@app.post(
    "/analyse",
    response_model = ThreatDto,
    status_code    = status.HTTP_200_OK,
    summary        = "Analyse a target — backward-compatible wrapper",
    tags           = ["Scanning"],
)
async def analyse_target(body: AnalyseRequest) -> ThreatDto:
    """
    Legacy endpoint compatible with the existing Android Retrofit interface.

    If `target` looks like a SHA-256 hash (64 hex chars), it is forwarded to
    `/scan/hash`.  Otherwise a UNKNOWN result is returned immediately so the
    Android client does not break while the full URL/package-name analysis
    feature is under development.
    """
    now_ms = int(time.time() * 1_000)

    if SHA256_RE.match(body.target):
        # Delegate to the real scan logic
        scan_result = await scan_hash(sha256_hash=body.target.lower())
        return _hash_result_to_threat_dto(scan_result, now_ms)

    # Non-hash target: return a placeholder until URL/package analysis is built
    logger.info("analyse_target: non-hash target '%s' — returning placeholder", body.target)
    return ThreatDto(
        id          = now_ms,
        name        = f"Analysis: {body.target}",
        description = "Full package/URL analysis is not yet implemented.",
        severity    = ThreatSeverity.LOW.value,
        timestamp   = now_ms,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ─────────────────────────────────────────────────────────────────────────────

def _hash_result_to_threat_dto(result: HashScanResponse, now_ms: int) -> ThreatDto:
    """Convert a HashScanResponse → the legacy ThreatDto shape."""
    severity_map: dict[Verdict, ThreatSeverity] = {
        Verdict.CLEAN      : ThreatSeverity.LOW,
        Verdict.SUSPICIOUS : ThreatSeverity.MEDIUM,
        Verdict.MALICIOUS  : ThreatSeverity.CRITICAL,
        Verdict.UNKNOWN    : ThreatSeverity.LOW,
        Verdict.ERROR      : ThreatSeverity.MEDIUM,
    }
    return ThreatDto(
        id          = now_ms,
        name        = f"Hash scan: {result.sha256_hash[:16]}…",
        description = (
            f"Verdict: {result.verdict.value}  |  "
            f"Score: {result.threat_score:.1f}%  |  "
            f"Engines: {result.malicious_count} malicious / "
            f"{result.suspicious_count} suspicious / "
            f"{result.total_engines} total"
        ),
        severity    = severity_map.get(result.verdict, ThreatSeverity.LOW).value,
        timestamp   = now_ms,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Entry point (python main.py)
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host    = settings.host,
        port    = settings.port,
        reload  = settings.debug,
        log_level = "debug" if settings.debug else "info",
    )
