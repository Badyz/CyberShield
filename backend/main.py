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

import asyncio
import logging
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncGenerator, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from config import settings
from ml_engine import engine as ml_engine
from models import (
    AnalyseRequest,
    ErrorDetail,
    HashScanRequest,
    HashScanResponse,
    HealthResponse,
    MlStatusResponse,
    ModelMetricsResponse,
    ThreatDto,
    ThreatSeverity,
    UrlScanRequest,
    UrlScanResponse,
    Verdict,
)
from vt_client import (
    VirusTotalAuthError,
    VirusTotalNetworkError,
    VirusTotalParseError,
    VirusTotalRateLimitError,
    VirusTotalServerError,
    VirusTotalUrlNotReadyError,
    rate_limiter,
    scan_hash,
    scan_url_vt,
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

SHA256_RE   = re.compile(r"^[a-fA-F0-9]{64}$")
_DB_PATH    = Path(__file__).parent / "scan_cache.db"

# ─────────────────────────────────────────────────────────────────────────────
# Local Threat Database (SQLite cache)
# ─────────────────────────────────────────────────────────────────────────────

def _init_db() -> None:
    """Create the local scan cache table if it does not already exist."""
    with sqlite3.connect(_DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_cache (
                sha256_hash      TEXT PRIMARY KEY,
                verdict          TEXT NOT NULL,
                threat_score     REAL NOT NULL,
                malicious_count  INTEGER DEFAULT 0,
                suspicious_count INTEGER DEFAULT 0,
                harmless_count   INTEGER DEFAULT 0,
                undetected_count INTEGER DEFAULT 0,
                total_engines    INTEGER DEFAULT 0,
                vt_permalink     TEXT DEFAULT '',
                scan_date        INTEGER,
                cached_at        INTEGER NOT NULL
            )
        """)
        conn.commit()
    logger.info("Local threat DB initialised at %s", _DB_PATH)


def _cache_get(sha256_hash: str) -> Optional[Dict]:
    """
    Query the local cache for a previously-scanned hash.
    Returns the cached row as a dict, or None if not found.
    Cache entries expire after 7 days (604 800 seconds).
    """
    try:
        with sqlite3.connect(_DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM scan_cache WHERE sha256_hash = ?",
                (sha256_hash.lower(),)
            ).fetchone()
            if row is None:
                return None
            # Expire stale entries
            age_secs = time.time() - row["cached_at"]
            if age_secs > 7 * 24 * 3600:
                conn.execute("DELETE FROM scan_cache WHERE sha256_hash = ?",
                             (sha256_hash.lower(),))
                conn.commit()
                return None
            return dict(row)
    except Exception as exc:
        logger.warning("Cache read error: %s", exc)
        return None


def _cache_put(result: "HashScanResponse") -> None:
    """Insert or replace a scan result in the local cache."""
    try:
        with sqlite3.connect(_DB_PATH) as conn:
            conn.execute("""
                INSERT OR REPLACE INTO scan_cache
                    (sha256_hash, verdict, threat_score, malicious_count,
                     suspicious_count, harmless_count, undetected_count,
                     total_engines, vt_permalink, scan_date, cached_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                result.sha256_hash.lower(),
                result.verdict.value if hasattr(result.verdict, "value") else str(result.verdict),
                result.threat_score,
                result.malicious_count,
                result.suspicious_count,
                result.harmless_count,
                result.undetected_count,
                result.total_engines,
                result.vt_permalink,
                result.scan_date,
                int(time.time()),
            ))
            conn.commit()
    except Exception as exc:
        logger.warning("Cache write error: %s", exc)


# ─────────────────────────────────────────────────────────────────────────────
# Heuristic Permission Analysis
# ─────────────────────────────────────────────────────────────────────────────

# Permissions that are individually high-risk
_HIGH_RISK_PERMISSIONS = {
    "android.permission.SEND_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.CAMERA",
}

# App category name hints (keywords in package/APK name) mapped to their expected permissions
# Key = keyword found in package name,  Value = set of permissions that are SUSPICIOUS for that type
_SUSPICIOUS_COMBOS: Dict[str, set] = {
    "flashlight": {
        "android.permission.READ_CONTACTS",
        "android.permission.SEND_SMS",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
    },
    "torch": {
        "android.permission.READ_CONTACTS",
        "android.permission.SEND_SMS",
    },
    "calculator": {
        "android.permission.READ_CONTACTS",
        "android.permission.SEND_SMS",
        "android.permission.RECORD_AUDIO",
    },
    "wallpaper": {
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
    },
    "battery": {
        "android.permission.READ_CONTACTS",
        "android.permission.SEND_SMS",
    },
    "cleaner": {
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.RECORD_AUDIO",
    },
}


def _analyse_permissions(
    permissions: List[str],
    package_name: Optional[str],
    current_verdict: str
) -> str:
    """
    Heuristic permission analysis — architecture requirement:
      "If the file is unknown to VirusTotal, the system runs a heuristic
       analysis on the permission set (e.g., flagging a 'Flashlight' app
       that requests sensitive 'Contact Access')."

    Only runs when the VT verdict is UNKNOWN or CLEAN.
    Returns an upgraded verdict: "SUSPICIOUS" if heuristics trigger.
    """
    if current_verdict in ("MALICIOUS",):
        return current_verdict  # Don't downgrade a confirmed threat

    if not permissions:
        return current_verdict

    perm_set = set(permissions)
    high_risk_found = perm_set & _HIGH_RISK_PERMISSIONS
    high_risk_count = len(high_risk_found)

    # Rule 1: Excessively high number of high-risk permissions for an UNKNOWN app.
    # Threshold is set high (≥8) so that legitimate apps with many permissions
    # (social media, navigation, productivity) are NOT flagged.
    # Only truly suspicious unknowns (10+ dangerous perms with no VT history) trigger.
    if high_risk_count >= 8:
        logger.info(
            "Heuristic: %d high-risk permissions found → SUSPICIOUS  (%s)",
            high_risk_count, package_name
        )
        return "SUSPICIOUS"

    # Rule 2: App type vs permission mismatch (the "Flashlight + Contacts" example)
    if package_name:
        pkg_lower = package_name.lower()
        for keyword, bad_perms in _SUSPICIOUS_COMBOS.items():
            if keyword in pkg_lower:
                matches = perm_set & bad_perms
                if matches:
                    logger.info(
                        "Heuristic: '%s' app requests suspicious permissions %s → SUSPICIOUS",
                        keyword, matches
                    )
                    return "SUSPICIOUS"

    # Rule 3: SMS + Contacts + Location together = classic spyware pattern
    spyware_indicators = {
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
    }
    if spyware_indicators.issubset(perm_set):
        logger.info("Heuristic: SMS+Contacts+Location combination → SUSPICIOUS  (%s)", package_name)
        return "SUSPICIOUS"

    return current_verdict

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

    # Initialise local threat database cache
    _init_db()

    # Train ML models in the background (non-blocking)
    logger.info("ML engine: starting model training in background …")
    asyncio.create_task(ml_engine.train_async())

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
    Log.d("CyberShield", "Score: ${response.threatScore}  Verdict: ${response.verdict}")
    ```
    """
    # ── Step 1: Local Cache Check ──���──────────────────────────────────────────
    # "The server first queries the Local Database to see if this specific
    #  hash has been analyzed previously. If found, a verdict is returned
    #  immediately to reduce latency."
    cached = _cache_get(body.sha256_hash)
    if cached:
        logger.info("Cache HIT for %s → %s", body.sha256_hash[:16], cached["verdict"])
        # Only run permission heuristic on truly UNKNOWN apps — never downgrade a
        # CLEAN verdict from VirusTotal (legitimate apps like Facebook/Spotify have
        # many high-risk permissions by design).
        cached_verdict = cached["verdict"]
        if cached_verdict == "UNKNOWN" and body.permissions:
            cached_verdict = _analyse_permissions(
                body.permissions, body.package_name, cached_verdict
            )
        return HashScanResponse(
            sha256_hash      = body.sha256_hash,
            package_name     = body.package_name,
            verdict          = Verdict(cached_verdict),
            threat_score     = cached["threat_score"],
            malicious_count  = cached["malicious_count"],
            suspicious_count = cached["suspicious_count"],
            harmless_count   = cached["harmless_count"],
            undetected_count = cached["undetected_count"],
            total_engines    = cached["total_engines"],
            vt_permalink     = cached["vt_permalink"] or "",
            scan_date        = cached["scan_date"],
            queued_wait_secs = 0.0,
        )

    logger.info("Cache MISS for %s — querying VirusTotal …", body.sha256_hash[:16])

    # ── Step 2: VirusTotal External Threat Intel ──────────────────────────────
    result = await scan_hash(
        sha256_hash  = body.sha256_hash,
        package_name = body.package_name,
    )

    # ── Step 3: Heuristic Analysis (if VT verdict is UNKNOWN) ────────────────
    # "If the file is unknown to VirusTotal, the system runs a heuristic
    #  analysis on the permission set."
    raw_verdict = result.verdict.value if hasattr(result.verdict, "value") else str(result.verdict)
    if raw_verdict == "UNKNOWN" and body.permissions:
        upgraded = _analyse_permissions(
            body.permissions, body.package_name, raw_verdict
        )
        if upgraded != raw_verdict:
            logger.info("Heuristic upgraded verdict: %s → %s  (%s)",
                        raw_verdict, upgraded, body.package_name)
            result = HashScanResponse(
                sha256_hash      = result.sha256_hash,
                package_name     = result.package_name,
                verdict          = Verdict(upgraded),
                threat_score     = 45.0 if upgraded == "SUSPICIOUS" else result.threat_score,
                malicious_count  = result.malicious_count,
                suspicious_count = result.suspicious_count,
                harmless_count   = result.harmless_count,
                undetected_count = result.undetected_count,
                total_engines    = result.total_engines,
                vt_permalink     = result.vt_permalink,
                scan_date        = result.scan_date,
                queued_wait_secs = result.queued_wait_secs,
            )

    # ── Step 4: Store result in local cache ───────────────────────────────────
    _cache_put(result)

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

# ── POST /api/v1/scan/url ─────────────────────────────────────────────────────

@app.post(
    "/api/v1/scan/url",
    response_model = UrlScanResponse,
    status_code    = status.HTTP_200_OK,
    summary        = "Classify a URL using VirusTotal (primary) + ML fallback",
    tags           = ["URL Scanning"],
)
async def scan_url(body: UrlScanRequest) -> UrlScanResponse:
    """
    Phishing URL classifier — 3-layer pipeline (Objective 2).

    ### Scan pipeline
    1. **Trusted-domain whitelist** — globally recognised domains (Google, Microsoft …)
       return SAFE immediately without consuming a VirusTotal API call.
    2. **VirusTotal URL scan** — queries VT's crowd-sourced database of ~90 AV engines.
       Returns real engine counts (malicious / suspicious / harmless / undetected),
       a weighted threat score [0-100], and a direct link to the VT report.
    3. **ML fallback** — if VT is unreachable, rate-limited, or the analysis is not
       ready yet, the trained Random Forest / LR / SVM model classifies the URL using
       10 lexical features. The `model_used` field always tells the client which
       scanner produced the final result.
    """
    url = body.url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    features_dict = _extract_url_features(url)

    # ── Heuristic red-flag list (computed for every scan, shown in the UI) ────
    heuristic_score = 0
    red_flags: List[str] = []
    try:
        if not url.lower().startswith("https://"):
            heuristic_score += 10
        if features_dict.get("has_ip_in_domain"):
            heuristic_score += 35; red_flags.append("IP-based hostname")
        if features_dict.get("has_at_symbol"):
            heuristic_score += 20; red_flags.append("@ obfuscation in URL")
        if features_dict.get("has_double_slash"):
            heuristic_score += 15; red_flags.append("Double-slash redirect trick")
        if features_dict.get("subdomain_count", 0) >= 4:
            heuristic_score += 20
            red_flags.append(f"Excessive subdomains ({features_dict['subdomain_count']})")
        if features_dict.get("is_url_shortener"):
            heuristic_score += 30; red_flags.append("URL shortener domain")
        if features_dict.get("has_suspicious_path"):
            heuristic_score += 12; red_flags.append("Suspicious path keywords")
        if features_dict.get("url_length", 0) >= 100:
            heuristic_score += 10; red_flags.append("Unusually long URL")
        heuristic_score = min(100, heuristic_score)
    except Exception:
        pass

    # ── Layer 1: Trusted-domain whitelist ────────────────────────────────────
    if _is_trusted_domain(url):
        logger.info("scan_url: trusted domain → SAFE  [%s]", url[:80])
        return UrlScanResponse(
            url             = body.url,
            prediction      = "SAFE",
            confidence      = 0.99,
            model_used      = "TrustedDomainWhitelist",
            features        = features_dict,
            heuristic_score = 0,
            red_flags       = [],
            vt_note         = "Globally trusted domain — VT scan skipped",
        )

    # ── Layer 2: VirusTotal URL scan (primary) ───────────────────────────────
    vt_note = None
    try:
        vt = await scan_url_vt(url)
        logger.info("scan_url: VT verdict=%s  conf=%.2f  [%s]",
                    vt.verdict, vt.confidence, url[:60])
        return UrlScanResponse(
            url             = body.url,
            prediction      = vt.verdict,
            confidence      = vt.confidence,
            model_used      = "VirusTotal",
            features        = features_dict,
            heuristic_score = heuristic_score,
            red_flags       = red_flags,
            vt_malicious    = vt.malicious,
            vt_suspicious   = vt.suspicious,
            vt_harmless     = vt.harmless,
            vt_undetected   = vt.undetected,
            vt_total        = vt.total,
            vt_threat_score = vt.threat_score,
            vt_permalink    = vt.vt_permalink,
            vt_note         = vt.analysis_note,
        )

    except VirusTotalUrlNotReadyError as exc:
        vt_note = f"VT analysis submitted — try again in ~60 s"
        logger.info("scan_url: VT not ready — falling back to ML.  %s", exc)

    except (VirusTotalNetworkError, VirusTotalRateLimitError) as exc:
        vt_note = f"VT unavailable ({type(exc).__name__}) — ML fallback used"
        logger.warning("scan_url: VT unavailable — falling back to ML.  %s", exc)

    except VirusTotalAuthError as exc:
        vt_note = "VT API key error — ML fallback used"
        logger.error("scan_url: VT auth error — falling back to ML.  %s", exc)

    except Exception as exc:
        vt_note = f"VT error — ML fallback used"
        logger.error("scan_url: unexpected VT error — falling back to ML.  %s", exc)

    # ── Layer 3: ML fallback ─────────────────────────────────────────────────
    feature_vector         = list(features_dict.values())
    prediction, confidence = ml_engine.predict(feature_vector)
    logger.info("scan_url: ML verdict=%s  conf=%.2f  [%s]",
                prediction, confidence, url[:60])
    return UrlScanResponse(
        url             = body.url,
        prediction      = prediction,
        confidence      = confidence,
        model_used      = f"ML:{ml_engine.best_model_name or 'heuristic'}",
        features        = features_dict,
        heuristic_score = heuristic_score,
        red_flags       = red_flags,
        vt_note         = vt_note,
    )


# ── GET /api/v1/ml/status ─────────────────────────────────────────────────────

@app.get(
    "/api/v1/ml/status",
    response_model = MlStatusResponse,
    summary        = "ML model comparison metrics (Objective 2)",
    tags           = ["URL Scanning"],
)
async def ml_status() -> MlStatusResponse:
    """
    Returns accuracy, precision, recall, F1, training time, and inference
    time for all three models (RF, LR, SVM) and identifies the best model.
    """
    return MlStatusResponse(
        trained    = ml_engine.trained,
        best_model = ml_engine.best_model_name,
        models     = [
            ModelMetricsResponse(
                name          = m.name,
                accuracy      = m.accuracy,
                precision     = m.precision,
                recall        = m.recall,
                f1_score      = m.f1_score,
                train_time_ms = m.train_time_ms,
                infer_us      = m.infer_us,
            )
            for m in ml_engine.model_metrics
        ],
    )


# ─────────────────────────────────────────────────────────────────────────────
# URL feature extraction helper
# ─────────────────────────────────────────────────────────────────────────────

_IP_RE        = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_SHORTENERS   = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
                  "buff.ly", "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at"}
_PHISH_TERMS  = {"login", "verify", "secure", "account", "update", "billing",
                  "password", "wallet", "unlock", "confirm", "auth", "signin"}

# ─────────────────────────────────────────────────────────────────────────────
# Trusted domain whitelist
# ─────────────────────────────────────────────────────────────────────────────
# Globally recognised, highly reputable domains that the ML model should never
# flag as phishing.  Any URL whose registered domain matches (or is a subdomain
# of) one of these entries returns SAFE with 99 % confidence immediately,
# bypassing the ML classifier.
#
# Why this is necessary:
#   • The ML model relies on lexical features (url_length, subdomain_count …).
#   • Legitimate sites like Google Search produce very long URLs (query params,
#     base64-encoded parameters) that accidentally trigger the "long URL =
#     phishing" heuristic — even though the domain itself is 100 % trustworthy.
#   • A domain-reputation whitelist is standard practice in every production
#     phishing-detection system (Symantec, Google Safe Browsing, VirusTotal …).

_TRUSTED_DOMAINS: set[str] = {
    # ── Search engines & mega-platforms ──────────────────────────────────────
    "google.com",
    "youtube.com",
    "gmail.com",
    "googlevideo.com",
    "googleapis.com",
    "googleusercontent.com",
    # ── Microsoft ─────────────────────────────────────────────────────────────
    "microsoft.com",
    "live.com",
    "outlook.com",
    "office.com",
    "office365.com",
    "microsoftonline.com",
    "bing.com",
    "azure.com",
    "azureedge.net",
    # ── Apple ─────────────────────────────────────────────────────────────────
    "apple.com",
    "icloud.com",
    # ── Amazon / AWS ────────────────────────────────────────────��─────────────
    "amazon.com",
    "amazonaws.com",
    "cloudfront.net",
    # ── Social media ──────────────────────────────────────────────────────────
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "whatsapp.com",
    "whatsapp.net",
    "twitter.com",
    "x.com",
    "t.co",
    "linkedin.com",
    "tiktok.com",
    "snapchat.com",
    # ── Developer & productivity ───────────────────────────────────────────────
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "stackoverflow.com",
    "stackexchange.com",
    "reddit.com",
    "redd.it",
    "wikipedia.org",
    "wikimedia.org",
    "medium.com",
    "notion.so",
    "dropbox.com",
    "box.com",
    "zoom.us",
    "slack.com",
    # ── Entertainment & streaming ─────────────────────────────────────────────
    "netflix.com",
    "spotify.com",
    "twitch.tv",
    "discord.com",
    "discordapp.com",
    # ── Finance ───────────────────────────────────────────────────────────────
    "paypal.com",
    "stripe.com",
    # ── CDN & infrastructure ──────────────────────────────────────────────────
    "cloudflare.com",
    "akamaized.net",
    "fastly.net",
    # ── Malaysian government & education ─────────────────────────────────────
    "gov.my",
    "edu.my",
    "com.my",
    "uniten.edu.my",
    "utm.my",
    "um.edu.my",
    "upm.edu.my",
    "ukm.my",
    "usm.my",
}


def _is_trusted_domain(url: str) -> bool:
    """
    Return True if the URL's registered domain (or any exact subdomain thereof)
    is in the _TRUSTED_DOMAINS whitelist.

    Examples:
        https://www.google.com/search?q=…  → True   (google.com)
        https://mail.google.com            → True   (google.com)
        https://accounts.google.com        → True   (google.com)
        https://paypa1-secure.evil.com     → False
    """
    import urllib.parse
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower().lstrip("www.")
        # Direct match or subdomain match for every trusted domain
        return any(
            host == td or host.endswith("." + td)
            for td in _TRUSTED_DOMAINS
        )
    except Exception:
        return False

# Two-part country-code / institutional TLDs — e.g. uniten.EDU.MY → TLD is 2 parts
# so registerable domain = "uniten.edu.my" (3 parts total, not 2).
_MULTI_PART_TLDS = {
    # Malaysia
    "edu.my", "gov.my", "com.my", "net.my", "org.my", "ac.my",
    # United Kingdom
    "co.uk", "ac.uk", "gov.uk", "org.uk", "net.uk", "sch.uk",
    # Australia
    "com.au", "edu.au", "gov.au", "net.au", "org.au",
    # Singapore
    "com.sg", "edu.sg", "gov.sg", "net.sg",
    # New Zealand
    "co.nz", "ac.nz", "govt.nz", "org.nz",
    # South Africa
    "co.za", "ac.za", "gov.za",
    # India
    "co.in", "edu.in", "gov.in", "net.in",
    # Philippines
    "com.ph", "edu.ph", "gov.ph",
    # Bangladesh
    "com.bd", "edu.bd", "gov.bd",
    # Brazil
    "com.br", "edu.br", "gov.br",
    # Japan
    "co.jp", "ac.jp", "go.jp",
    # China
    "com.cn", "edu.cn", "gov.cn",
}


def _subdomain_count(labels: list) -> int:
    """
    Count subdomains correctly, accounting for two-part TLDs (.edu.my, .co.uk …).

    Examples
    ─────────
      www.uniten.edu.my   → labels=['www','uniten','edu','my']  → count=1  (only 'www')
      paypa1.secure.xyz   → labels=['paypa1','secure','xyz']    → count=1
      mail.google.com     → labels=['mail','google','com']      → count=1
      www.google.com      → labels=['www','google','com']       → count=1
      x.y.z.attacker.com  → labels=['x','y','z','attacker','com'] → count=3
    """
    if len(labels) < 2:
        return 0
    two_part = ".".join(labels[-2:]).lower()
    tld_parts = 2 if two_part in _MULTI_PART_TLDS else 1
    return max(0, len(labels) - 1 - tld_parts)


def _extract_url_features(url: str) -> dict:
    """
    Extract the 10 lexical features used by the ML models.
    Returns an ordered dict matching dataset.feature_names().
    """
    import urllib.parse
    try:
        parsed   = urllib.parse.urlparse(url)
        host     = (parsed.hostname or "").lower().lstrip("www.")
        path     = (parsed.path or "").lower()
        labels   = host.split(".")
        reg_dom  = ".".join(labels[-2:]) if len(labels) >= 2 else host
        url_low  = url.lower()

        is_https           = int(url.lower().startswith("https://"))
        has_ip_in_domain   = int(bool(_IP_RE.match(host)))
        has_at_symbol      = int("@" in url)
        has_double_slash   = int("//" in (parsed.path or ""))
        subdomain_count    = _subdomain_count(labels)
        has_hyphen         = int("-" in host)
        domain_length      = len(host)
        # Use base URL length (scheme + host + path only, no query/fragment).
        # Query strings from legitimate sites (e.g. Google Search) can be very
        # long and would otherwise inflate this feature incorrectly.
        base_url           = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        url_length         = len(base_url)
        has_suspicious_path = int(any(t in url_low for t in _PHISH_TERMS))
        is_url_shortener   = int(reg_dom in _SHORTENERS)

        return {
            "is_https":             is_https,
            "has_ip_in_domain":     has_ip_in_domain,
            "has_at_symbol":        has_at_symbol,
            "has_double_slash":     has_double_slash,
            "subdomain_count":      subdomain_count,
            "has_hyphen_in_domain": has_hyphen,
            "domain_length":        domain_length,
            "url_length":           url_length,
            "has_suspicious_path":  has_suspicious_path,
            "is_url_shortener":     is_url_shortener,
        }
    except Exception:
        return {k: 0 for k in [
            "is_https", "has_ip_in_domain", "has_at_symbol", "has_double_slash",
            "subdomain_count", "has_hyphen_in_domain", "domain_length", "url_length",
            "has_suspicious_path", "is_url_shortener",
        ]}


# ─────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ────────────────────────────────────────────────────────��────────────────────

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
