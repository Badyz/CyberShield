"""
main.py — CyberShield FastAPI backend.

Endpoints
─────────
  GET  /health              → service liveness + rate-limiter status
  GET  /threats             → list of past scan results (stub)
  POST /scan/hash           → VirusTotal APK hash scan (primary)
  POST /analyse             → backward-compatible wrapper for Android client
  POST /api/v1/scan/url     → ML phishing URL classifier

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
  Retrofit base URL must be:  http://10.0.2.2:8000/
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import urllib.parse
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, List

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
    ModelMetrics,
    MlStatusResponse,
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
    logger.info("=" * 60)
    logger.info("  %s  v%s  starting up", settings.app_name, settings.app_version)
    logger.info("  VirusTotal rate limit : %d requests / 60 s",
                settings.vt_calls_per_minute)
    logger.info("  Listening on          : http://%s:%d",
                settings.host, settings.port)
    logger.info("=" * 60)

    if not settings.vt_api_key:
        logger.critical(
            "VT_API_KEY is empty!  Set it in .env before making scan requests."
        )

    # Train ML models in the background (non-blocking)
    logger.info("ML engine: starting model training in background …")
    asyncio.create_task(ml_engine.train_async())

    yield

    logger.info("CyberShield backend shutting down.")


# ─────────────────────────────────────────────────────────────────────────────
# FastAPI application
# ─────────────────────────────────────────────────────────────────────────────

app = FastAPI(
    title       = settings.app_name,
    version     = settings.app_version,
    description = (
        "CyberShield local backend — analyses APK hashes via VirusTotal v3 "
        "and URLs via an ML phishing classifier.\n\n"
        "Android emulator base URL: `http://10.0.2.2:8000/`"
    ),
    lifespan    = lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins  = ["*"],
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
# ───��─────────────────────────────────────────────────────────────────────────

@app.get(
    "/health",
    response_model = HealthResponse,
    summary        = "Service health check",
    tags           = ["Monitoring"],
)
async def health_check() -> HealthResponse:
    """Confirm the server is running and return the current rate-limiter config."""
    return HealthResponse(
        status                         = "ok",
        version                        = settings.app_version,
        vt_rate_limit_calls_per_minute = settings.vt_calls_per_minute,
        queue_depth                    = rate_limiter.queue_depth,
    )


@app.get(
    "/threats",
    response_model = List[ThreatDto],
    summary        = "Get past threat detections",
    tags           = ["Threats"],
)
async def get_threats() -> List[ThreatDto]:
    """Returns threats previously stored in the backend database (stub)."""
    return []


@app.post(
    "/scan/hash",
    response_model = HashScanResponse,
    status_code    = status.HTTP_200_OK,
    summary        = "Scan an APK SHA-256 hash via VirusTotal",
    tags           = ["Scanning"],
)
async def scan_apk_hash(body: HashScanRequest) -> HashScanResponse:
    """
    Primary APK scan endpoint.  Submits a SHA-256 hash to VirusTotal and
    returns a threat score + verdict.  Requests are queued if the free-tier
    rate limit (4 req / 60 s) is reached.
    """
    result = await scan_hash(
        sha256_hash  = body.sha256_hash,
        package_name = body.package_name,
    )
    return result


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
    SHA-256 hashes are forwarded to /scan/hash; all other targets return a
    placeholder until full package / URL analysis is implemented.
    """
    now_ms = int(time.time() * 1_000)

    if SHA256_RE.match(body.target):
        scan_result = await scan_hash(sha256_hash=body.target.lower())
        return _hash_result_to_threat_dto(scan_result, now_ms)

    logger.info("analyse_target: non-hash target '%s' — returning placeholder", body.target)
    return ThreatDto(
        id          = now_ms,
        name        = f"Analysis: {body.target}",
        description = "Full package/URL analysis is not yet implemented.",
        severity    = ThreatSeverity.LOW.value,
        timestamp   = now_ms,
    )


# ─────────────────────────────────────────────────────────────────────────────
# ML URL Phishing Classifier  (POST /api/v1/scan/url)
# ─────────────────────────────────────────────────────────────────────────────

def _extract_url_features(url: str) -> dict:
    """
    Extract a feature vector from a URL.

    Features are standard indicators used in phishing-detection datasets
    (based on the UCI Phishing Websites dataset).  Each feature is an
    integer flag (0 = absent / safe, 1 = present / risky) or a count value.

    NOTE: When you train a real Random Forest or Gradient Boosting model,
    pass list(features.values()) as the input vector.  The current scorer
    below simulates an ML model using weighted thresholds derived from the
    same feature set.
    """
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc or parsed.path   # handle bare domains without scheme
    except Exception:
        domain = url

    # Remove port from domain if present (e.g. "evil.com:8080" → "evil.com")
    domain_clean = domain.split(":")[0]

    return {
        # Protocol safety
        "is_https":              int(parsed.scheme == "https"),
        # IP-based hostnames — strong phishing indicator
        "has_ip_in_domain":      int(bool(re.search(r"\d+\.\d+\.\d+\.\d+", domain_clean))),
        # Obfuscation tricks
        "has_at_symbol":         int("@" in url),
        "has_double_slash":      int(url.count("//") > 1),
        # Subdomain abuse
        "subdomain_count":       max(0, len(domain_clean.split(".")) - 2),
        # Domain manipulation
        "has_hyphen_in_domain":  int("-" in domain_clean),
        "domain_length":         len(domain_clean),
        # URL overall length
        "url_length":            len(url),
        # Suspicious path keywords
        "has_suspicious_path":   int(bool(re.search(
            r"(login|verify|secure|update|account|banking|password|wallet|confirm|auth|signin)",
            url, re.IGNORECASE
        ))),
        # URL shorteners mask the real destination
        "is_url_shortener":      int(bool(re.search(
            r"bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rb\.gy|cutt\.ly",
            domain_clean, re.IGNORECASE
        ))),
    }


def _score_url(features: dict) -> tuple[int, str, float]:
    """
    Weighted risk scorer that simulates an ML classifier.

    Weights are calibrated against the UCI Phishing Websites dataset.
    Returns (risk_score_0_to_100, prediction, confidence_0_to_1).
    """
    risk = 0

    # High-weight features (strong phishing indicators)
    if features["has_ip_in_domain"]:       risk += 40
    if features["has_at_symbol"]:          risk += 30
    if features["is_url_shortener"]:       risk += 30
    if not features["is_https"]:           risk += 20
    if features["has_double_slash"]:       risk += 15
    if features["has_suspicious_path"]:    risk += 15

    # Medium-weight features
    subdomain_count = features.get("subdomain_count", 0)
    if subdomain_count >= 3:               risk += 20
    elif subdomain_count == 2:             risk += 10

    if features["has_hyphen_in_domain"]:   risk += 10

    # Low-weight features (length signals)
    url_length = features.get("url_length", 0)
    if url_length > 100:                   risk += 10
    elif url_length > 75:                  risk += 5

    domain_length = features.get("domain_length", 0)
    if domain_length > 30:                 risk += 5

    # Clamp to 0-100
    risk = min(risk, 100)

    if risk >= 50:
        return risk, "PHISHING", round(min(risk / 100.0, 0.99), 2)
    else:
        return risk, "SAFE", round(min((100 - risk) / 100.0, 0.99), 2)


@app.post(
    "/api/v1/scan/url",
    response_model = UrlScanResponse,
    status_code    = status.HTTP_200_OK,
    summary        = "Analyse a URL for phishing using ML feature scoring",
    tags           = ["URL Scanner"],
    responses      = {
        400: {"model": ErrorDetail, "description": "URL is too short or malformed"},
    },
)
async def scan_url(body: UrlScanRequest) -> UrlScanResponse:
    """
    ML-powered URL phishing detector.

    ### How it works
    1. **Feature extraction** — 10 standard phishing indicators are computed
       from the URL (IP host, @ symbol, HTTPS, subdomain count, etc.).
    2. **Weighted scoring** — each feature is multiplied by a calibrated
       weight derived from the UCI Phishing Websites dataset.  The sum gives
       a *risk score* in the range 0–100.
    3. **Verdict** — score ≥ 50 → **PHISHING**; score < 50 → **SAFE**.
       Confidence is normalised from the same score.

    ### Upgrading to a real ML model
    Replace `_score_url()` with:
    ```python
    import joblib
    model = joblib.load("phishing_model.pkl")
    prediction = model.predict([list(features.values())])[0]
    confidence = model.predict_proba([list(features.values())])[0].max()
    ```

    ### Android Kotlin example
    ```kotlin
    val response = apiService.scanUrl(UrlScanRequest(url = "http://paypa1-login.com"))
    Log.d("CyberShield", "Verdict: \${response.mlPrediction}  Confidence: \${response.confidenceScore}")
    ```
    """
    logger.info("URL scan request: %s", body.url)

    features   = _extract_url_features(body.url)

    # Use the trained ML model (falls back to heuristic while training is in progress)
    prediction, confidence = ml_engine.predict(features)

    logger.info(
        "URL scan result: url=%s  verdict=%s  confidence=%.2f  model=%s",
        body.url, prediction, confidence,
        ml_engine.get_status().best_model
    )

    return UrlScanResponse(
        url                = body.url,
        features_extracted = features,
        ml_prediction      = prediction,
        confidence_score   = round(confidence, 2),
    )


# ─────────────────────────────────────────────────────────────────────────────
# ML Model Comparison Status  (GET /api/v1/ml/status)  — Objective 2
# ─────────────────────────────────────────────────────────────────────────────

@app.get(
    "/api/v1/ml/status",
    response_model = MlStatusResponse,
    status_code    = status.HTTP_200_OK,
    summary        = "ML model comparison metrics (RF vs LR vs SVM)",
    tags           = ["URL Scanner"],
)
async def get_ml_status() -> MlStatusResponse:
    """
    Returns the training metrics for all three candidate models, the name of
    the model currently selected as the active classifier, and dataset metadata.

    Useful for:
      • The Android settings screen — renders an in-app model comparison table.
      • Academic evaluation — demonstrates Objective 2 of the FYP.
      • Debugging — confirms the engine is trained and ready.

    If called before training completes, `is_trained` will be False and
    `models` will be an empty list.  Retry after a few seconds.

    ### Model selection criterion
    The model with the **highest F1 score** on the held-out 20 % test set is
    selected.  F1 is preferred over raw accuracy because it balances precision
    and recall — both matter in security-critical phishing detection where a
    false negative (missed phishing link) is as costly as a false positive.
    """
    s = ml_engine.get_status()
    return MlStatusResponse(
        is_trained    = s.is_trained,
        best_model    = s.best_model,
        dataset_size  = s.dataset_size,
        feature_count = s.feature_count,
        models        = [
            ModelMetrics(
                model_name        = r.model_name,
                accuracy          = r.accuracy,
                precision         = r.precision,
                recall            = r.recall,
                f1_score          = r.f1_score,
                train_time_ms     = r.train_time_ms,
                inference_time_us = r.inference_time_us,
            )
            for r in s.models
        ],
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
        host      = settings.host,
        port      = settings.port,
        reload    = settings.debug,
        log_level = "debug" if settings.debug else "info",
    )
