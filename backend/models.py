"""
models.py — Pydantic schemas for all request and response bodies.

These are the canonical data contracts between the Python backend
and the Android Retrofit client.  Any change here must be mirrored
in the Kotlin DTO files under data/remote/dto/.
"""

from __future__ import annotations   # MUST be first import

import re
import time
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


# ─────────────────────────────────────────────────────────────────────────────
# Shared regex
# ─────────────────────��───────────────────────────────────────────────────────

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


# ─────────────────────────────────────────────────────────────────────────────
# Enumerations
# ─────────────────────────────────────────────────────────────────────────────

class Verdict(str, Enum):
    """
    Threat verdict derived from the VirusTotal analysis stats.

    | Value       | Meaning                                           |
    |-------------|---------------------------------------------------|
    | CLEAN       | No engines flagged the file as malicious          |
    | SUSPICIOUS  | A few engines flagged it; manual review advised   |
    | MALICIOUS   | Multiple engines confirmed it as a threat         |
    | UNKNOWN     | Hash was not found in the VirusTotal database     |
    | ERROR       | VirusTotal could not be reached or returned error |
    """
    CLEAN      = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS  = "MALICIOUS"
    UNKNOWN    = "UNKNOWN"
    ERROR      = "ERROR"


class ThreatSeverity(str, Enum):
    """Maps Verdict → the severity string used by the Android ThreatDto."""
    LOW      = "LOW"
    MEDIUM   = "MEDIUM"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"


# ─────────────────────────────────────────────────────────────────────────────
# /scan/hash  — request & response
# ─────────────────────────────────────────────────────────────────────────────

class HashScanRequest(BaseModel):
    """
    Sent by the Android client to POST /scan/hash.
    """
    sha256_hash: str = Field(
        ...,
        min_length=64,
        max_length=64,
        examples=["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
        description="SHA-256 hex digest of the file to scan (64 hex characters)"
    )
    package_name: Optional[str] = Field(
        default=None,
        max_length=255,
        examples=["com.example.malicious"],
        description="Android package name — used for labelling only, not for lookup"
    )

    @field_validator("sha256_hash")
    @classmethod
    def validate_sha256(cls, v: str) -> str:
        if not SHA256_RE.match(v):
            raise ValueError(
                "sha256_hash must be a 64-character hexadecimal string "
                "(digits 0-9 and letters a-f / A-F)"
            )
        return v.lower()


class HashScanResponse(BaseModel):
    """
    Returned by POST /scan/hash and POST /analyse.
    The Android side deserialises this into HashScanDto (Kotlin).
    """
    sha256_hash:      str           = Field(description="Normalised SHA-256 hex digest")
    package_name:     Optional[str] = Field(default=None)

    # ── Core threat metrics ────────────────────────────────────────────────
    threat_score:     float         = Field(
        ge=0.0, le=100.0,
        description="Weighted threat percentage: (malicious×1 + suspicious×0.5) / total × 100"
    )
    verdict:          Verdict       = Field(description="Human-readable threat verdict")

    # ── Raw VirusTotal engine counts ──────────────────────────────────────
    malicious_count:  int = Field(default=0, ge=0)
    suspicious_count: int = Field(default=0, ge=0)
    harmless_count:   int = Field(default=0, ge=0)
    undetected_count: int = Field(default=0, ge=0)
    total_engines:    int = Field(default=0, ge=0)

    # ── Metadata ──────────────────────────────────────────────────────────
    scan_date:        Optional[int] = Field(
        default=None,
        description="Unix timestamp of the last VirusTotal analysis"
    )
    vt_permalink:     str           = Field(description="Direct link to the VT report")

    # ── Diagnostic ────────────────────────────────────────────────────────
    queued_wait_secs: float = Field(
        default=0.0,
        description="Seconds the request spent waiting in the rate-limit queue"
    )


# ─────────────────────────────────────────────────────────────────────────────
# /api/v1/scan/url  — ML URL phishing analysis
# ─────────────────────────────────────────────────────────────────────────────

class UrlScanRequest(BaseModel):
    """Sent by the Android client to POST /api/v1/scan/url."""
    url: str = Field(
        ...,
        min_length=3,
        description="The URL to analyse for phishing indicators"
    )


class UrlScanResponse(BaseModel):
    """
    Returned by POST /api/v1/scan/url.
    Android deserialises this into UrlScanDto (Kotlin).
    """
    url:                str              = Field(description="The original URL that was analysed")
    features_extracted: Dict[str, int]  = Field(description="Feature vector used by the ML scorer")
    ml_prediction:      str             = Field(description="PHISHING or SAFE")
    confidence_score:   float           = Field(ge=0.0, le=1.0, description="ML confidence 0–1")


# ─────────────────────────────────────────────────────────────────────────────
# /analyse  — backward-compatible legacy endpoint
# ─────────────────────────────────────────────────────────────────────────────

class AnalyseRequest(BaseModel):
    """
    Sent by the Android client to POST /analyse (legacy endpoint).
    `target` may be a SHA-256 hash OR a package name / URL.
    """
    target: str = Field(
        ...,
        min_length=1,
        description="SHA-256 hash, package name, or URL to analyse"
    )


class ThreatDto(BaseModel):
    """
    Legacy response shape consumed by the existing Android Retrofit interface.
    """
    id:          int = Field(default_factory=lambda: int(time.time() * 1000))
    name:        str
    description: str
    severity:    str = Field(description="LOW | MEDIUM | HIGH | CRITICAL")
    timestamp:   int = Field(default_factory=lambda: int(time.time() * 1000))


# ─────────────────────────────────────────────────────────────────────────────
# /health
# ─────────────────────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status:  str = "ok"
    version: str
    vt_rate_limit_calls_per_minute: int
    queue_depth: int = Field(
        description="Number of requests currently waiting in the rate-limit queue"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Error envelope
# ─────────────────────────────────────────────────────────────────────────────

class ErrorDetail(BaseModel):
    error_code: str
    message:    str
    detail:     Optional[str] = None


# ─────────────────────────────────────────────────────────────────────────────
# /api/v1/ml/status  — ML model comparison metrics (Objective 2)
# ─────────────────────────────────────────────────────────────────────────────

class ModelMetrics(BaseModel):
    """
    Performance metrics for one candidate ML model.
    Displayed side-by-side in the Android settings screen for comparison.
    """
    model_name:        str   = Field(description="Random Forest | Logistic Regression | Support Vector Machine")
    accuracy:          float = Field(ge=0.0, le=1.0, description="(TP+TN) / total")
    precision:         float = Field(ge=0.0, le=1.0, description="TP / (TP+FP) on phishing class")
    recall:            float = Field(ge=0.0, le=1.0, description="TP / (TP+FN) on phishing class")
    f1_score:          float = Field(ge=0.0, le=1.0, description="Harmonic mean of precision and recall")
    train_time_ms:     float = Field(ge=0.0, description="Model training duration in milliseconds")
    inference_time_us: float = Field(ge=0.0, description="Average per-sample inference time in microseconds")


class MlStatusResponse(BaseModel):
    """
    Returned by GET /api/v1/ml/status.
    The Android SettingsScreen uses this to render the model comparison table.
    """
    is_trained:    bool              = Field(description="False while training is still in progress")
    best_model:    str               = Field(description="Name of the model selected by highest F1 score")
    dataset_size:  int               = Field(ge=0, description="Total training samples used")
    feature_count: int               = Field(ge=0, description="Number of URL features extracted per sample")
    models:        List[ModelMetrics] = Field(default_factory=list)
