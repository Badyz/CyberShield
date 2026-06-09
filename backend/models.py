"""
models.py — Pydantic schemas for all request and response bodies.

These are the canonical data contracts between the Python backend
and the Android Retrofit client.  Any change here must be mirrored
in the Kotlin DTO files under data/remote/dto/.
"""

from __future__ import annotations

import re
import time
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator
from typing import List


# ─────────────────────────────────────────────────────────────────────────────
# Enumerations
# ─────────────────────────────────────────────────────────────────────────────

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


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

    Fields
    ------
    sha256_hash  : Lowercase or uppercase hex SHA-256 digest of the APK.
    package_name : Optional Android package name for labelling the result.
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
    permissions: List[str] = Field(
        default_factory=list,
        description="Declared permissions from the APK AndroidManifest.xml — used for heuristic analysis"
    )

    @field_validator("sha256_hash")
    @classmethod
    def validate_sha256(cls, v: str) -> str:
        if not SHA256_RE.match(v):
            raise ValueError(
                "sha256_hash must be a 64-character hexadecimal string "
                "(digits 0-9 and letters a-f / A-F)"
            )
        return v.lower()   # normalise to lowercase for consistent VT lookup


class HashScanResponse(BaseModel):
    """
    Returned by POST /scan/hash and POST /analyse.

    The Android side deserialises this into HashScanDto (Kotlin).
    """
    sha256_hash:     str            = Field(description="Normalised SHA-256 hex digest")
    package_name:    Optional[str]  = Field(default=None)

    # ── Core threat metrics ───────────────────────────────────────────────────
    threat_score:    float          = Field(
        ge=0.0, le=100.0,
        description="Weighted threat percentage: (malicious×1 + suspicious×0.5) / total × 100"
    )
    verdict:         Verdict        = Field(description="Human-readable threat verdict")

    # ── Raw VirusTotal engine counts ──────────────────────────────────────────
    malicious_count:  int = Field(default=0, ge=0)
    suspicious_count: int = Field(default=0, ge=0)
    harmless_count:   int = Field(default=0, ge=0)
    undetected_count: int = Field(default=0, ge=0)
    total_engines:    int = Field(default=0, ge=0)

    # ── Metadata ──────────────────────────────────────────────────────────────
    scan_date:       Optional[int]  = Field(
        default=None,
        description="Unix timestamp of the last VirusTotal analysis"
    )
    vt_permalink:    str            = Field(description="Direct link to the VT report")

    # ── Diagnostic (useful for debugging rate-limit delays) ───────────────────
    queued_wait_secs: float = Field(
        default=0.0,
        description="Seconds the request spent waiting in the rate-limit queue"
    )


# ─────────────────────────────────────────────────────────────────────────────
# /analyse  — backward-compatible with the existing Android ThreatDto
# ───��─────────────────────────────────────────────────────────────────────────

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
    Wraps a HashScanResponse so the original endpoint stays backward-compatible.
    """
    id:          int    = Field(default_factory=lambda: int(time.time() * 1000))
    name:        str
    description: str
    severity:    str    = Field(description="LOW | MEDIUM | HIGH | CRITICAL")
    timestamp:   int    = Field(default_factory=lambda: int(time.time() * 1000))


# ─────────────────────────────────────────────────────────────────────────────
# /health
# ─────────────────────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status:  str = "ok"
    version: str
    vt_rate_limit_calls_per_minute: int
    queue_depth: int = Field(description="Number of requests currently waiting in the rate-limit queue")


# ─────────────────────────────────────────────────────────────────────────────
# Error envelope
# ─────────────────────────────────────────────────────────────────────────────

class ErrorDetail(BaseModel):
    error_code: str
    message:    str
    detail:     Optional[str] = None


# ─────────────────────────────────────────────────────────────────────────────
# /api/v1/scan/url  — ML-based phishing URL classifier
# ─────────────────────────────────────────────────────────────────────────────

class UrlScanRequest(BaseModel):
    """Submitted by the Android client to POST /api/v1/scan/url."""
    url: str = Field(..., min_length=1, description="URL to classify")


class UrlScanResponse(BaseModel):
    """
    Classification result from the URL phishing detector.

    The primary verdict comes from VirusTotal when available, or from the ML
    model as a fallback.  All `vt_*` fields are None when VT was not used.

    Mirrors the Kotlin UrlScanResponse DTO exactly.
    """
    url:             str
    prediction:      str   = Field(description='"PHISHING", "SUSPICIOUS", or "SAFE"')
    confidence:      float = Field(ge=0.0, le=1.0)
    model_used:      str
    features:        dict  = Field(description="Extracted feature key→value map")
    heuristic_score: int   = Field(default=0, description="Local heuristic risk score 0-100")
    red_flags:       List[str] = Field(default_factory=list)

    # ── VirusTotal URL engine counts (None when VT was not consulted) ─────────
    vt_malicious:    Optional[int]   = Field(default=None, description="Engines that flagged URL as malicious")
    vt_suspicious:   Optional[int]   = Field(default=None, description="Engines that flagged URL as suspicious")
    vt_harmless:     Optional[int]   = Field(default=None, description="Engines that cleared the URL")
    vt_undetected:   Optional[int]   = Field(default=None, description="Engines with no verdict")
    vt_total:        Optional[int]   = Field(default=None, description="Total engines consulted")
    vt_threat_score: Optional[float] = Field(default=None, description="Weighted threat score from VT [0-100]")
    vt_permalink:    Optional[str]   = Field(default=None, description="VirusTotal report URL")
    vt_note:         Optional[str]   = Field(default=None, description='"Cached result" | "Fresh analysis" | reason VT was skipped')


# ───────────────────────────────────────────��─────────────────────────────────
# /api/v1/ml/status  — Model comparison metrics (Objective 2)
# ──────────────────────────────────────────────────────────────────────────��──

class ModelMetricsResponse(BaseModel):
    """Per-algorithm training and evaluation metrics."""
    name:          str
    accuracy:      float
    precision:     float
    recall:        float
    f1_score:      float
    train_time_ms: int
    infer_us:      int


class MlStatusResponse(BaseModel):
    """Comparison table for all three trained models."""
    trained:    bool
    best_model: str
    models:     List[ModelMetricsResponse]
