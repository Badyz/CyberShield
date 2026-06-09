"""
vt_client.py — VirusTotal v3 API client with a sliding-window rate limiter.

Rate-limit design
─────────────────
VirusTotal's free-tier API allows 4 requests per 60-second rolling window.

The `SlidingWindowRateLimiter` enforces this by:
  1. Tracking the monotonic timestamps of the last `max_calls` requests in a deque.
  2. Before every outgoing HTTP call, a coroutine acquires an exclusive slot:
       a. If fewer than `max_calls` timestamps are inside the current 60-s window,
          the slot is granted immediately and the current timestamp is appended.
       b. If the window is full, the coroutine sleeps exactly long enough for
          the oldest timestamp to fall outside the window, then retries.
  3. An `asyncio.Lock` serialises all callers, creating a FIFO queue:
     concurrent Android requests pile up and are released in order,
     ensuring no burst of > 4 calls ever reaches VirusTotal in 60 s.

This approach is safe for a single-process server.
For multi-process deployments, replace the in-process deque with a
shared Redis sorted-set (e.g. via aioredis).
"""

from __future__ import annotations

import asyncio
import base64
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

import httpx

from config import settings
from models import HashScanResponse, Verdict

logger = logging.getLogger(__name__)

# ── VirusTotal API constants ───────────────────────────────────────────────────

VT_BASE_URL   = "https://www.virustotal.com/api/v3"
VT_GUI_URL    = "https://www.virustotal.com/gui/file"
VT_TIMEOUT    = 30.0   # seconds per HTTP request
HTTP_HEADERS  = {
    "Accept":    "application/json",
    "User-Agent": f"CyberShield/{settings.app_version} (+FYP)",
}


# ─────────────────────────────────────────────────────────────────────────────
# Sliding-Window Rate Limiter
# ─────────────────────────────────────────────────────────────────────────────

class SlidingWindowRateLimiter:
    """
    Asyncio-safe sliding-window rate limiter.

    Parameters
    ----------
    max_calls       : Maximum number of requests allowed per window.
    window_secs     : Duration of the rolling window in seconds (default 60).

    Usage
    -----
        async with rate_limiter:          # blocks until a slot is free
            response = await client.get(...)

    Or call `wait_for_slot()` directly and capture the wait duration:
        waited = await rate_limiter.wait_for_slot()
    """

    def __init__(self, max_calls: int = 4, window_secs: float = 60.0) -> None:
        if max_calls < 1:
            raise ValueError("max_calls must be ≥ 1")
        self.max_calls   = max_calls
        self.window_secs = window_secs
        self._slots: deque[float] = deque()  # monotonic timestamps of recent calls
        self._lock = asyncio.Lock()

    # ── Public interface ──────────────────────────────────────────────────────

    async def wait_for_slot(self) -> float:
        """
        Block until a rate-limit slot is available.

        Returns the total number of seconds spent waiting (0.0 if immediate).
        Records the current timestamp in the sliding window upon return.
        """
        total_waited = 0.0

        async with self._lock:
            while True:
                now = time.monotonic()

                # ① Evict timestamps that have left the 60-second window
                while self._slots and (now - self._slots[0]) >= self.window_secs:
                    self._slots.popleft()

                # ② Slot available — record and return
                if len(self._slots) < self.max_calls:
                    self._slots.append(now)
                    if total_waited > 0:
                        logger.info(
                            "[RateLimiter] Slot granted after %.2fs wait  "
                            "(window: %d/%d used)",
                            total_waited, len(self._slots), self.max_calls,
                        )
                    return total_waited

                # ③ Window is full — calculate minimum wait until oldest slot expires
                oldest     = self._slots[0]
                wait_secs  = (oldest + self.window_secs) - now + 0.05  # 50 ms safety buffer
                logger.warning(
                    "[RateLimiter] Window full (%d/%d).  Queuing — waiting %.2fs …",
                    len(self._slots), self.max_calls, wait_secs,
                )
                await asyncio.sleep(wait_secs)
                total_waited += wait_secs

    async def __aenter__(self) -> "SlidingWindowRateLimiter":
        await self.wait_for_slot()
        return self

    async def __aexit__(self, *_: object) -> None:
        pass  # slot expiry is time-based, not release-based

    @property
    def queue_depth(self) -> int:
        """Approximate number of callers currently waiting for a slot."""
        # Because asyncio.Lock is not re-entrant and we hold it during sleep,
        # each waiter is blocked on `_lock.acquire()`.  The Lock's internal
        # waiter count is not exposed publicly, so we return a conservative
        # estimate based on window saturation.
        now = time.monotonic()
        active = sum(1 for t in self._slots if (now - t) < self.window_secs)
        return max(0, active - self.max_calls)


# Module-level singleton (shared across all requests in the process)
rate_limiter = SlidingWindowRateLimiter(
    max_calls   = settings.vt_calls_per_minute,
    window_secs = 60.0,
)


# ─────────────────────────────────────────────────────────────────────────────
# Threat score calculation
# ─────────────────────────────────────────────────────────────────────────────

def _calculate_threat_score(
    malicious:  int,
    suspicious: int,
    harmless:   int,
    undetected: int,
) -> float:
    """
    Weighted threat score in the range [0.0, 100.0].

    Formula:  (malicious × 1.0  +  suspicious × 0.5)
              ─────────────────────────────────────── × 100
              (malicious + suspicious + harmless + undetected)

    Engines that time-out or don't support the file type are excluded
    from the denominator so they don't dilute the score.
    """
    total = malicious + suspicious + harmless + undetected
    if total == 0:
        return 0.0
    raw = (malicious * 1.0 + suspicious * 0.5) / total * 100.0
    return round(raw, 2)


def _derive_verdict(malicious: int, suspicious: int, threat_score: float) -> Verdict:
    """
    Map raw engine counts + score to a human-readable Verdict.

    Thresholds (tunable to your risk appetite):
      MALICIOUS  : any malicious engine OR score ≥ 30 %
      SUSPICIOUS : any suspicious engine OR score ≥  5 %
      CLEAN      : everything else
    """
    if malicious > 0 or threat_score >= 30.0:
        return Verdict.MALICIOUS
    if suspicious > 0 or threat_score >= 5.0:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


# ─────────────────────────────────────────────────────────────────────────────
# VirusTotal API call
# ─────────────────────────────────────────────────────────────────────────────

async def scan_hash(
    sha256_hash: str,
    package_name: Optional[str] = None,
) -> HashScanResponse:
    """
    Query VirusTotal v3 for the given SHA-256 hash.

    Flow
    ────
    1. Wait for a rate-limit slot (may block up to ~60 s if queue is full).
    2. Send GET /api/v3/files/{hash} with the API key header.
    3. Parse the response into a HashScanResponse with threat score + verdict.

    Error handling
    ──────────────
    • 404  → hash not found in VT database → verdict = UNKNOWN (not an error)
    • 401  → invalid API key               → raises VirusTotalAuthError
    • 429  → VT returned rate-limit error  → raises VirusTotalRateLimitError
              (shouldn't happen if our limiter works correctly)
    • 5xx  → VT server error               → raises VirusTotalServerError
    • httpx errors (timeout, DNS, …)       → raises VirusTotalNetworkError

    Parameters
    ----------
    sha256_hash  : 64-char lowercase hex string.
    package_name : Optional label for the result (not used for VT lookup).

    Returns
    -------
    HashScanResponse with populated threat metrics.
    """
    # ── Step 1: acquire a rate-limit slot (queues if window is full) ──────────
    waited_secs = await rate_limiter.wait_for_slot()

    url     = f"{VT_BASE_URL}/files/{sha256_hash}"
    headers = {**HTTP_HEADERS, "x-apikey": settings.vt_api_key}

    logger.info("Querying VirusTotal for hash %s…  (waited %.2fs in queue)",
                sha256_hash[:16] + "…", waited_secs)

    # ── Step 2: make the HTTP request ─────────────────────────────────────────
    try:
        async with httpx.AsyncClient(timeout=VT_TIMEOUT) as client:
            response = await client.get(url, headers=headers)

    except httpx.TimeoutException as exc:
        raise VirusTotalNetworkError(
            f"Request to VirusTotal timed out after {VT_TIMEOUT}s"
        ) from exc
    except httpx.RequestError as exc:
        raise VirusTotalNetworkError(
            f"Network error reaching VirusTotal: {exc}"
        ) from exc

    # ── Step 3: handle HTTP status codes ──────────────────────────────────────
    if response.status_code == 404:
        # Hash has never been submitted to / analysed by VirusTotal.
        logger.info("Hash %s not found in VirusTotal database.", sha256_hash[:16] + "…")
        return HashScanResponse(
            sha256_hash      = sha256_hash,
            package_name     = package_name,
            threat_score     = 0.0,
            verdict          = Verdict.UNKNOWN,
            malicious_count  = 0,
            suspicious_count = 0,
            harmless_count   = 0,
            undetected_count = 0,
            total_engines    = 0,
            scan_date        = None,
            vt_permalink     = f"{VT_GUI_URL}/{sha256_hash}",
            queued_wait_secs = waited_secs,
        )

    if response.status_code == 401:
        raise VirusTotalAuthError(
            "VirusTotal rejected the API key (HTTP 401). "
            "Check the VT_API_KEY value in your .env file."
        )

    if response.status_code == 429:
        raise VirusTotalRateLimitError(
            "VirusTotal returned HTTP 429 (rate limit exceeded). "
            "Consider reducing VT_CALLS_PER_MINUTE in .env."
        )

    if response.status_code >= 500:
        raise VirusTotalServerError(
            f"VirusTotal returned a server error (HTTP {response.status_code})."
        )

    response.raise_for_status()

    # ── Step 4: parse the response body ───────────────────────────────────────
    try:
        body       = response.json()
        attributes = body["data"]["attributes"]
        stats      = attributes.get("last_analysis_stats", {})
    except (KeyError, ValueError) as exc:
        raise VirusTotalParseError(
            f"Unexpected VirusTotal response structure: {exc}"
        ) from exc

    malicious  = int(stats.get("malicious",  0))
    suspicious = int(stats.get("suspicious", 0))
    harmless   = int(stats.get("harmless",   0))
    undetected = int(stats.get("undetected", 0))
    total      = malicious + suspicious + harmless + undetected

    score   = _calculate_threat_score(malicious, suspicious, harmless, undetected)
    verdict = _derive_verdict(malicious, suspicious, score)

    logger.info(
        "VT result for %s: verdict=%s  score=%.1f%%  "
        "(mal=%d  sus=%d  harm=%d  undet=%d  total=%d)",
        sha256_hash[:16] + "…",
        verdict.value, score,
        malicious, suspicious, harmless, undetected, total,
    )

    return HashScanResponse(
        sha256_hash      = sha256_hash,
        package_name     = package_name,
        threat_score     = score,
        verdict          = verdict,
        malicious_count  = malicious,
        suspicious_count = suspicious,
        harmless_count   = harmless,
        undetected_count = undetected,
        total_engines    = total,
        scan_date        = attributes.get("last_analysis_date"),
        vt_permalink     = f"{VT_GUI_URL}/{sha256_hash}",
        queued_wait_secs = waited_secs,
    )


# ─────────────────────────────────────────────────────────────────────────────
# VirusTotal URL scanning
# ─────────────────────────────────────────────────────────────────────────────

VT_URL_GUI = "https://www.virustotal.com/gui/url"


@dataclass
class UrlVtResult:
    """
    Structured result from a VirusTotal URL analysis.

    Fields
    ------
    malicious       : AV engines that flagged the URL as malicious.
    suspicious      : Engines flagging it as suspicious.
    harmless        : Engines that cleared it.
    undetected      : Engines with no verdict.
    total           : Sum of all engines.
    threat_score    : Weighted score [0, 100].
    verdict         : "PHISHING", "SUSPICIOUS", or "SAFE".
    confidence      : Model confidence [0, 1].
    vt_permalink    : Link to the VT report page.
    queued_wait_secs: Seconds spent in the rate-limit queue.
    analysis_note   : "Cached result" | "Fresh analysis".
    """
    malicious       : int
    suspicious      : int
    harmless        : int
    undetected      : int
    total           : int
    threat_score    : float
    verdict         : str
    confidence      : float
    vt_permalink    : str
    queued_wait_secs: float
    analysis_note   : str = "Cached result"


def _url_id(url: str) -> str:
    """VT URL identifier: URL-safe base64 of the URL string, no padding."""
    return base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()


def _compute_url_verdict(
    malicious: int, suspicious: int, harmless: int, undetected: int
) -> tuple:
    """Return (threat_score, verdict, confidence) from raw engine counts."""
    total = malicious + suspicious + harmless + undetected
    if total == 0:
        return 0.0, "SAFE", 0.5

    threat_score = round((malicious * 1.0 + suspicious * 0.5) / total * 100.0, 2)

    if malicious > 0 or threat_score >= 30.0:
        verdict    = "PHISHING"
        confidence = round(min(0.99, max(0.55, threat_score / 100.0)), 4)
    elif suspicious > 0 or threat_score >= 5.0:
        verdict    = "SUSPICIOUS"
        confidence = round(min(0.99, max(0.55, (threat_score + 50.0) / 100.0)), 4)
    else:
        verdict    = "SAFE"
        confidence = round(min(0.99, max(0.50, harmless / total)), 4)

    return threat_score, verdict, confidence


def _build_url_vt_result(
    stats: dict, url: str, url_id: str, waited: float, note: str
) -> "UrlVtResult":
    mal   = int(stats.get("malicious",  0))
    sus   = int(stats.get("suspicious", 0))
    harm  = int(stats.get("harmless",   0))
    undet = int(stats.get("undetected", 0))
    total = mal + sus + harm + undet

    score, verdict, conf = _compute_url_verdict(mal, sus, harm, undet)

    logger.info(
        "VT URL [%s]: verdict=%s  score=%.1f%%  "
        "mal=%d  sus=%d  harm=%d  undet=%d  total=%d  [%s]",
        url[:50], verdict, score, mal, sus, harm, undet, total, note,
    )

    return UrlVtResult(
        malicious        = mal,
        suspicious       = sus,
        harmless         = harm,
        undetected       = undet,
        total            = total,
        threat_score     = score,
        verdict          = verdict,
        confidence       = conf,
        vt_permalink     = f"{VT_URL_GUI}/{url_id}",
        queued_wait_secs = waited,
        analysis_note    = note,
    )


async def scan_url_vt(url: str) -> "UrlVtResult":
    """
    Scan a URL via the VirusTotal v3 API.

    Flow
    ────
    1. GET /urls/{id}  — instant cache hit if VT has seen this URL before.
    2. If 404: POST /urls to submit for analysis (1 API call), then poll
       GET /analyses/{id} once after 5 s.
    3. If still not completed → raise VirusTotalUrlNotReadyError so the
       caller can fall back to the ML model.

    Each HTTP call consumes one slot from the shared rate_limiter.
    Worst-case: 3 slots (GET cache + POST submit + GET analysis).
    """
    uid     = _url_id(url)
    headers = {**HTTP_HEADERS, "x-apikey": settings.vt_api_key}

    waited = await rate_limiter.wait_for_slot()

    try:
        async with httpx.AsyncClient(timeout=VT_TIMEOUT) as client:

            # ── Try cached result ────────────────────────────────────────────
            resp = await client.get(f"{VT_BASE_URL}/urls/{uid}", headers=headers)

            if resp.status_code == 200:
                attrs = resp.json()["data"]["attributes"]
                stats = attrs.get("last_analysis_stats", {})
                return _build_url_vt_result(stats, url, uid, waited, "Cached result")

            # ── URL not yet in VT — submit and poll once ─────────────────────
            if resp.status_code == 404:
                logger.info("VT URL not cached — submitting: %s…", url[:60])

                waited2 = await rate_limiter.wait_for_slot()
                submit  = await client.post(
                    f"{VT_BASE_URL}/urls",
                    headers = headers,
                    data    = {"url": url},
                )
                if submit.status_code not in (200, 201):
                    raise VirusTotalServerError(
                        f"VT URL submission failed (HTTP {submit.status_code})."
                    )

                analysis_id = submit.json()["data"]["id"]
                logger.info("VT URL submitted — analysis=%s.  Polling in 5 s …", analysis_id)

                await asyncio.sleep(5)

                waited3   = await rate_limiter.wait_for_slot()
                poll_resp = await client.get(
                    f"{VT_BASE_URL}/analyses/{analysis_id}",
                    headers = headers,
                )

                if poll_resp.status_code == 200:
                    adata  = poll_resp.json()["data"]["attributes"]
                    if adata.get("status") == "completed":
                        stats = adata.get("stats", {})
                        return _build_url_vt_result(
                            stats, url, uid,
                            waited + waited2 + waited3,
                            "Fresh analysis",
                        )
                    logger.info("VT analysis status='%s' — not ready.", adata.get("status"))

                raise VirusTotalUrlNotReadyError(
                    "URL submitted to VirusTotal — analysis not ready yet. "
                    "Please try again in ~60 seconds."
                )

            if resp.status_code == 401:
                raise VirusTotalAuthError("VT rejected the API key (HTTP 401).")
            if resp.status_code == 429:
                raise VirusTotalRateLimitError("VT rate limit exceeded (HTTP 429).")
            if resp.status_code >= 500:
                raise VirusTotalServerError(f"VT server error (HTTP {resp.status_code}).")
            raise VirusTotalServerError(f"Unexpected VT response (HTTP {resp.status_code}).")

    except httpx.TimeoutException as exc:
        raise VirusTotalNetworkError(f"VT URL scan timed out after {VT_TIMEOUT}s.") from exc
    except httpx.RequestError as exc:
        raise VirusTotalNetworkError(f"Network error reaching VT: {exc}") from exc


# ─────────────────────────────────────────────────────────────────────────────
# Custom exceptions
# ─────────────────────────────────────────────────────────────────────────────

class VirusTotalError(Exception):
    """Base class for all VirusTotal-related errors."""


class VirusTotalAuthError(VirusTotalError):
    """Raised when VT returns HTTP 401 — API key is missing or invalid."""


class VirusTotalRateLimitError(VirusTotalError):
    """Raised when VT returns HTTP 429 — rate limit exceeded on their side."""


class VirusTotalServerError(VirusTotalError):
    """Raised when VT returns a 5xx server error."""


class VirusTotalNetworkError(VirusTotalError):
    """Raised on timeout or DNS / connection failure."""


class VirusTotalParseError(VirusTotalError):
    """Raised when the VT response body has an unexpected structure."""


class VirusTotalUrlNotReadyError(VirusTotalError):
    """Raised when a URL was submitted to VT but the analysis is not complete yet."""
