package com.badruddin.fypcybershield.data.remote.api

import com.badruddin.fypcybershield.data.remote.dto.AnalyseRequestDto
import com.badruddin.fypcybershield.data.remote.dto.HashScanRequest
import com.badruddin.fypcybershield.data.remote.dto.HashScanResponse
import com.badruddin.fypcybershield.data.remote.dto.ThreatDto
import com.badruddin.fypcybershield.data.remote.dto.MlStatusDto
import com.badruddin.fypcybershield.data.remote.dto.UrlScanRequest
import com.badruddin.fypcybershield.data.remote.dto.UrlScanResponse
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST

/**
 * Retrofit interface — describes every endpoint exposed by the Python FastAPI backend.
 *
 * Base URL (configured in [AppModule]): http://10.0.2.2:8000/
 * (10.0.2.2 is the Android Emulator's special loopback alias for the host machine's localhost.)
 *
 * ┌─────────────────────────────────────────────────────────────────────────┐
 * │  Method  │ Path          │ Description                                  │
 * │──────────│───────────────│──────────────────────────────────────────────│
 * │ GET      │ /health       │ Liveness check + rate-limit status           │
 * │ GET      │ /threats      │ List of past detections (DB-backed)          │
 * │ POST     │ /scan/hash    │ VirusTotal hash scan  ← primary endpoint     │
 * │ POST     │ /analyse      │ Legacy wrapper (accepts hash or package name)│
 * └─────────────────────────────────────────────────────────────────────────┘
 */
interface CyberShieldApiService {

    // ── GET /health ────────────────────────────────────────────────────────────

    /**
     * Ping the backend before performing a scan.
     * Returns HTTP 200 when the server is healthy.
     */
    @GET("health")
    suspend fun checkHealth(): HealthDto

    // ── GET /threats ───────────────────────────────────────────────────────────

    /** Retrieve all previously detected threats stored on the backend. */
    @GET("threats")
    suspend fun getThreats(): List<ThreatDto>

    // ── POST /scan/hash ────────────────────────────────────────────────────────

    /**
     * Primary scan endpoint — submits an APK's SHA-256 hash to VirusTotal.
     *
     * The backend enforces a sliding-window rate limit (4 req / 60 s on the
     * free tier). If the window is full, the request queues server-side and
     * resolves once a slot opens — use a generous OkHttp timeout (≥ 90 s)
     * to accommodate up to 60 s of queue wait.
     *
     * [HashScanResponse.queuedWaitSecs] reports how long the request waited.
     *
     * Example
     * -------
     * ```kotlin
     * val result = apiService.scanHash(
     *     HashScanRequest(sha256Hash = computeSha256(apkFile), packageName = "com.example")
     * )
     * Log.d("CyberShield", "Verdict: ${result.verdict}  Score: ${result.threatScore}%")
     * ```
     */
    @POST("scan/hash")
    suspend fun scanHash(@Body request: HashScanRequest): HashScanResponse

    // ── POST /analyse ─────────────────────────────────────────────────────────

    /**
     * Legacy endpoint — backward-compatible with the original Android client.
     * Accepts a free-form target (hash, package name, or URL).
     *
     * Prefer [scanHash] for new code — it returns richer threat metrics.
     */
    @POST("analyse")
    suspend fun analyseTarget(@Body request: AnalyseRequestDto): ThreatDto

    // ── POST /api/v1/scan/url ─────────────────────────────────────────────────

    /**
     * ML-based phishing URL classifier.
     * Extracts 10 lexical features and runs them through the trained
     * Random Forest / Logistic Regression / SVM ensemble on the backend.
     *
     * Called by [CyberShieldAccessibilityService] when a URL is detected
     * in a supported messaging app.
     */
    @POST("api/v1/scan/url")
    suspend fun scanUrl(@Body request: UrlScanRequest): UrlScanResponse

    // ── GET /api/v1/ml/status ──────────────────────────��──────────────────────

    /** Retrieve ML model comparison metrics (accuracy, precision, F1, train time). */
    @GET("api/v1/ml/status")
    suspend fun getMlStatus(): MlStatusDto
}
