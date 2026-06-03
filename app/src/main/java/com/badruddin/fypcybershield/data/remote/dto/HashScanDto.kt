package com.badruddin.fypcybershield.data.remote.dto

import com.badruddin.fypcybershield.domain.model.ScanLog
import com.badruddin.fypcybershield.domain.model.ScanResult
import com.google.gson.annotations.SerializedName

/**
 * Request body for POST /scan/hash.
 *
 * @param sha256Hash  64-character hex SHA-256 digest of the APK file.
 * @param packageName Optional Android package name — sent for labelling only.
 */
data class HashScanRequest(
    @SerializedName("sha256_hash")  val sha256Hash: String,
    @SerializedName("package_name") val packageName: String? = null,
    /** Declared permissions extracted from the APK manifest — used for heuristic analysis. */
    @SerializedName("permissions")  val permissions: List<String> = emptyList()
)

/**
 * Response body from POST /scan/hash.
 *
 * Mirrors the Python `HashScanResponse` Pydantic model exactly.
 * Field names use snake_case [SerializedName] to match the JSON keys.
 */
data class HashScanResponse(
    @SerializedName("sha256_hash")      val sha256Hash: String,
    @SerializedName("package_name")     val packageName: String?,

    // ── Core threat metrics ────────────────────────────────────────────────
    /** Weighted threat percentage in the range 0.0 – 100.0. */
    @SerializedName("threat_score")     val threatScore: Float,

    /**
     * Human-readable verdict from the backend.
     * One of: "CLEAN" | "SUSPICIOUS" | "MALICIOUS" | "UNKNOWN" | "ERROR"
     */
    @SerializedName("verdict")          val verdict: String,

    // ── Raw VirusTotal engine counts ──────────────────────────────────────
    @SerializedName("malicious_count")  val maliciousCount: Int,
    @SerializedName("suspicious_count") val suspiciousCount: Int,
    @SerializedName("harmless_count")   val harmlessCount: Int,
    @SerializedName("undetected_count") val undetectedCount: Int,
    @SerializedName("total_engines")    val totalEngines: Int,

    // ── Metadata ──────────────────────────────────────────────────────────
    /** Unix timestamp of the last VirusTotal analysis, or null if unknown. */
    @SerializedName("scan_date")        val scanDate: Long?,

    /** Deep-link to the full VirusTotal report page. */
    @SerializedName("vt_permalink")     val vtPermalink: String,

    /** How many seconds the request spent waiting in the rate-limit queue. */
    @SerializedName("queued_wait_secs") val queuedWaitSecs: Float = 0f
)

// ── Mapper: HashScanResponse → ScanLog domain model ──────────────────────────

/**
 * Convert a network response into the domain [ScanLog] model that gets
 * persisted via [ScanLogDao].
 */
fun HashScanResponse.toScanLog(): ScanLog = ScanLog(
    timestamp    = scanDate?.times(1_000L) ?: System.currentTimeMillis(),
    packageName  = packageName ?: sha256Hash,
    threatResult = when (verdict.uppercase()) {
        "CLEAN"      -> ScanResult.CLEAN
        "SUSPICIOUS" -> ScanResult.SUSPICIOUS
        "MALICIOUS"  -> ScanResult.MALICIOUS
        else         -> ScanResult.ERROR
    }
)
