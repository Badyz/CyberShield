package com.badruddin.fypcybershield.data.remote.dto

import com.google.gson.annotations.SerializedName

/**
 * Request body for POST /api/v1/scan/url.
 *
 * @param url The URL string to classify (extracted from message text or typed by user).
 */
data class UrlScanRequest(
    @SerializedName("url") val url: String
)

/**
 * Response body from POST /api/v1/scan/url.
 *
 * The backend tries VirusTotal first; if unavailable it falls back to the ML model.
 * All `vt*` fields are null when VirusTotal was not consulted.
 *
 * Mirrors the Python [UrlScanResponse] Pydantic model.
 */
data class UrlScanResponse(
    /** The original URL that was submitted. */
    @SerializedName("url")          val url: String,

    /** "PHISHING", "SUSPICIOUS", or "SAFE" */
    @SerializedName("prediction")   val prediction: String,

    /** Probability [0.0 – 1.0] that the URL belongs to the predicted class. */
    @SerializedName("confidence")   val confidence: Float,

    /**
     * Which scanner produced this result.
     *
     * Possible values:
     *  - "VirusTotal"              — VT engine counts are populated
     *  - "TrustedDomainWhitelist"  — Globally trusted domain, no scan needed
     *  - "ML:RandomForest"         — ML fallback (VT unavailable / not ready)
     *  - "ML:LogisticRegression"   — ML fallback
     *  - "ML:LinearSVC"            — ML fallback
     */
    @SerializedName("model_used")   val modelUsed: String,

    /** All 10 extracted lexical features as key → 0/1 or integer value. */
    @SerializedName("features")     val features: Map<String, Int>,

    /** Local heuristic risk score 0–100 (computed independently of the main scanner). */
    @SerializedName("heuristic_score") val heuristicScore: Int = 0,

    /** Triggered heuristic red flag descriptions. */
    @SerializedName("red_flags")    val redFlags: List<String> = emptyList(),

    // ── VirusTotal engine counts (null when VT was not used) ─────────────────

    /** AV engines that flagged the URL as malicious. */
    @SerializedName("vt_malicious")    val vtMalicious: Int? = null,

    /** AV engines that flagged the URL as suspicious. */
    @SerializedName("vt_suspicious")   val vtSuspicious: Int? = null,

    /** AV engines that cleared the URL as harmless. */
    @SerializedName("vt_harmless")     val vtHarmless: Int? = null,

    /** AV engines with no verdict. */
    @SerializedName("vt_undetected")   val vtUndetected: Int? = null,

    /** Total number of engines consulted. */
    @SerializedName("vt_total")        val vtTotal: Int? = null,

    /** Weighted threat score from VirusTotal [0.0 – 100.0]. */
    @SerializedName("vt_threat_score") val vtThreatScore: Float? = null,

    /** Direct link to the VirusTotal report for this URL. */
    @SerializedName("vt_permalink")    val vtPermalink: String? = null,

    /**
     * Human-readable note about the VT scan.
     *
     * Examples:
     *  - "Cached result"
     *  - "Fresh analysis"
     *  - "VT analysis submitted — try again in ~60 s"
     *  - "VT unavailable — ML fallback used"
     */
    @SerializedName("vt_note")         val vtNote: String? = null,
)
