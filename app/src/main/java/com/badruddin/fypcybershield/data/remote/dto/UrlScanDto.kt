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
 * Mirrors the Python [UrlScanResponse] Pydantic model.
 */
data class UrlScanResponse(
    /** The original URL that was submitted. */
    @SerializedName("url")          val url: String,

    /** "PHISHING" or "SAFE" */
    @SerializedName("prediction")   val prediction: String,

    /** Probability [0.0 – 1.0] that the URL belongs to the predicted class. */
    @SerializedName("confidence")   val confidence: Float,

    /** Which ML model produced this result (e.g. "Random Forest"). */
    @SerializedName("model_used")   val modelUsed: String,

    /** All 10 extracted lexical features as key → 0/1 or integer value. */
    @SerializedName("features")     val features: Map<String, Int>,

    /** Local heuristic risk score 0–100 (computed independently of the ML model). */
    @SerializedName("heuristic_score") val heuristicScore: Int = 0,

    /** Triggered heuristic red flag descriptions. */
    @SerializedName("red_flags")    val redFlags: List<String> = emptyList()
)
