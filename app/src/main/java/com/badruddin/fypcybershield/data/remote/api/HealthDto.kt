package com.badruddin.fypcybershield.data.remote.api

import com.google.gson.annotations.SerializedName

/**
 * Response body from GET /health.
 * Used to verify the backend is running and to read the current rate-limit config.
 */
data class HealthDto(
    @SerializedName("status")                           val status: String,
    @SerializedName("version")                          val version: String,
    @SerializedName("vt_rate_limit_calls_per_minute")   val vtRateLimitCallsPerMinute: Int,
    @SerializedName("queue_depth")                      val queueDepth: Int
)
