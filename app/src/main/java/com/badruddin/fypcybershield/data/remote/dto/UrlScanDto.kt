package com.badruddin.fypcybershield.data.remote.dto

import com.google.gson.annotations.SerializedName

data class UrlScanRequest(
    val url: String
)

data class UrlScanResponse(
    @SerializedName("url") val url: String,
    @SerializedName("features_extracted") val featuresExtracted: Map<String, Int>,
    @SerializedName("ml_prediction") val mlPrediction: String,
    @SerializedName("confidence_score") val confidenceScore: Double
)