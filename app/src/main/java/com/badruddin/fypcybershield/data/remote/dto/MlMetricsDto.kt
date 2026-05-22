package com.badruddin.fypcybershield.data.remote.dto

import com.google.gson.annotations.SerializedName

/**
 * Performance metrics for one ML candidate model.
 * Mirrors [ModelMetrics] in the Python backend's models.py.
 */
data class ModelMetricsDto(
    @SerializedName("model_name")         val modelName:       String,
    @SerializedName("accuracy")           val accuracy:        Double,
    @SerializedName("precision")          val precision:       Double,
    @SerializedName("recall")             val recall:          Double,
    @SerializedName("f1_score")           val f1Score:         Double,
    @SerializedName("train_time_ms")      val trainTimeMs:     Double,
    @SerializedName("inference_time_us")  val inferenceTimeUs: Double
)

/**
 * Full ML engine status response from GET /api/v1/ml/status.
 * Mirrors [MlStatusResponse] in the Python backend's models.py.
 */
data class MlStatusDto(
    @SerializedName("is_trained")    val isTrained:    Boolean,
    @SerializedName("best_model")    val bestModel:    String,
    @SerializedName("dataset_size")  val datasetSize:  Int,
    @SerializedName("feature_count") val featureCount: Int,
    @SerializedName("models")        val models:       List<ModelMetricsDto>
)
