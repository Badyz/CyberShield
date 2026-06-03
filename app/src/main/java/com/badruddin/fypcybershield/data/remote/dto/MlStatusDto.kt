package com.badruddin.fypcybershield.data.remote.dto

import com.google.gson.annotations.SerializedName

/**
 * Response from GET /api/v1/ml/status.
 *
 * Contains comparison metrics for all three trained ML models
 * (Random Forest, Logistic Regression, Linear SVC) and identifies
 * which model was selected as the production model.
 *
 * Fulfils Objective 2: compare RF vs LR vs SVM on accuracy, precision, and speed.
 */
data class MlStatusDto(
    /** True if the models have been trained and are ready for inference. */
    @SerializedName("trained")       val trained: Boolean,

    /** Name of the best-performing model selected for production inference. */
    @SerializedName("best_model")    val bestModel: String,

    /** Detailed per-model metrics. */
    @SerializedName("models")        val models: List<ModelMetricsDto>
)

data class ModelMetricsDto(
    /** Algorithm name, e.g. "RandomForest", "LogisticRegression", "LinearSVC". */
    @SerializedName("name")          val name: String,

    /** Classification accuracy on the hold-out test set [0.0 – 1.0]. */
    @SerializedName("accuracy")      val accuracy: Float,

    /** Weighted precision [0.0 – 1.0]. */
    @SerializedName("precision")     val precision: Float,

    /** Weighted recall [0.0 – 1.0]. */
    @SerializedName("recall")        val recall: Float,

    /** Weighted F1 score [0.0 – 1.0]. */
    @SerializedName("f1_score")      val f1Score: Float,

    /** Training time in milliseconds. */
    @SerializedName("train_time_ms") val trainTimeMs: Long,

    /** Average single-sample inference time in microseconds. */
    @SerializedName("infer_us")      val inferUs: Long
)
