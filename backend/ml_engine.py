"""
ml_engine.py — Machine Learning phishing detection engine.

Implements Objective 2 of the FYP:
  "Compare and select the optimal Machine Learning algorithm for threat
   detection — Random Forest, Logistic Regression and Support Vector
   Machines — by training on a standardised dataset and comparing their
   performance metrics (accuracy, precision, processing speed)."

Candidate models
────────────────
  • Random Forest (RF)          — ensemble of decision trees, no feature
                                  scaling required, robust to outliers.
  • Logistic Regression (LR)    — linear classifier, fast inference,
                                  requires feature standardisation.
  • Support Vector Machine (SVM)— non-linear RBF kernel, typically best
                                  accuracy, requires feature standardisation,
                                  slower to train than RF/LR at large scale.

Evaluation protocol
────────────────────
  80 / 20 stratified train / test split.
  Metrics recorded per model:
    • Accuracy  = (TP + TN) / total
    • Precision = TP / (TP + FP)     (phishing class)
    • Recall    = TP / (TP + FN)     (phishing class)
    • F1 Score  = 2 × Precision × Recall / (Precision + Recall)
    • Training time  (ms)
    • Inference time (µs / sample)

Model selection
────────────────
  The model with the highest F1 score is selected as the active classifier.
  (F1 is preferred over raw accuracy because it balances precision and
  recall — both matter in security-critical phishing detection.)

Usage (from main.py)
─────────────────────
  from ml_engine import engine

  # At startup (runs in a thread-pool executor — non-blocking):
  await engine.train_async()

  # During a request:
  prediction, confidence = engine.predict(features_dict)

  # Status for the /api/v1/ml/status endpoint:
  status = engine.get_status()
"""

from __future__ import annotations

import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from dataset import FEATURE_COLUMNS, load_dataset

logger  = logging.getLogger(__name__)
_MODEL_PATH = Path(__file__).parent / "best_model.pkl"


# ─────────────────────────────────────────────────────────────────────────────
# Data classes
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ModelResult:
    """Performance metrics for one candidate model."""
    model_name:        str
    accuracy:          float
    precision:         float
    recall:            float
    f1_score:          float
    train_time_ms:     float
    inference_time_us: float


@dataclass
class EngineStatus:
    """Snapshot of the engine returned by the /api/v1/ml/status endpoint."""
    is_trained:    bool
    best_model:    str
    dataset_size:  int
    feature_count: int
    models:        List[ModelResult] = field(default_factory=list)


# ─────────────────────────────────────────────────────────────────────────────
# PhishingMLEngine
# ──────────────────────────────────────────────────────────────────────��──────

class PhishingMLEngine:
    """
    Trains Random Forest, Logistic Regression, and SVM on the phishing
    dataset, compares their metrics, and exposes the best model for
    real-time URL classification.
    """

    def __init__(self) -> None:
        self._trained       = False
        self._best_model    = None          # sklearn estimator (fitted)
        self._scaler        = None          # StandardScaler fitted on X_train
        self._best_name     = "None"
        self._results: List[ModelResult] = []
        self._dataset_size  = 0
        self._executor      = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ml-train")

    # ── Public API ────────────────────────────────────────────────────────────

    async def train_async(self) -> None:
        """
        Train all candidate models asynchronously (in a thread-pool executor
        so the FastAPI event loop is not blocked).
        """
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(self._executor, self._train)

    def predict(self, features: Dict[str, int]) -> Tuple[str, float]:
        """
        Classify a URL feature vector.

        Parameters
        ----------
        features : dict returned by main._extract_url_features()

        Returns
        -------
        (prediction, confidence)  where prediction is "PHISHING" | "SAFE"
        and confidence is a float in [0, 1].

        Falls back to a simple threshold rule when the engine is not
        trained yet (e.g. during the first few milliseconds of startup).
        """
        if not self._trained or self._best_model is None:
            return self._heuristic_fallback(features)

        vec = self._to_vector(features)

        # Scale if the best model requires it
        if self._scaler is not None:
            vec = self._scaler.transform(vec)

        proba = self._best_model.predict_proba(vec)[0]
        label = int(np.argmax(proba))   # 0=benign, 1=phishing

        return ("PHISHING" if label == 1 else "SAFE"), float(proba[label])

    def get_status(self) -> EngineStatus:
        return EngineStatus(
            is_trained    = self._trained,
            best_model    = self._best_name,
            dataset_size  = self._dataset_size,
            feature_count = len(FEATURE_COLUMNS),
            models        = list(self._results),
        )

    # ── Training pipeline ─────────────────────────────────────────────────────

    def _train(self) -> None:
        """
        Synchronous training (runs inside the thread-pool executor).

        Steps
        ─────
        1.  Load / generate the phishing URL dataset.
        2.  Stratified 80/20 train-test split.
        3.  Fit a StandardScaler on the training fold (used by LR and SVM).
        4.  Train and evaluate all three candidate models.
        5.  Select the model with the highest F1 score.
        6.  Persist the winner to best_model.pkl.
        """
        logger.info("ML engine: loading dataset …")
        X, y = load_dataset()
        self._dataset_size = len(y)

        X_train, X_test, y_train, y_test = train_test_split(
            X, y,
            test_size    = 0.20,
            random_state = 42,
            stratify     = y
        )

        # Scaler — fit once, reuse for LR and SVM
        scaler = StandardScaler()
        X_train_sc = scaler.fit_transform(X_train)
        X_test_sc  = scaler.transform(X_test)

        candidates = [
            ("Random Forest",        self._make_rf(),  X_train,    X_test,    False),
            ("Logistic Regression",  self._make_lr(),  X_train_sc, X_test_sc, True),
            ("Support Vector Machine", self._make_svm(), X_train_sc, X_test_sc, True),
        ]

        results: List[ModelResult] = []
        best_f1      = -1.0
        best_model   = None
        best_name    = ""
        needs_scaler = False

        for name, model, Xtr, Xte, scaled in candidates:
            logger.info("ML engine: training %s …", name)
            result, fitted = self._evaluate(name, model, Xtr, Xte, y_train, y_test)
            results.append(result)
            logger.info(
                "  %-28s  acc=%.3f  prec=%.3f  rec=%.3f  F1=%.3f  "
                "train=%.1f ms  infer=%.2f µs",
                name, result.accuracy, result.precision,
                result.recall, result.f1_score,
                result.train_time_ms, result.inference_time_us,
            )
            if result.f1_score > best_f1:
                best_f1      = result.f1_score
                best_model   = fitted
                best_name    = name
                needs_scaler = scaled

        # Save state (thread-safe: GIL protects simple attribute assignment)
        self._results    = results
        self._best_name  = best_name
        self._scaler     = scaler if needs_scaler else None
        self._best_model = best_model
        self._trained    = True

        logger.info(
            "ML engine: training complete  →  best model = %s  (F1 = %.3f)",
            best_name, best_f1
        )

        # Persist the best model so it can be reloaded without retraining
        try:
            joblib.dump(
                {"model": best_model, "scaler": self._scaler, "name": best_name},
                _MODEL_PATH
            )
            logger.info("ML engine: model persisted to %s", _MODEL_PATH)
        except Exception as exc:
            logger.warning("ML engine: could not persist model — %s", exc)

    # ── Model factories ───────────────────────────────────────────────────────

    @staticmethod
    def _make_rf():
        """
        Random Forest — 100 estimators with balanced class weights.
        No feature scaling required.
        """
        return RandomForestClassifier(
            n_estimators  = 100,
            max_depth     = None,
            class_weight  = "balanced",
            random_state  = 42,
            n_jobs        = -1,
        )

    @staticmethod
    def _make_lr():
        """
        Logistic Regression — L2 regularisation, liblinear solver.
        Requires feature standardisation.
        """
        return LogisticRegression(
            C             = 1.0,
            max_iter      = 1_000,
            solver        = "liblinear",
            class_weight  = "balanced",
            random_state  = 42,
        )

    @staticmethod
    def _make_svm():
        """
        Support Vector Machine — LinearSVC wrapped in CalibratedClassifierCV
        to produce probability estimates via isotonic regression.
        Requires feature standardisation.

        LinearSVC is used instead of SVC(kernel='rbf') for speed;
        at large scale, the linear kernel is typically competitive with RBF
        on high-dimensional URL feature spaces.
        """
        base = LinearSVC(
            C            = 1.0,
            max_iter     = 2_000,
            class_weight = "balanced",
            random_state = 42,
        )
        return CalibratedClassifierCV(base, cv=5, method="isotonic")

    # ── Evaluation helper ─────────────────────────────────────────────────────

    @staticmethod
    def _evaluate(
        name: str,
        model,
        X_train: np.ndarray,
        X_test:  np.ndarray,
        y_train: np.ndarray,
        y_test:  np.ndarray,
    ) -> Tuple[ModelResult, object]:
        """Train, time, and score one model.  Returns (ModelResult, fitted_model)."""

        # ── Training time ─────────────────────────────────────────────────
        t0 = time.perf_counter()
        model.fit(X_train, y_train)
        train_ms = (time.perf_counter() - t0) * 1_000

        # ── Inference time (average per sample) ───────────────────────────
        t0     = time.perf_counter()
        y_pred = model.predict(X_test)
        infer_us = (time.perf_counter() - t0) / max(len(X_test), 1) * 1_000_000

        # ── Classification metrics ─────────────────────���──────────────────
        acc  = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec  = recall_score(y_test, y_pred, zero_division=0)
        f1   = f1_score(y_test, y_pred, zero_division=0)

        return ModelResult(
            model_name        = name,
            accuracy          = round(acc,  4),
            precision         = round(prec, 4),
            recall            = round(rec,  4),
            f1_score          = round(f1,   4),
            train_time_ms     = round(train_ms,  2),
            inference_time_us = round(infer_us,  2),
        ), model

    # ── Feature vector helper ─────────────────────────────────────────────────

    @staticmethod
    def _to_vector(features: Dict[str, int]) -> np.ndarray:
        """Convert a feature dict to a (1, n_features) float32 array."""
        return np.array(
            [[features.get(col, 0) for col in FEATURE_COLUMNS]],
            dtype=np.float32,
        )

    # ── Heuristic fallback ────────────────────────────────────────────────────

    @staticmethod
    def _heuristic_fallback(features: Dict[str, int]) -> Tuple[str, float]:
        """
        Simple weighted threshold used before the model finishes training.
        Mirrors the legacy scoring logic from main._score_url().
        """
        risk = 0
        if features.get("has_ip_in_domain"):      risk += 40
        if features.get("has_at_symbol"):          risk += 30
        if features.get("is_url_shortener"):       risk += 30
        if not features.get("is_https"):           risk += 20
        if features.get("has_double_slash"):       risk += 15
        if features.get("has_suspicious_path"):    risk += 15
        sub = features.get("subdomain_count", 0)
        if sub >= 3:   risk += 20
        elif sub == 2: risk += 10
        if features.get("has_hyphen_in_domain"):   risk += 10
        url_len = features.get("url_length", 0)
        if url_len > 100: risk += 10
        elif url_len > 75: risk += 5
        risk = min(risk, 100)
        return (
            ("PHISHING", round(min(risk / 100.0, 0.99), 2))
            if risk >= 50
            else ("SAFE", round(min((100 - risk) / 100.0, 0.99), 2))
        )


# ── Module-level singleton ────────────────────────────────────────────────────

engine = PhishingMLEngine()
