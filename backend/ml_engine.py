"""
ml_engine.py — Machine Learning phishing detection engine.

Implements Objective 2 of the FYP:
  "Investigate and compare three ML algorithms — Random Forest,
   Logistic Regression, and SVM — using accuracy, precision, and
   processing speed as evaluation metrics."

Three classifiers are trained on startup and their metrics recorded.
The best model by F1 score is selected and used for all /api/v1/scan/url
predictions.  Results are persisted to best_model.pkl so that a hot
server restart skips re-training.

Usage
─────
    from ml_engine import engine

    # Non-blocking background training (call once at startup):
    await engine.train_async()

    # Synchronous prediction (after training completes):
    features = [1, 0, 0, 0, 2, 1, 15, 60, 1, 0]
    label, confidence = engine.predict(features)
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

_MODEL_PATH = Path(__file__).parent / "best_model.pkl"

# ─────────────────────────────────────────────────────────────────────────────
# Data classes
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ModelMetrics:
    name:          str
    accuracy:      float
    precision:     float
    recall:        float
    f1_score:      float
    train_time_ms: int
    infer_us:      int     # average single-sample inference time in microseconds


@dataclass
class MLEngineState:
    trained:    bool             = False
    best_model: str              = "none"
    models:     List[ModelMetrics] = field(default_factory=list)


# ─────────────────────────────────────────────────────────────────────────────
# Engine
# ─────────────────────────────────────────────────────────────────────────────

class PhishingMLEngine:
    """
    Trains and exposes three scikit-learn classifiers for phishing URL detection.
    Thread-safe after training; prediction is read-only.
    """

    def __init__(self) -> None:
        self._state       = MLEngineState()
        self._best_clf    = None   # fitted sklearn estimator
        self._training    = False

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def trained(self) -> bool:
        return self._state.trained

    @property
    def best_model_name(self) -> str:
        return self._state.best_model

    @property
    def model_metrics(self) -> List[ModelMetrics]:
        return self._state.models

    # ── Public API ─────────────────────────────────────────────────────────────

    async def train_async(self) -> None:
        """
        Run model training in a thread-pool executor so the FastAPI event loop
        is never blocked (scikit-learn is CPU-bound).
        """
        if self._training or self._state.trained:
            return
        self._training = True
        loop = asyncio.get_event_loop()
        try:
            await loop.run_in_executor(None, self._train_blocking)
        except Exception as exc:
            logger.error("ML training failed: %s", exc, exc_info=True)
        finally:
            self._training = False

    def predict(self, features: List[float]) -> Tuple[str, float]:
        """
        Classify a URL feature vector.

        Parameters
        ----------
        features : list of 10 floats in the order defined by dataset.feature_names()

        Returns
        -------
        (label, confidence)
            label      : "PHISHING" or "SAFE"
            confidence : float in [0, 1]
        """
        if not self._state.trained or self._best_clf is None:
            # Models not ready yet — fall back to a conservative default
            return "SAFE", 0.5

        import numpy as np
        X = np.array(features, dtype=float).reshape(1, -1)

        try:
            proba = self._best_clf.predict_proba(X)[0]
            phishing_prob = float(proba[1])
            label = "PHISHING" if phishing_prob >= 0.5 else "SAFE"
            confidence = phishing_prob if label == "PHISHING" else 1.0 - phishing_prob
            return label, round(confidence, 4)
        except Exception as exc:
            logger.warning("Prediction error: %s", exc)
            return "SAFE", 0.5

    # ── Private training logic ─────────────────────────────────────────────────

    def _train_blocking(self) -> None:
        """
        Blocking training — runs in a thread-pool so it does not block the
        async event loop.
        """
        try:
            from sklearn.calibration import CalibratedClassifierCV
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.linear_model import LogisticRegression
            from sklearn.metrics import (
                accuracy_score, f1_score, precision_score, recall_score,
            )
            from sklearn.model_selection import train_test_split
            from sklearn.svm import LinearSVC
            import numpy as np
            import joblib
        except ImportError as exc:
            logger.error(
                "scikit-learn / joblib not installed.  Run: pip install scikit-learn joblib numpy\n%s", exc
            )
            return

        from dataset import load_dataset

        logger.info("ML: loading dataset …")
        X, y = load_dataset()

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        logger.info(
            "ML: train=%d  test=%d  phishing_ratio=%.1f%%",
            len(y_train), len(y_test),
            100.0 * y_train.mean()
        )

        candidates = [
            ("RandomForest",        RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)),
            ("LogisticRegression",  LogisticRegression(max_iter=1000, random_state=42)),
            ("LinearSVC",           CalibratedClassifierCV(LinearSVC(max_iter=2000, random_state=42))),
        ]

        metrics_list: List[ModelMetrics] = []
        best_f1   = -1.0
        best_name = ""
        best_clf  = None

        for name, clf in candidates:
            t0 = time.perf_counter()
            clf.fit(X_train, y_train)
            train_ms = int((time.perf_counter() - t0) * 1000)

            # Measure single-sample inference time (average over 100 runs)
            sample = X_test[:1]
            t1 = time.perf_counter()
            for _ in range(100):
                clf.predict_proba(sample)
            infer_us = int((time.perf_counter() - t1) * 10_000)   # total / 100 → µs

            y_pred = clf.predict(X_test)
            acc   = float(accuracy_score(y_test, y_pred))
            prec  = float(precision_score(y_test, y_pred, zero_division=0))
            rec   = float(recall_score(y_test, y_pred, zero_division=0))
            f1    = float(f1_score(y_test, y_pred, zero_division=0))

            m = ModelMetrics(
                name          = name,
                accuracy      = round(acc, 4),
                precision     = round(prec, 4),
                recall        = round(rec, 4),
                f1_score      = round(f1, 4),
                train_time_ms = train_ms,
                infer_us      = infer_us,
            )
            metrics_list.append(m)

            logger.info(
                "ML  %-22s  acc=%.3f  prec=%.3f  rec=%.3f  f1=%.3f  "
                "train=%dms  infer=%dµs",
                name, acc, prec, rec, f1, train_ms, infer_us
            )

            if f1 > best_f1:
                best_f1   = f1
                best_name = name
                best_clf  = clf

        logger.info("ML best model: %s  (f1=%.3f)", best_name, best_f1)

        # Persist the best model to disk for fast hot-restarts
        try:
            joblib.dump(best_clf, _MODEL_PATH)
            logger.info("ML best model saved to %s", _MODEL_PATH)
        except Exception as exc:
            logger.warning("Could not save model: %s", exc)

        self._best_clf        = best_clf
        self._state.trained   = True
        self._state.best_model = best_name
        self._state.models    = metrics_list


# ─────────────────────────────────────────────────────────────────────────────
# Module-level singleton — imported by main.py as:
#   from ml_engine import engine as ml_engine
# ─────────────────────────────────────────────────────────────────────────────

engine = PhishingMLEngine()
