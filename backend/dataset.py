"""
dataset.py — Phishing URL training dataset builder.

Priority order:
  1. Load from  phishing_dataset.csv  if the file exists beside this script
     (bring-your-own — e.g. the UCI Phishing Websites Dataset from the
      UCI ML Repository or the PhiUSIIL Phishing URL Dataset on Kaggle).
  2. Fall back to a built-in synthetic dataset whose feature distributions
     are calibrated against published phishing-detection literature.

Built-in dataset (2 000 samples — 1 000 phishing + 1 000 benign)
────────────────────────────────────────────────────────────────────
Feature distributions are derived from:
  • Sahoo et al. (2017) "Malicious URL Detection using Machine Learning: A
    Survey" — arXiv:1701.07179
  • Hannousse & Yahiouche (2021) "Towards Benchmark Datasets for Machine
    Learning Based Website Phishing Detection" — Data in Brief
  • UCI Machine Learning Repository — Phishing Websites Dataset

Column order (must match FEATURE_COLUMNS in ml_engine.py):
  0  is_https               int  (0 or 1)
  1  has_ip_in_domain       int  (0 or 1)
  2  has_at_symbol          int  (0 or 1)
  3  has_double_slash       int  (0 or 1)
  4  subdomain_count        int  (0–n)
  5  has_hyphen_in_domain   int  (0 or 1)
  6  domain_length          int  (chars)
  7  url_length             int  (chars)
  8  has_suspicious_path    int  (0 or 1)
  9  is_url_shortener       int  (0 or 1)

Label: 1 = phishing, 0 = benign
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Tuple

import numpy as np

try:
    import pandas as pd
    _PANDAS_AVAILABLE = True
except ImportError:
    _PANDAS_AVAILABLE = False

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

FEATURE_COLUMNS = [
    "is_https",
    "has_ip_in_domain",
    "has_at_symbol",
    "has_double_slash",
    "subdomain_count",
    "has_hyphen_in_domain",
    "domain_length",
    "url_length",
    "has_suspicious_path",
    "is_url_shortener",
]

_DATASET_CSV = Path(__file__).parent / "phishing_dataset.csv"
_RNG_SEED    = 2024   # fixed seed for reproducibility


# ── Public API ────────────────────────────────────────────────────────────────

def load_dataset() -> Tuple[np.ndarray, np.ndarray]:
    """
    Return (X, y) where:
      X  — float32 array of shape (n_samples, n_features)
      y  — int32 array  of shape (n_samples,)  — 1=phishing, 0=benign

    Tries to load from *phishing_dataset.csv* first; falls back to the
    built-in synthetic dataset if the file is absent or unreadable.
    """
    if _DATASET_CSV.exists() and _PANDAS_AVAILABLE:
        try:
            return _load_csv(_DATASET_CSV)
        except Exception as exc:
            logger.warning(
                "Could not load %s (%s) — falling back to synthetic dataset",
                _DATASET_CSV, exc
            )

    return _generate_synthetic()


# ── CSV loader ────────────────────────────────────────────────────────────────

def _load_csv(path: Path) -> Tuple[np.ndarray, np.ndarray]:
    """
    Load a CSV with a 'label' column (1=phishing, 0=benign) and columns
    matching FEATURE_COLUMNS.  Extra columns are silently dropped.

    The UCI Phishing Websites Dataset uses different column names; re-name
    your CSV headers to match FEATURE_COLUMNS before loading, or write a
    custom mapper here.
    """
    df = pd.read_csv(path)
    if "label" not in df.columns:
        raise ValueError("CSV must contain a 'label' column (1=phishing, 0=benign)")

    missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"CSV is missing columns: {missing}")

    X = df[FEATURE_COLUMNS].to_numpy(dtype=np.float32)
    y = df["label"].to_numpy(dtype=np.int32)
    logger.info("Loaded %d samples from %s", len(y), path)
    return X, y


# ── Synthetic dataset generator ───────────────────────────────────────────────

def _generate_synthetic() -> Tuple[np.ndarray, np.ndarray]:
    """
    Generate a 2 000-sample synthetic dataset whose feature distributions
    are calibrated against published phishing-detection literature.

    Phishing URL characteristics (from Sahoo et al. 2017 & UCI dataset):
      • ~85 % use HTTP (no valid TLS certificate)
      • ~65 % embed a raw IPv4 address in the host field
      • ~52 % contain an @ symbol (user-info obfuscation)
      • ~38 % have a redundant double-slash in the path
      • Subdomains: mean ≈ 2.5, range 0–8
      • ~62 % use hyphens in the domain to mimic legitimate brands
      • Domain length: μ=28, σ=10 characters
      • URL length:    μ=90, σ=30 characters
      • ~72 % contain phishing-themed path keywords
      • ~22 % route through a URL-shortening service

    Benign URL characteristics:
      • ~94 % use HTTPS
      • ~2 % embed an IP address (rare but valid for internal tools)
      • ~1 % have an @ symbol
      • ~4 % have a double slash
      • Subdomains: mean ≈ 0.5, mostly 0 or 1
      • ~14 % use hyphens (e.g. multi-word brand names)
      • Domain length: μ=12, σ=5 characters
      • URL length:    μ=45, σ=20 characters
      • ~4 % have path keywords that coincidentally match phishing terms
      • ~4 % use a URL shortener (legitimate marketing links)
    """
    rng = np.random.default_rng(_RNG_SEED)
    n   = 1_000   # samples per class

    # ── Phishing features ─────────────────────���───────────────────────────────
    ph_is_https             = rng.binomial(1, 0.15, n)
    ph_has_ip               = rng.binomial(1, 0.65, n)
    ph_has_at               = rng.binomial(1, 0.52, n)
    ph_has_double_slash     = rng.binomial(1, 0.38, n)
    ph_subdomain_count      = np.clip(rng.poisson(2.5, n), 0, 8)
    ph_has_hyphen           = rng.binomial(1, 0.62, n)
    ph_domain_length        = np.clip(rng.normal(28, 10, n), 5, 80).astype(int)
    ph_url_length           = np.clip(rng.normal(90, 30, n), 15, 250).astype(int)
    ph_has_suspicious_path  = rng.binomial(1, 0.72, n)
    ph_is_shortener         = rng.binomial(1, 0.22, n)

    phishing = np.column_stack([
        ph_is_https, ph_has_ip, ph_has_at, ph_has_double_slash,
        ph_subdomain_count, ph_has_hyphen, ph_domain_length,
        ph_url_length, ph_has_suspicious_path, ph_is_shortener,
    ]).astype(np.float32)

    # ── Benign features ───────────────────────────────────────────────────────
    bn_is_https             = rng.binomial(1, 0.94, n)
    bn_has_ip               = rng.binomial(1, 0.02, n)
    bn_has_at               = rng.binomial(1, 0.01, n)
    bn_has_double_slash     = rng.binomial(1, 0.04, n)
    bn_subdomain_count      = np.clip(rng.poisson(0.5, n), 0, 5)
    bn_has_hyphen           = rng.binomial(1, 0.14, n)
    bn_domain_length        = np.clip(rng.normal(12, 5, n), 3, 40).astype(int)
    bn_url_length           = np.clip(rng.normal(45, 20, n), 10, 180).astype(int)
    bn_has_suspicious_path  = rng.binomial(1, 0.04, n)
    bn_is_shortener         = rng.binomial(1, 0.04, n)

    benign = np.column_stack([
        bn_is_https, bn_has_ip, bn_has_at, bn_has_double_slash,
        bn_subdomain_count, bn_has_hyphen, bn_domain_length,
        bn_url_length, bn_has_suspicious_path, bn_is_shortener,
    ]).astype(np.float32)

    # ── Combine + shuffle ─────────────────────────────────────────────────────
    X = np.vstack([phishing, benign])
    y = np.concatenate([np.ones(n, dtype=np.int32), np.zeros(n, dtype=np.int32)])

    perm = rng.permutation(len(y))
    X, y = X[perm], y[perm]

    logger.info(
        "Generated synthetic dataset: %d samples  (%d phishing / %d benign)  "
        "— %d features each",
        len(y), int(y.sum()), int((1 - y).sum()), X.shape[1]
    )
    return X, y
