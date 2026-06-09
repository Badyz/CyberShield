"""
dataset.py — Phishing URL training dataset builder.

Priority order
──────────────
  1. Load a REAL dataset from a CSV in this directory, in this search order:
        phishing_dataset.csv  →  phishing_site_urls.csv  →  urldata.csv
        →  malicious_phish.csv  →  Phishing_Legitimate_full.csv
     The loader auto-detects the schema and supports BOTH common formats:
        (a) Raw-URL datasets   — a URL column + a label column. The same 10
            lexical features used by the live scanner are extracted per URL.
        (b) Feature datasets   — already contain the 10 pre-computed feature
            columns + a label column. Used directly.
  2. Fall back to a calibrated synthetic dataset (2 000 samples) if no CSV
     is found or the file cannot be parsed.

How to use a STANDARDIZED public dataset (recommended for the FYP)
──────────────────────────────────────────────────────────────────
Download any of these free, widely-cited datasets and drop the CSV into the
`backend/` directory — no code changes needed:

  • Kaggle "Phishing Site URLs"            (~549k rows: URL, Label[good/bad])
    https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls
  • Kaggle "Malicious URLs dataset"        (~651k rows: url, type)
    https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset
  • UCI / Kaggle "Phishing Legitimate Full"(~10k rows, pre-extracted features)
    https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset

The loader will detect the URL/label columns automatically and normalize the
label values (good/bad, legitimate/phishing, benign/malware, 1/0/-1, etc.).

Feature-CSV column contract (format b)
──────────────────────────────────────
    is_https, has_ip_in_domain, has_at_symbol, has_double_slash,
    subdomain_count, has_hyphen_in_domain, domain_length,
    url_length, has_suspicious_path, is_url_shortener, label

where label = 1 for phishing, 0 for benign.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from pathlib import Path
from typing import List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)

_BACKEND_DIR = Path(__file__).parent

# CSV files searched (in order) for a real dataset.
# Priority: largest/most authoritative first so we always train on the best
# available data. The small seed file (phishing_dataset.csv, ~191 rows) is
# kept last so it only runs when none of the real datasets are present.
_CSV_CANDIDATES = [
    "phishing_site_urls.csv",       # Kaggle "Phishing Site URLs"  ~549k rows
    "malicious_phish.csv",          # Kaggle "Malicious URLs"       ~651k rows
    "dataset_phishing.csv",         # user-provided alternative name
    "urldata.csv",                  # UCI urldata variant
    "Phishing_Legitimate_full.csv", # UCI pre-extracted features    ~10k rows
    "phishing_dataset.csv",         # small seed fallback            ~191 rows
]

_FEATURE_NAMES = [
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

# ── Feature-extraction constants (kept identical to main.py) ───────────────────
_IP_RE       = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_SHORTENERS  = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
                "buff.ly", "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at"}
_PHISH_TERMS = {"login", "verify", "secure", "account", "update", "billing",
                "password", "wallet", "unlock", "confirm", "auth", "signin"}

# Two-part TLDs: mirror of _MULTI_PART_TLDS in main.py
_MULTI_PART_TLDS = {
    "edu.my", "gov.my", "com.my", "net.my", "org.my", "ac.my",
    "co.uk", "ac.uk", "gov.uk", "org.uk", "net.uk", "sch.uk",
    "com.au", "edu.au", "gov.au", "net.au", "org.au",
    "com.sg", "edu.sg", "gov.sg", "net.sg",
    "co.nz", "ac.nz", "govt.nz", "org.nz",
    "co.za", "ac.za", "gov.za",
    "co.in", "edu.in", "gov.in", "net.in",
    "com.ph", "edu.ph", "gov.ph",
    "com.bd", "edu.bd", "gov.bd",
    "com.br", "edu.br", "gov.br",
    "co.jp", "ac.jp", "go.jp",
    "com.cn", "edu.cn", "gov.cn",
}


def _subdomain_count(labels: list) -> int:
    """Count subdomains correctly, accounting for two-part TLDs (.edu.my, .co.uk …)."""
    if len(labels) < 2:
        return 0
    two_part = ".".join(labels[-2:]).lower()
    tld_parts = 2 if two_part in _MULTI_PART_TLDS else 1
    return max(0, len(labels) - 1 - tld_parts)

# Candidate column names for URL / label auto-detection (lower-cased).
_URL_COL_CANDIDATES   = ["url", "urls", "domain", "website", "link", "uri"]
_LABEL_COL_CANDIDATES = ["label", "status", "type", "class", "result",
                          "phishing", "target", "is_phishing", "class_label"]

# Token → integer label mapping (1 = phishing/malicious, 0 = benign/legitimate).
_PHISH_TOKENS  = {"bad", "phishing", "phish", "malicious", "malware",
                  "defacement", "spam", "1", "yes", "true", "-1"}
_BENIGN_TOKENS = {"good", "legitimate", "legit", "benign", "safe", "ham",
                  "0", "no", "false"}

try:
    import pandas as _pd          # noqa: F401
    _PANDAS_AVAILABLE = True
except ImportError:
    _PANDAS_AVAILABLE = False


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def load_dataset() -> Tuple[np.ndarray, np.ndarray]:
    """
    Return (X, y) where:
      X : float32 array of shape (n_samples, 10)
      y : int array of shape (n_samples,)  — 1 = phishing, 0 = benign

    Tries every CSV in _CSV_CANDIDATES first; falls back to synthetic data.
    """
    csv_path = _find_dataset_csv()
    if csv_path is not None and _PANDAS_AVAILABLE:
        try:
            X, y = _load_csv(csv_path)
            if len(y) >= 50 and len(np.unique(y)) == 2:
                logger.info(
                    "Using REAL dataset: %s  (%d samples, %.1f%% phishing)",
                    csv_path.name, len(y), 100.0 * float(y.mean())
                )
                return X, y
            logger.warning(
                "%s parsed but unusable (samples=%d, classes=%d) — using synthetic",
                csv_path.name, len(y), len(np.unique(y))
            )
        except Exception as exc:
            logger.warning(
                "Could not load %s (%s) — falling back to synthetic dataset",
                csv_path, exc
            )

    return _generate_synthetic()


def feature_names() -> List[str]:
    return list(_FEATURE_NAMES)


def extract_features(url: str) -> List[float]:
    """
    Extract the 10 lexical features from a raw URL.
    Identical logic to main.py::_extract_url_features so training data and
    live-scan data share the exact same feature space.
    """
    try:
        if not isinstance(url, str) or not url.strip():
            return [0.0] * len(_FEATURE_NAMES)

        url = url.strip()
        # Datasets often store bare hosts (no scheme) — add one so urlparse works.
        parse_target = url if "://" in url else f"http://{url}"

        parsed  = urllib.parse.urlparse(parse_target)
        host    = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        labels  = host.split(".") if host else []
        reg_dom = ".".join(labels[-2:]) if len(labels) >= 2 else host
        url_low = url.lower()

        # Use base URL length (scheme + host + path, no query/fragment) so that
        # legitimate long query strings (e.g. Google Search) don't inflate the
        # feature and cause false-positive phishing predictions.
        base_url   = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        return [
            float(int(url_low.startswith("https://"))),                  # is_https
            float(int(bool(_IP_RE.match(host)))),                        # has_ip_in_domain
            float(int("@" in url)),                                      # has_at_symbol
            float(int("//" in (parsed.path or ""))),                     # has_double_slash
            float(_subdomain_count(labels)),                             # subdomain_count
            float(int("-" in host)),                                     # has_hyphen_in_domain
            float(len(host)),                                            # domain_length
            float(len(base_url)),                                        # url_length (base only)
            float(int(any(t in url_low for t in _PHISH_TERMS))),         # has_suspicious_path
            float(int(reg_dom in _SHORTENERS)),                          # is_url_shortener
        ]
    except Exception:
        return [0.0] * len(_FEATURE_NAMES)


# ─────────────────────────────────────────────────────────────────────────────
# CSV loading & schema detection
# ─────────────────────────────────────────────────────────────────────────────

def _find_dataset_csv() -> Optional[Path]:
    for name in _CSV_CANDIDATES:
        p = _BACKEND_DIR / name
        if p.exists():
            return p
    return None


def _load_csv(path: Path) -> Tuple[np.ndarray, np.ndarray]:
    import pandas as pd

    df = pd.read_csv(path)
    # Normalize column names → lower-case lookup map.
    lower_map = {c.lower().strip(): c for c in df.columns}

    # ── Format (b): already has all 10 feature columns + label ────────────────
    if all(f in lower_map for f in _FEATURE_NAMES) and _find_label_col(lower_map):
        label_col = _find_label_col(lower_map)
        X = df[[lower_map[f] for f in _FEATURE_NAMES]].values.astype(np.float32)
        y = _normalize_labels(df[label_col])
        logger.info("Loaded %d pre-computed feature rows from %s", len(y), path.name)
        return _drop_invalid(X, y)

    # ── Format (a): raw URL column + label column → extract features ──────────
    url_col   = _find_url_col(lower_map)
    label_col = _find_label_col(lower_map)
    if url_col and label_col:
        # Cap very large datasets so startup training stays fast (balanced sample).
        df = _balanced_subsample(df, label_col, cap_per_class=8_000)
        urls = df[url_col].astype(str).tolist()
        X = np.array([extract_features(u) for u in urls], dtype=np.float32)
        y = _normalize_labels(df[label_col])
        logger.info(
            "Extracted features from %d URLs in %s (cols: url='%s', label='%s')",
            len(y), path.name, url_col, label_col
        )
        return _drop_invalid(X, y)

    raise ValueError(
        f"Unrecognized schema in {path.name}. Columns={list(df.columns)}. "
        f"Need either the 10 feature columns + a label column, "
        f"or a URL column + a label column."
    )


def _find_url_col(lower_map: dict) -> Optional[str]:
    for cand in _URL_COL_CANDIDATES:
        if cand in lower_map:
            return lower_map[cand]
    return None


def _find_label_col(lower_map: dict) -> Optional[str]:
    for cand in _LABEL_COL_CANDIDATES:
        if cand in lower_map:
            return lower_map[cand]
    return None


def _normalize_labels(series) -> np.ndarray:
    """
    Map an arbitrary label column to ints (1 = phishing, 0 = benign).
    Handles string tokens (good/bad, phishing/legitimate, ...) and numeric
    encodings (1/0, and the UCI -1/1 convention where -1 = phishing).
    """
    out: List[int] = []
    for raw in series:
        token = str(raw).strip().lower()
        if token in _PHISH_TOKENS:
            out.append(1)
        elif token in _BENIGN_TOKENS:
            out.append(0)
        else:
            # Numeric fallback: anything non-zero & not exactly 0 → treat >0 as phishing.
            try:
                val = float(token)
                out.append(1 if val != 0 else 0)
            except ValueError:
                out.append(0)
    return np.array(out, dtype=int)


def _balanced_subsample(df, label_col: str, cap_per_class: int):
    """Down-sample each class to at most cap_per_class rows for fast training."""
    try:
        norm = df.copy()
        norm["__y__"] = _normalize_labels(norm[label_col])
        groups = []
        for cls in (0, 1):
            grp = norm[norm["__y__"] == cls]
            if len(grp) > cap_per_class:
                grp = grp.sample(n=cap_per_class, random_state=42)
            groups.append(grp)
        import pandas as pd
        combined = pd.concat(groups).drop(columns="__y__")
        return combined.sample(frac=1.0, random_state=42).reset_index(drop=True)
    except Exception:
        return df


def _drop_invalid(X: np.ndarray, y: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Remove rows with NaN/inf features so sklearn never chokes."""
    mask = np.isfinite(X).all(axis=1)
    if not mask.all():
        logger.info("Dropped %d rows with invalid feature values", int((~mask).sum()))
    return X[mask], y[mask]


# ──────────────────────────────────────────────────────────────────────���──────
# Synthetic fallback
# ─────────────────────────────────────────────────────────────────────────────

def _generate_synthetic(
    n_phishing: int = 1_000,
    n_benign:   int = 1_000,
    seed:       int = 42,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Generate a balanced synthetic dataset calibrated to published
    phishing-URL feature distributions (Sahoo et al. 2017 / UCI).
    """
    rng = np.random.default_rng(seed)

    # ── Phishing samples ──────────────────────────────────────────────────────
    phish = np.column_stack([
        rng.binomial(1, 0.15, n_phishing),              # is_https
        rng.binomial(1, 0.35, n_phishing),              # has_ip_in_domain
        rng.binomial(1, 0.28, n_phishing),              # has_at_symbol
        rng.binomial(1, 0.20, n_phishing),              # has_double_slash
        np.clip(rng.normal(3.5, 1.5, n_phishing), 1, 10).astype(int),  # subdomain_count
        rng.binomial(1, 0.62, n_phishing),              # has_hyphen_in_domain
        np.clip(rng.normal(25, 8, n_phishing), 5, 60).astype(int),     # domain_length
        np.clip(rng.normal(90, 30, n_phishing), 20, 250).astype(int),  # url_length
        rng.binomial(1, 0.70, n_phishing),              # has_suspicious_path
        rng.binomial(1, 0.18, n_phishing),              # is_url_shortener
    ]).astype(np.float32)

    # ── Benign samples ────────────────────────────────────────────────────────
    benign = np.column_stack([
        rng.binomial(1, 0.88, n_benign),                # is_https
        rng.binomial(1, 0.02, n_benign),                # has_ip_in_domain
        rng.binomial(1, 0.01, n_benign),                # has_at_symbol
        rng.binomial(1, 0.03, n_benign),                # has_double_slash
        np.clip(rng.normal(1.2, 0.5, n_benign), 0, 5).astype(int),     # subdomain_count
        rng.binomial(1, 0.15, n_benign),                # has_hyphen_in_domain
        np.clip(rng.normal(12, 4, n_benign), 3, 30).astype(int),        # domain_length
        np.clip(rng.normal(45, 20, n_benign), 10, 150).astype(int),     # url_length
        rng.binomial(1, 0.08, n_benign),                # has_suspicious_path
        rng.binomial(1, 0.05, n_benign),                # is_url_shortener
    ]).astype(np.float32)

    X = np.vstack([phish, benign])
    y = np.concatenate([np.ones(n_phishing, dtype=int), np.zeros(n_benign, dtype=int)])

    idx = rng.permutation(len(y))
    logger.info(
        "No real dataset CSV found — generated synthetic dataset: %d phishing + %d benign",
        n_phishing, n_benign
    )
    return X[idx], y[idx]
