import time, numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.svm import LinearSVC
from dataset import load_dataset

X, y = load_dataset()
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
print(f"Train={len(y_train)}, Test={len(y_test)}, Phishing={100*y.mean():.1f}%")

candidates = [
    ("RandomForest", RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)),
    ("LogisticRegression", LogisticRegression(max_iter=1000, random_state=42)),
    ("LinearSVC", CalibratedClassifierCV(LinearSVC(max_iter=2000, random_state=42))),
]

for name, clf in candidates:
    t0 = time.perf_counter()
    clf.fit(X_train, y_train)
    train_ms = int((time.perf_counter()-t0)*1000)
    sample = X_test[:1]
    t1 = time.perf_counter()
    for _ in range(200):
        clf.predict_proba(sample)
    infer_us = int((time.perf_counter()-t1)*5000)
    y_pred = clf.predict(X_test)
    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec  = recall_score(y_test, y_pred, zero_division=0)
    f1   = f1_score(y_test, y_pred, zero_division=0)
    print(f"{name}: acc={acc:.4f} prec={prec:.4f} rec={rec:.4f} f1={f1:.4f} train={train_ms}ms infer={infer_us}us")
