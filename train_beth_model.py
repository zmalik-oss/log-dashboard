"""Retrain the BETH Isolation Forest (a teammate's model, raw-ID features removed).

Usage:  python train_beth_model.py --data "path/to/ML Application/data"
Writes models/beth_isolation_forest.joblib, used by the app for BETH-format uploads.
"""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

from triage.beth import (MODEL_PATH, NOT_FEATURES, build_features, clean, learn_normal_patterns,
                         sequence_features)

ap = argparse.ArgumentParser()
ap.add_argument("--data", required=True)
a = ap.parse_args()
d = Path(a.data)
train = clean(pd.read_csv(d / "labelled_training_data.csv", low_memory=False))
val = clean(pd.read_csv(d / "labelled_validation_data.csv", low_memory=False))
test = clean(pd.read_csv(d / "labelled_testing_data.csv", low_memory=False))
normal = train["sus"].to_numpy() == 0

base = [c for c in train.select_dtypes(include=[np.number]).columns if c not in NOT_FEATURES]
medians = train[base].replace([np.inf, -np.inf], np.nan).median()
s_tr, s_va, s_te = sequence_features(train), sequence_features(val), sequence_features(test)
patterns = learn_normal_patterns(train[normal].reset_index(drop=True), s_tr[normal].reset_index(drop=True))
X = {k: build_features(df, s, patterns, base, medians) for k, df, s in
     (("train", train, s_tr), ("val", val, s_va), ("test", test, s_te))}
cols = list(X["train"].columns)
scaler = StandardScaler().fit(X["train"][normal])
iso = IsolationForest(n_estimators=200, random_state=42, n_jobs=-1).fit(scaler.transform(X["train"][normal]))
score = {k: -iso.decision_function(scaler.transform(v)) for k, v in X.items()}

vn = score["val"][val["sus"].to_numpy() == 0]
cuts = (float(np.quantile(vn, 0.5)), float(np.quantile(vn, 0.99)), float(np.quantile(vn, 0.999)),
        float(max(score["val"].max(), score["test"].max())))
print("features:", cols)
print("val AUC %.4f  test AUC %.4f" % (roc_auc_score(val["sus"], score["val"]), roc_auc_score(test["sus"], score["test"])))
print("tier cuts (normal-validation percentiles 50/99/99.9):", [round(c, 4) for c in cuts])
MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
joblib.dump({"scaler": scaler, "model": iso, "feature_columns": cols, "base_feature_columns": base,
             "medians": medians, "normal_patterns": patterns, "cuts": cuts}, MODEL_PATH)
print("saved", MODEL_PATH)
