"""Scoring script for the Azure ML managed online endpoint (cicids-flow-classifier).

Input contract (see README "Input contract"):
  POST JSON  {"records": [ {<34 flow fields>, "id": optional}, ... ]}   (1 to 1000 records)
  or a single record object without "records".
  Field names: snake_case names from features_v1 (e.g. "flow_duration") OR the original CIC-IDS2017 CSV
  headers (e.g. " Flow Duration", "Flow Bytes/s"); they are normalised the same way as in 02_etl.py.
  Values: numbers or numeric strings. null / "NaN" / "Infinity" are allowed and treated as missing.
  Extra fields (ports, IPs, Label, ...) are ignored and listed in "ignored_fields".
Output: 200 {"model_name","model_version","threshold",...,"predictions":[{id, attack_probability, prediction, label, alert_1pct_fpr}]}
Errors: 400 {"error": "...", "details": [...]} for bad JSON, missing fields, non-numeric values, too many records.
"""
import json
import logging
import math
import os
import re

import joblib
import numpy as np
import pandas as pd

MAX_RECORDS = 1000
MODEL = META = None
MODEL_NAME = MODEL_VERSION = "unknown"


def clean_name(c: str) -> str:
    """Same rule as clean_names() in src/02_etl.py: ' Flow Bytes/s' -> 'flow_bytes_s'."""
    return re.sub(r"[^0-9a-z]+", "_", str(c).strip().lower()).strip("_")


def _response(body, status):
    from azureml.contrib.services.aml_response import AMLResponse
    return AMLResponse(body, status, json_str=True)


def init():
    global MODEL, META, MODEL_NAME, MODEL_VERSION
    root = os.getenv("AZUREML_MODEL_DIR", ".")
    path = None
    for dirpath, _, files in os.walk(root):
        if "model.joblib" in files:
            path = dirpath
            break
    if path is None:
        raise FileNotFoundError(f"model.joblib not found under {root}")
    MODEL = joblib.load(os.path.join(path, "model.joblib"))
    META = json.load(open(os.path.join(path, "model_meta.json")))
    # AZUREML_MODEL_DIR looks like .../azureml-models/<name>/<version>
    parts = os.path.normpath(root).split(os.sep)
    if len(parts) >= 2 and parts[-1].isdigit():
        MODEL_NAME, MODEL_VERSION = parts[-2], parts[-1]
    else:
        MODEL_NAME, MODEL_VERSION = META.get("model_name", "unknown"), os.getenv("MODEL_VERSION", "local")
    logging.info("loaded %s version %s (%s)", MODEL_NAME, MODEL_VERSION, META["algorithm"])


def _to_number(v):
    """Returns (value, ok). None/NaN/inf -> NaN (missing)."""
    if v is None:
        return float("nan"), True
    if isinstance(v, bool):
        return None, False
    if isinstance(v, (int, float)):
        return (float(v) if math.isfinite(v) else float("nan")), True
    if isinstance(v, str):
        s = v.strip()
        if s == "" or s.lower() in {"nan", "null", "infinity", "-infinity", "inf", "-inf"}:
            return float("nan"), True
        try:
            x = float(s)
            return (x if math.isfinite(x) else float("nan")), True
        except ValueError:
            return None, False
    return None, False


def build_features(records):
    """Raw flow records -> model input frame (same transforms as 02_etl.py + 04_features.py)."""
    fields = META["input_fields"]
    rows, ids, errors, ignored = [], [], [], set()
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(f"record {i}: must be a JSON object")
            continue
        norm = {}
        for k, v in rec.items():
            norm[clean_name(k)] = v
        ids.append(str(norm.pop("id", i)))
        missing = [f for f in fields if f not in norm]
        if missing:
            errors.append(f"record {i}: missing fields {missing}")
            continue
        row = {}
        for f in fields:
            x, ok = _to_number(norm[f])
            if not ok:
                errors.append(f"record {i}: field '{f}' must be a number, got {norm[f]!r}")
            row[f] = x
        ignored.update(k for k in norm if k not in fields and k != "flow_rate_missing")
        rows.append(row)
    if errors:
        return None, ids, errors, sorted(ignored)
    X = pd.DataFrame(rows, columns=fields).astype("float64")
    # 04_features.py rules
    X.loc[X["min_seg_size_forward"] < 0, "min_seg_size_forward"] = np.nan
    X["flow_rate_missing"] = X["flow_bytes_s"].isna().astype("float64")
    return X[META["features"]], ids, [], sorted(ignored)


def run(raw_data):
    try:
        body = json.loads(raw_data) if isinstance(raw_data, (str, bytes)) else raw_data
    except Exception:
        return _response({"error": "request body is not valid JSON"}, 400)
    if isinstance(body, dict) and "records" in body:
        records = body["records"]
    elif isinstance(body, dict):
        records = [body]
    elif isinstance(body, list):
        records = body
    else:
        return _response({"error": "body must be a JSON object or a list of objects"}, 400)
    if not isinstance(records, list) or len(records) == 0:
        return _response({"error": "'records' must be a non-empty list"}, 400)
    if len(records) > MAX_RECORDS:
        return _response({"error": f"too many records: {len(records)} (max {MAX_RECORDS})"}, 400)

    X, ids, errors, ignored = build_features(records)
    if errors:
        return _response({"error": "invalid input", "details": errors[:20]}, 400)
    try:
        p = MODEL.predict_proba(X)[:, 1]
    except Exception as e:  # unexpected server-side failure
        logging.exception("prediction failed")
        return _response({"error": f"prediction failed: {type(e).__name__}"}, 500)

    t, t_alert = META["decision_threshold"], META["alert_threshold_1pct_fpr"]
    preds = [{"id": i, "attack_probability": float(pi), "prediction": int(pi >= t),
              "label": "MALICIOUS" if pi >= t else "BENIGN", "alert_1pct_fpr": bool(pi >= t_alert)}
             for i, pi in zip(ids, p)]
    return {"model_name": MODEL_NAME, "model_version": MODEL_VERSION, "algorithm": META["algorithm"],
            "threshold": t, "alert_threshold_1pct_fpr": t_alert, "n": len(preds),
            "ignored_fields": ignored, "predictions": preds}
