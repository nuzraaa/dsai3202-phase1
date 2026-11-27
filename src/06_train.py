"""Phase 2 training and evaluation (runs as an Azure ML command job; also runs locally).

Reads the fixed snapshot features/cicids2017/v1_delta3/{train,val,test} (data asset cicids2017-features:1),
checks it against manifest.json, then:
  1. always-benign reference, Logistic Regression (C chosen on val) and Random Forest
  2. picks two thresholds per model on VALIDATION only: best Macro-F1, and benign FPR <= 1%
  3. selects the model with the best validation Macro-F1
  4. evaluates every model once on the untouched Friday test split
  5. tests the hypothesis, runs a random-split leakage check, error analysis
  6. saves the selected pipeline (preprocessing + model) with its metadata, fixed inputs and offline predictions

Usage (local):  python src/06_train.py --data <snapshot folder> --out outputs
"""
import argparse
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

# 34 flow features + 1 derived, exactly as in docs/feature_spec.md (features_v1)
FEATURES = [
    "flow_duration", "total_fwd_packets", "total_backward_packets",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    "flow_bytes_s", "flow_packets_s", "fwd_packets_s", "bwd_packets_s",
    "fwd_packet_length_max", "fwd_packet_length_mean", "bwd_packet_length_max", "bwd_packet_length_mean",
    "packet_length_mean", "packet_length_std", "down_up_ratio",
    "flow_iat_mean", "flow_iat_std", "flow_iat_max", "fwd_iat_mean", "bwd_iat_mean",
    "syn_flag_count", "ack_flag_count", "fin_flag_count", "psh_flag_count", "urg_flag_count", "rst_flag_count",
    "init_win_bytes_forward", "init_win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "active_mean", "idle_mean", "protocol", "flow_rate_missing",
]
FRIDAY_FAMILIES = ["Bot", "PortScan", "DDoS"]
LR_C_GRID = [0.01, 0.1, 1.0]
RF_PARAMS = dict(n_estimators=100, max_depth=16, min_samples_leaf=10, max_features="sqrt",
                 max_samples=0.5, class_weight="balanced_subsample")
MAX_FPR = 0.01


# ---------------------------------------------------------------- helpers
def log(*a):
    print(datetime.now().strftime("%H:%M:%S"), *a, flush=True)


def row_hash_checksum(hashes: pd.Series) -> str:
    return str(sum(int(h[:15], 16) for h in hashes))


def load_split(root, split):
    cols = FEATURES + ["row_hash", "label", "label_binary"]
    df = pd.read_parquet(os.path.join(root, split), columns=cols)
    df[FEATURES] = df[FEATURES].astype("float64")
    return df.sort_values("row_hash", kind="stable").reset_index(drop=True)  # fixed row order


def counts_at(y, p, t):
    pred = p >= t
    tp = int(np.sum(pred & (y == 1))); fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1))); tn = int(np.sum(~pred & (y == 0)))
    return tp, fp, fn, tn


def macro_f1(tp, fp, fn, tn):
    f1_pos = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
    f1_neg = 2 * tn / (2 * tn + fn + fp) if (2 * tn + fn + fp) else 0.0
    return (f1_pos + f1_neg) / 2


def best_f1_threshold(y, p):
    """Threshold (predict attack if p >= t) with the highest Macro-F1 on the given data."""
    cands = np.unique(np.concatenate([np.quantile(p, np.linspace(0, 1, 2001)), [0.5]]))
    pos, neg = np.sort(p[y == 1]), np.sort(p[y == 0])
    tp = len(pos) - np.searchsorted(pos, cands, side="left")
    fp = len(neg) - np.searchsorted(neg, cands, side="left")
    fn, tn = len(pos) - tp, len(neg) - fp
    f1p = np.divide(2 * tp, 2 * tp + fp + fn, out=np.zeros(len(cands)), where=(2 * tp + fp + fn) > 0)
    f1n = np.divide(2 * tn, 2 * tn + fn + fp, out=np.zeros(len(cands)), where=(2 * tn + fn + fp) > 0)
    i = int(np.argmax((f1p + f1n) / 2))
    return float(cands[i]), float((f1p[i] + f1n[i]) / 2)


def fpr_threshold(y, p, max_fpr=MAX_FPR):
    """Smallest threshold whose benign false-positive rate is <= max_fpr (ties handled conservatively)."""
    neg = np.sort(p[y == 0])[::-1]
    k = int(np.floor(max_fpr * len(neg)))
    if k >= len(neg):
        return 0.0
    return float(np.nextafter(neg[k], np.inf))


def evaluate(y, p, t_f1, t_fpr, labels):
    tp, fp, fn, tn = counts_at(y, p, t_f1)
    tp2, fp2, fn2, tn2 = counts_at(y, p, t_fpr)
    out = {
        "macro_f1": macro_f1(tp, fp, fn, tn),
        "attack_recall": tp / (tp + fn) if tp + fn else 0.0,
        "attack_precision": tp / (tp + fp) if tp + fp else 0.0,
        "benign_fpr": fp / (fp + tn) if fp + tn else 0.0,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "recall_at_val_1pct_fpr_threshold": tp2 / (tp2 + fn2) if tp2 + fn2 else 0.0,
        "fpr_at_val_1pct_fpr_threshold": fp2 / (fp2 + tn2) if fp2 + tn2 else 0.0,
        "macro_f1_at_0_5": macro_f1(*counts_at(y, p, 0.5)),
    }
    if len(np.unique(y)) == 2 and np.std(p) > 0:
        out["roc_auc"] = float(roc_auc_score(y, p))
        out["pr_auc"] = float(average_precision_score(y, p))
        # reference only (uses test labels to set the threshold, NOT used for the hypothesis)
        out["recall_at_test_oracle_1pct_fpr"] = counts_at(y, p, fpr_threshold(y, p))[0] / max(1, int(y.sum()))
    fam = {}
    for lab in sorted(labels.unique()):
        m = (labels == lab).to_numpy()
        hit = p[m] >= t_f1
        hit2 = p[m] >= t_fpr
        fam[lab] = {"rows": int(m.sum()),
                    ("benign_fpr" if lab == "BENIGN" else "recall"): float(hit.mean()),
                    ("benign_fpr_at_1pct_thr" if lab == "BENIGN" else "recall_at_1pct_thr"): float(hit2.mean())}
    out["per_label"] = fam
    return out


def make_lr(C, seed):
    return Pipeline([
        ("impute", SimpleImputer(strategy="median", add_indicator=True)),   # fitted on train only
        ("arcsinh", FunctionTransformer(np.arcsinh)),                     # log-like, keeps the -1 sentinel distinct
        ("scale", StandardScaler()),
        ("model", LogisticRegression(C=C, class_weight="balanced", max_iter=1000, random_state=seed)),
    ])


def make_rf(seed):
    return Pipeline([
        ("impute", SimpleImputer(strategy="median", add_indicator=True)),
        ("model", RandomForestClassifier(**RF_PARAMS, n_jobs=-1, random_state=seed)),
    ])


def proba(model, X):
    return model.predict_proba(X)[:, 1].astype("float64")


def records_for_request(df):
    recs = []
    for _, r in df.iterrows():
        rec = {"id": r["row_hash"][:16]}
        for f in FEATURES:
            if f == "flow_rate_missing":
                continue  # computed by the endpoint
            v = r[f]
            rec[f] = None if pd.isna(v) else float(v)
        recs.append(rec)
    return recs


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="snapshot folder with train/ val/ test/ manifest.json")
    ap.add_argument("--out", default="outputs")
    ap.add_argument("--data_asset", default="cicids2017-features:1")
    ap.add_argument("--git_commit", default="unknown")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--train_frac", type=float, default=1.0,
                    help="deterministic share of train rows (hash of row_hash); 1.0 = all rows")
    ap.add_argument("--leak_check_rows", type=int, default=300000)
    args = ap.parse_args()

    t_start = time.time()
    np.random.seed(args.seed)
    os.makedirs(os.path.join(args.out, "model"), exist_ok=True)
    os.makedirs(os.path.join(args.out, "report"), exist_ok=True)

    use_mlflow = bool(os.environ.get("MLFLOW_TRACKING_URI"))
    if use_mlflow:
        import mlflow
        mlflow.start_run()  # Azure ML attaches this to the job's run
    run_id = os.environ.get("MLFLOW_RUN_ID") or os.environ.get("AZUREML_RUN_ID") or "local"
    log("run_id", run_id, "| sklearn", sklearn.__version__)

    # 1. Load data and verify it against the snapshot manifest
    manifest = json.load(open(os.path.join(args.data, "manifest.json")))
    data = {s: load_split(args.data, s) for s in ["train", "val", "test"]}
    for s, df in data.items():
        exp = manifest["splits"][s]
        got = {"rows": len(df), "attacks": int(df["label_binary"].sum()),
               "row_hash_checksum": row_hash_checksum(df["row_hash"])}
        if got != {k: exp[k] for k in got}:
            sys.exit(f"STOP: split {s} does not match manifest: expected {exp}, got {got}")
        log(f"{s}: {len(df):,} rows, {got['attacks']:,} attacks, manifest OK")

    train = data["train"]
    if args.train_frac < 1.0:
        bucket = train["row_hash"].str[8:16].apply(lambda h: int(h, 16) % 1000)
        train = train[bucket < int(args.train_frac * 1000)].reset_index(drop=True)
        log(f"training sample: {len(train):,} rows ({args.train_frac:.0%}, hash rule on row_hash[8:16])")
    val, test = data["val"], data["test"]
    Xtr, ytr = train[FEATURES], train["label_binary"].to_numpy()
    Xva, yva = val[FEATURES], val["label_binary"].to_numpy()
    Xte, yte = test[FEATURES], test["label_binary"].to_numpy()

    models, val_scores, timings = {}, {}, {}

    # 2a. Logistic Regression: choose C on validation
    lr_search = []
    for C in LR_C_GRID:
        t0 = time.time()
        m = make_lr(C, args.seed).fit(Xtr, ytr)
        pv = proba(m, Xva)
        _, f1 = best_f1_threshold(yva, pv)
        lr_search.append({"C": C, "val_macro_f1": f1, "fit_seconds": round(time.time() - t0, 1)})
        log(f"LR C={C}: val Macro-F1 {f1:.4f}")
        if f1 >= max(r["val_macro_f1"] for r in lr_search):
            models["logistic_regression"], val_scores["logistic_regression"] = m, pv
            timings["logistic_regression"] = time.time() - t0
    best_C = max(lr_search, key=lambda r: r["val_macro_f1"])["C"]

    # 2b. Random Forest (fixed, justified parameters)
    t0 = time.time()
    rf = make_rf(args.seed).fit(Xtr, ytr)
    timings["random_forest"] = time.time() - t0
    models["random_forest"], val_scores["random_forest"] = rf, proba(rf, Xva)
    log(f"RF trained in {timings['random_forest']:.0f}s")

    # 2c. Always-benign reference
    val_scores["always_benign"] = np.zeros(len(yva))

    # 3. Thresholds and model choice on VALIDATION only
    thresholds, val_metrics = {}, {}
    for name, pv in val_scores.items():
        t_f1, _ = best_f1_threshold(yva, pv) if name != "always_benign" else (0.5, None)
        t_fpr = fpr_threshold(yva, pv) if name != "always_benign" else 0.5
        thresholds[name] = {"best_macro_f1": t_f1, "benign_fpr_1pct": t_fpr}
        val_metrics[name] = evaluate(yva, pv, t_f1, t_fpr, val["label"])
        log(f"VAL  {name:20s} Macro-F1 {val_metrics[name]['macro_f1']:.4f}  thr {t_f1:.4f} / {t_fpr:.4f}")
    selected = max(["logistic_regression", "random_forest"], key=lambda n: val_metrics[n]["macro_f1"])
    log("selected on validation:", selected)

    # 4. One evaluation on the untouched Friday test split
    test_scores = {n: proba(m, Xte) for n, m in models.items()}
    test_scores["always_benign"] = np.zeros(len(yte))
    test_metrics = {n: evaluate(yte, p, thresholds[n]["best_macro_f1"], thresholds[n]["benign_fpr_1pct"], test["label"])
                    for n, p in test_scores.items()}
    for n, m in test_metrics.items():
        log(f"TEST {n:20s} Macro-F1 {m['macro_f1']:.4f}  recall@1%FPR-thr {m['recall_at_val_1pct_fpr_threshold']:.4f}"
            f"  (test FPR there {m['fpr_at_val_1pct_fpr_threshold']:.4f})")

    # 5. Hypothesis test (rules from the hypothesis document)
    rfm, lrm = test_metrics["random_forest"], test_metrics["logistic_regression"]
    delta = rfm["macro_f1"] - lrm["macro_f1"]
    fam_better = {f: (rfm["per_label"].get(f, {}).get("recall", 0) > lrm["per_label"].get(f, {}).get("recall", 0))
                  for f in FRIDAY_FAMILIES}
    rng = np.random.default_rng(args.seed)
    tr, tl = thresholds["random_forest"]["best_macro_f1"], thresholds["logistic_regression"]["best_macro_f1"]
    pr_rf, pr_lr = test_scores["random_forest"] >= tr, test_scores["logistic_regression"] >= tl
    boots = []
    for _ in range(200):
        idx = rng.integers(0, len(yte), len(yte))
        y_b = yte[idx]
        boots.append(macro_f1(*counts_at(y_b, pr_rf[idx].astype(float), 0.5))
                     - macro_f1(*counts_at(y_b, pr_lr[idx].astype(float), 0.5)))
    criteria = {
        "macro_f1_gain_at_least_0_05": bool(delta >= 0.05),
        "higher_recall_at_1pct_fpr": bool(rfm["recall_at_val_1pct_fpr_threshold"] > lrm["recall_at_val_1pct_fpr_threshold"]),
        "better_on_at_least_2_of_bot_portscan_ddos": bool(sum(fam_better.values()) >= 2),
    }
    hypothesis = {
        "macro_f1_rf": rfm["macro_f1"], "macro_f1_lr": lrm["macro_f1"], "delta_macro_f1": delta,
        "delta_macro_f1_95ci": [float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))],
        "recall_1pct_rf": rfm["recall_at_val_1pct_fpr_threshold"], "recall_1pct_lr": lrm["recall_at_val_1pct_fpr_threshold"],
        "family_rf_better": fam_better, "criteria": criteria,
        "verdict": "SUPPORTED" if all(criteria.values()) else "REFUTED",
    }
    log("HYPOTHESIS:", hypothesis["verdict"], criteria)

    # 6. Leakage check: random split over all days vs the day-based result (same RF parameters)
    allrows = pd.concat([train, val, test], ignore_index=True)
    samp = allrows.sample(n=min(args.leak_check_rows, len(allrows)), random_state=args.seed)
    is_test = np.random.default_rng(args.seed).random(len(samp)) < 0.2
    rf_r = make_rf(args.seed).fit(samp.loc[~is_test, FEATURES], samp.loc[~is_test, "label_binary"])
    p_r = proba(rf_r, samp.loc[is_test, FEATURES])
    y_r = samp.loc[is_test, "label_binary"].to_numpy()
    leak = {"rows_sampled": len(samp), "random_split_macro_f1_at_0_5": macro_f1(*counts_at(y_r, p_r, 0.5)),
            "random_split_pr_auc": float(average_precision_score(y_r, p_r)),
            "day_split_macro_f1_at_0_5": rfm["macro_f1_at_0_5"], "day_split_pr_auc": rfm.get("pr_auc")}
    log("leakage check:", leak)

    # 7. Error analysis on the selected model (test, decision threshold)
    sel_t = thresholds[selected]["best_macro_f1"]
    sp = test_scores[selected]
    err = test[["row_hash", "label"] + FEATURES].copy()
    err["attack_probability"] = sp
    fn = err[(yte == 1) & (sp < sel_t)].sort_values("attack_probability").head(10).assign(error="false_negative")
    fp = err[(yte == 0) & (sp >= sel_t)].sort_values("attack_probability", ascending=False).head(10).assign(error="false_positive")
    pd.concat([fn, fp]).to_csv(os.path.join(args.out, "report", "error_examples.csv"), index=False)
    slices = []
    for name, mask in {"TCP (protocol 6)": test["protocol"] == 6, "UDP (protocol 17)": test["protocol"] == 17,
                       "zero-duration flows (flow_rate_missing=1)": test["flow_rate_missing"] == 1,
                       "no backward packets": test["total_backward_packets"] == 0}.items():
        m = mask.to_numpy()
        if m.sum() == 0:
            continue
        tp, fp_, fn_, tn = counts_at(yte[m], sp[m], sel_t)
        slices.append({"slice": name, "rows": int(m.sum()), "attacks": int(yte[m].sum()),
                       "attack_recall": tp / (tp + fn_) if tp + fn_ else None,
                       "benign_fpr": fp_ / (fp_ + tn) if fp_ + tn else None})
    pd.DataFrame(slices).to_csv(os.path.join(args.out, "report", "error_slices.csv"), index=False)

    if hasattr(models["random_forest"].named_steps["model"], "feature_importances_"):
        names = models["random_forest"].named_steps["impute"].get_feature_names_out(FEATURES)
        imp = pd.Series(models["random_forest"].named_steps["model"].feature_importances_, index=names)
        imp.sort_values(ascending=False).head(15).to_csv(os.path.join(args.out, "report", "rf_top_features.csv"),
                                                          header=["importance"])

    # 8. Save the selected pipeline with its metadata
    model_dir = os.path.join(args.out, "model")
    joblib.dump(models[selected], os.path.join(model_dir, "model.joblib"), compress=3)
    meta = {
        "model_name": "cicids-flow-classifier", "algorithm": selected,
        "features": FEATURES, "input_fields": [f for f in FEATURES if f != "flow_rate_missing"],
        "decision_threshold": thresholds[selected]["best_macro_f1"],
        "alert_threshold_1pct_fpr": thresholds[selected]["benign_fpr_1pct"],
        "params": {"logistic_regression": {"C": best_C, "class_weight": "balanced", "max_iter": 1000},
                   "random_forest": RF_PARAMS, "seed": args.seed, "train_frac": args.train_frac},
        "data": {"asset": args.data_asset, "snapshot": manifest.get("snapshot"), "source_table": manifest.get("table"),
                 "delta_version": manifest.get("delta_version"), "feature_version": "v1",
                 "rows": {s: len(d) for s, d in [("train", train), ("val", val), ("test", test)]}},
        "training_run_id": run_id, "git_commit": args.git_commit,
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                     "numpy": np.__version__, "pandas": pd.__version__, "joblib": joblib.__version__},
        "test_metrics": {"macro_f1": test_metrics[selected]["macro_f1"],
                         "recall_at_1pct_fpr_threshold": test_metrics[selected]["recall_at_val_1pct_fpr_threshold"]},
        "limitations": ("Friday attack families (Bot, PortScan, DDoS) are unseen in training; thresholds come from "
                        "Mon-Thu validation; single lab network (2017); classifies completed CICFlowMeter flows only."),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    json.dump(meta, open(os.path.join(model_dir, "model_meta.json"), "w"), indent=2)
    model_mb = os.path.getsize(os.path.join(model_dir, "model.joblib")) / 1e6

    # 9. Fixed inputs + offline predictions from the SAVED model (for the deployed-consistency check)
    saved = joblib.load(os.path.join(model_dir, "model.joblib"))
    fixed = pd.concat([test[test["label"] == lab].head(5) for lab in sorted(test["label"].unique())] +
                      [val[val["label"] == lab].head(1) for lab in sorted(val["label"].unique())])
    fixed = fixed.drop_duplicates("row_hash")
    p_fixed = proba(saved, fixed[FEATURES])
    request = {"records": records_for_request(fixed)}
    json.dump(request, open(os.path.join(args.out, "report", "fixed_inputs.json"), "w"), indent=1)
    offline = [{"id": r["row_hash"][:16], "true_label": r["label"], "attack_probability": float(p),
                "prediction": int(p >= meta["decision_threshold"])} for (_, r), p in zip(fixed.iterrows(), p_fixed)]
    json.dump(offline, open(os.path.join(args.out, "report", "offline_predictions.json"), "w"), indent=1)

    # 10. Metrics file + MLflow
    results = {
        "run_id": run_id, "git_commit": args.git_commit, "data_asset": args.data_asset,
        "selected_model": selected, "thresholds": thresholds, "lr_search": lr_search,
        "fit_seconds": {k: round(v, 1) for k, v in timings.items()}, "model_size_mb": round(model_mb, 1),
        "validation": val_metrics, "test": test_metrics, "hypothesis": hypothesis, "leakage_check": leak,
        "error_slices": slices, "versions": meta["versions"], "params": meta["params"], "data": meta["data"],
        "total_seconds": round(time.time() - t_start, 1),
    }
    json.dump(results, open(os.path.join(args.out, "report", "metrics.json"), "w"), indent=2)
    if use_mlflow:
        mlflow.log_params({"seed": args.seed, "train_frac": args.train_frac, "lr_C": best_C, "selected": selected,
                           "data_asset": args.data_asset, "git_commit": args.git_commit,
                           **{f"rf_{k}": v for k, v in RF_PARAMS.items()}})
        for n, m in test_metrics.items():
            mlflow.log_metrics({f"test_{n}_macro_f1": m["macro_f1"],
                                f"test_{n}_recall_1pct": m["recall_at_val_1pct_fpr_threshold"]})
        for n, m in val_metrics.items():
            mlflow.log_metric(f"val_{n}_macro_f1", m["macro_f1"])
        mlflow.log_metric("delta_macro_f1", delta)
        mlflow.set_tags({"hypothesis": hypothesis["verdict"], "selected_model": selected})
        mlflow.end_run()
    log(f"done in {results['total_seconds']:.0f}s, model {model_mb:.1f} MB, selected {selected}")


if __name__ == "__main__":
    main()
