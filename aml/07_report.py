"""Step 7: write the results tables into README.md (between the RESULTS markers) from the saved evidence.

    python aml/07_report.py
Rerun it whenever evidence/ changes. Only the text between the markers is replaced.
"""
import csv
import json

from common import EVIDENCE, ROOT

START, END = "<!-- RESULTS:START -->", "<!-- RESULTS:END -->"
NICE = {"always_benign": "Always-benign", "logistic_regression": "Logistic Regression", "random_forest": "Random Forest"}


def load(name):
    p = EVIDENCE / name
    return json.loads(p.read_text()) if p.exists() else None


def pct(x):
    return "n/a" if x is None else f"{100 * x:.2f}%"


def f4(x):
    return "n/a" if x is None else f"{x:.4f}"


m = load("train/metrics.json")
if m is None:
    raise SystemExit("evidence/train/metrics.json not found. Run aml/03_register.py first.")
reg, dep = load("registered_model.json"), load("deployment.json")
fun, con, lat = load("functional_checks.json"), load("consistency.json"), load("latency.json")
h, sel = m["hypothesis"], m["selected_model"]
L = []
L.append(f"Training job `{m['run_id']}`, commit `{m['git_commit'][:10]}`, data `{m['data_asset']}` "
         f"(rows: train {m['data']['rows']['train']:,}, val {m['data']['rows']['val']:,}, test {m['data']['rows']['test']:,}), "
         f"seed {m['params']['seed']}, scikit-learn {m['versions']['sklearn']}. Total job time {m['total_seconds'] / 60:.1f} min.")
L.append("")
L.append(f"**Model choice on validation.** LR `C` grid: " +
         ", ".join(f"C={r['C']}: {r['val_macro_f1']:.4f}" for r in m["lr_search"]) +
         f". Selected model (highest validation Macro-F1): **{NICE[sel]}**.")
L.append("")
L.append("| Model | Val Macro-F1 | Threshold (Macro-F1) | Threshold (1% FPR) | **Test Macro-F1** | Test recall @ val 1%-FPR threshold | Test FPR there | Test PR-AUC |")
L.append("|---|---|---|---|---|---|---|---|")
for n in ["always_benign", "logistic_regression", "random_forest"]:
    v, t, th = m["validation"][n], m["test"][n], m["thresholds"][n]
    L.append(f"| {NICE[n]}{' (selected)' if n == sel else ''} | {f4(v['macro_f1'])} | {th['best_macro_f1']:.4f} | "
             f"{th['benign_fpr_1pct']:.4f} | **{f4(t['macro_f1'])}** | {pct(t['recall_at_val_1pct_fpr_threshold'])} | "
             f"{pct(t['fpr_at_val_1pct_fpr_threshold'])} | {f4(t.get('pr_auc'))} |")
L.append("")
L.append("**Per-family results on the Friday test set** (recall for attacks, false-positive rate for BENIGN, at each model's Macro-F1 threshold):")
L.append("")
L.append("| Label | Rows | Logistic Regression | Random Forest |")
L.append("|---|---|---|---|")
for lab, d in m["test"]["random_forest"]["per_label"].items():
    k = "benign_fpr" if lab == "BENIGN" else "recall"
    L.append(f"| {lab} | {d['rows']:,} | {pct(m['test']['logistic_regression']['per_label'][lab][k])} | {pct(d[k])} |")
L.append("")
c = h["criteria"]
L.append(f"**Hypothesis: {h['verdict']}.**")
L.append("")
L.append("| Criterion (from the hypothesis document) | Result | Met |")
L.append("|---|---|---|")
L.append(f"| RF Macro-F1 at least 0.05 above LR | RF {h['macro_f1_rf']:.4f} vs LR {h['macro_f1_lr']:.4f}: "
         f"difference {h['delta_macro_f1']:+.4f} (bootstrap 95% CI {h['delta_macro_f1_95ci'][0]:+.4f} to {h['delta_macro_f1_95ci'][1]:+.4f}) | {'yes' if c['macro_f1_gain_at_least_0_05'] else 'no'} |")
L.append(f"| Higher attack recall at the 1%-FPR threshold | RF {pct(h['recall_1pct_rf'])} vs LR {pct(h['recall_1pct_lr'])} | {'yes' if c['higher_recall_at_1pct_fpr'] else 'no'} |")
L.append(f"| Better on at least 2 of Bot, PortScan, DDoS | " + ", ".join(f"{k}: {'RF better' if v else 'RF not better'}" for k, v in h["family_rf_better"].items()) +
         f" | {'yes' if c['better_on_at_least_2_of_bot_portscan_ddos'] else 'no'} |")
L.append("")
lk = m["leakage_check"]
L.append(f"**Leakage check (random split vs day split, same RF settings, {lk['rows_sampled']:,} sampled rows).** "
         f"Random split Macro-F1 {lk['random_split_macro_f1_at_0_5']:.4f}, PR-AUC {lk['random_split_pr_auc']:.4f}; "
         f"day split (Friday) Macro-F1 {lk['day_split_macro_f1_at_0_5']:.4f}, PR-AUC {f4(lk['day_split_pr_auc'])} (both at threshold 0.5).")
L.append("")
slices = EVIDENCE / "train" / "error_slices.csv"
if slices.exists():
    L.append(f"**Error slices ({NICE[sel]}, Friday test, Macro-F1 threshold):**")
    L.append("")
    L.append("| Slice | Rows | Attacks | Attack recall | Benign FPR |")
    L.append("|---|---|---|---|---|")
    for r in csv.DictReader(open(slices)):
        rec = pct(float(r["attack_recall"])) if r["attack_recall"] else "n/a"
        fpr = pct(float(r["benign_fpr"])) if r["benign_fpr"] else "n/a"
        L.append(f"| {r['slice']} | {int(r['rows']):,} | {int(r['attacks']):,} | {rec} | {fpr} |")
    L.append("")
    L.append("Representative errors (10 lowest-scored missed attacks, 10 highest-scored false alarms): "
             "[evidence/train/error_examples.csv](evidence/train/error_examples.csv).")
    L.append("")
if reg:
    L.append(f"**Registered model:** `{reg['name']}` version **{reg['version']}** (training job `{reg['training_job']}`). "
             f"Tags: " + ", ".join(f"`{k}`" for k in reg["tags"]) + ". [evidence/registered_model.json](evidence/registered_model.json)")
    L.append("")
if dep:
    L.append(f"**Deployment:** endpoint `{dep['endpoint']}`, deployment `{dep['deployment']}` ({dep['traffic'].get(dep['deployment'], 0)}% traffic), "
             f"model `{dep['model'].split('/models/')[-1].replace('/versions/', ':')}`, {dep['instance_type']} x{dep['instance_count']}, "
             f"state {dep['provisioning_state']}, deployed {dep['deployed_at'][:16]} UTC. [evidence/deployment.json](evidence/deployment.json)")
    L.append("")
if fun:
    ok = sum(x["pass"] for x in fun["cases"])
    L.append(f"**Functional checks:** {ok}/{len(fun['cases'])} passed ([evidence/functional_checks.json](evidence/functional_checks.json)).")
    L.append("")
    L.append("| Case | Expected (score.py) | Got (score.py) | HTTP from endpoint | Pass |")
    L.append("|---|---|---|---|---|")
    for x in fun["cases"]:
        L.append(f"| {x['case']} | {x['expected_status']} | {x['status']} | {x.get('http_status_from_endpoint', x['status'])} | "
                 f"{'yes' if x['pass'] else 'NO'} |")
    L.append("")
    L.append("Azure managed endpoints return a non-200 answer from `score.py` as HTTP 424 and keep the original code "
             "in the `ms-azureml-model-error-statuscode` header, so a 400 from `score.py` arrives as 424 + header 400.")
    L.append("")
if con:
    L.append(f"**Offline vs deployed consistency:** {con['rows']} fixed inputs matched by `id`, tolerance |diff| <= {con['tolerance_abs']:g} "
             f"and identical predicted class. Max |diff| = {con['max_abs_diff']:.2e}, mismatches = {con['mismatches']} -> "
             f"**{'PASS' if con['pass'] else 'FAIL'}** (model version {con['model_version']}). [evidence/consistency.json](evidence/consistency.json)")
    L.append("")
if lat:
    s, b = lat["single_record"], lat["batch_100_records"]
    L.append(f"**Latency (client-observed, {lat['client']}):** single record p50 {s['p50_ms']} ms, p95 {s['p95_ms']} ms "
             f"(target <= {s['target_p95_ms']} ms: {'met' if s['meets_target'] else 'NOT met'}); 100-record batch p50 {b['p50_ms']} ms, "
             f"p95 {b['p95_ms']} ms (target <= {b['target_p95_ms']} ms: {'met' if b['meets_target'] else 'NOT met'}), "
             f"about {b['throughput_records_per_s']} records/s. [evidence/latency.json](evidence/latency.json)")
    L.append("")

readme = (ROOT / "README.md").read_text(encoding="utf-8")
if START not in readme or END not in readme:
    raise SystemExit("README.md has no RESULTS markers.")
pre, rest = readme.split(START, 1)
_, post = rest.split(END, 1)
(ROOT / "README.md").write_text(pre + START + "\n" + "\n".join(L) + "\n" + END + post, encoding="utf-8")
print("README.md results section updated.")
