"""Step 5: deployment checks against the live endpoint. Saves everything in evidence/.

  1. functional checks: valid and invalid inputs (request, status, response, model version)
  2. offline vs deployed consistency on fixed inputs (matched by id, tolerance 1e-6)
  3. client-observed latency (single record and 100-record batches)

    python aml/05_validate.py
    python aml/05_validate.py --local http://127.0.0.1:5001/score   # test a local inference server
"""
import argparse
import json
import math
import statistics
import time
from datetime import datetime, timezone

import requests

from common import EVIDENCE, ROOT, ml_client, write_json
from headers import ORIGINAL_HEADER

TOLERANCE = 1e-6           # absolute difference allowed in attack_probability
TARGET_P95_MS_SINGLE = 500  # performance target, single-record call
TARGET_P95_MS_BATCH = 2000  # performance target, 100-record call

ap = argparse.ArgumentParser()
ap.add_argument("--local", help="local scoring URL instead of the Azure endpoint")
ap.add_argument("--n_single", type=int, default=50)
ap.add_argument("--n_batch", type=int, default=10)
args = ap.parse_args()

if args.local:
    uri, headers = args.local, {"Content-Type": "application/json"}
else:
    from common import endpoint_auth
    uri, key = endpoint_auth(ml_client())
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
session = requests.Session()


LAST = {}


def call(body: str):
    """Returns (status from score.py, parsed body, ms). Azure managed endpoints wrap a non-200 answer from
    score.py in HTTP 424 and put the original code in the ms-azureml-model-error-statuscode header."""
    t0 = time.perf_counter()
    r = session.post(uri, data=body.encode(), headers=headers, timeout=60)
    ms = (time.perf_counter() - t0) * 1000
    try:
        out = r.json()
        if isinstance(out, str):  # some server versions wrap JSON in a string
            out = json.loads(out)
    except Exception:
        out = r.text
    model_status = int(r.headers.get("ms-azureml-model-error-statuscode", r.status_code))
    LAST.update(http_status=r.status_code, model_status=model_status,
                model_error_reason=r.headers.get("ms-azureml-model-error-reason"))
    return model_status, out, ms


fixed = json.loads((ROOT / "samples" / "fixed_inputs.json").read_text())
offline = json.loads((EVIDENCE / "train" / "offline_predictions.json").read_text())
recs = fixed["records"]
one = recs[0]

# ------------------------------------------------------------ 1. functional checks
csv_style = {ORIGINAL_HEADER.get(k, k): v for k, v in recs[1].items()}
csv_style[" Destination Port"] = 80
csv_style[" Label"] = "BENIGN"
inf_rec = dict(one, id="infinity-test", flow_bytes_s="Infinity", flow_packets_s="Infinity")
missing = {k: v for k, v in one.items() if k != "flow_duration"}
bad_type = dict(one, total_fwd_packets="abc")
cases = [
    ("valid_single_record", json.dumps({"records": [one]}), 200),
    ("valid_batch_fixed_inputs", json.dumps(fixed), 200),
    ("valid_original_csv_headers_extra_fields", json.dumps({"records": [csv_style]}), 200),
    ("valid_infinity_rates_as_in_raw_csv", json.dumps({"records": [inf_rec]}), 200),
    ("valid_bare_object_without_records", json.dumps(one), 200),
    ("invalid_missing_field", json.dumps({"records": [missing]}), 400),
    ("invalid_non_numeric_value", json.dumps({"records": [bad_type]}), 400),
    ("invalid_not_json", "this is not json", 400),
    ("invalid_empty_records", json.dumps({"records": []}), 400),
    ("invalid_too_many_records", json.dumps({"records": [one] * 1001}), 400),
]
results = []
for name, body, expected in cases:
    status, out, ms = call(body)
    ok = status == expected
    preview = out if not (isinstance(out, dict) and "predictions" in out) else {
        **{k: v for k, v in out.items() if k != "predictions"}, "predictions": out["predictions"][:3]}
    results.append({"case": name, "expected_status": expected, "status": status,
                    "http_status_from_endpoint": LAST["http_status"],
                    "model_error_reason": LAST["model_error_reason"], "pass": ok,
                    "latency_ms": round(ms, 1),
                    "model_version": out.get("model_version") if isinstance(out, dict) else None,
                    "request": json.loads(body) if body.startswith("{") and len(body) < 20000 else body[:200],
                    "response": preview})
    print(f"{'PASS' if ok else 'FAIL'}  {name:42s} score.py status {status} (expected {expected}), "
          f"HTTP {LAST['http_status']}")
write_json(EVIDENCE / "functional_checks.json",
           {"endpoint": uri, "checked_at": datetime.now(timezone.utc).isoformat(), "cases": results})

# ------------------------------------------------------------ 2. consistency (same fixed inputs, match by id)
status, out, _ = call(json.dumps(fixed))
deployed = {p["id"]: p for p in out["predictions"]}
rows, worst, mism = [], 0.0, 0
for o in offline:
    d = deployed.get(o["id"])
    diff = abs(d["attack_probability"] - o["attack_probability"]) if d else math.inf
    same = d is not None and d["prediction"] == o["prediction"] and diff <= TOLERANCE
    worst, mism = max(worst, diff), mism + (not same)
    rows.append({"id": o["id"], "true_label": o["true_label"], "offline_probability": o["attack_probability"],
                 "deployed_probability": d["attack_probability"] if d else None, "abs_diff": diff,
                 "offline_prediction": o["prediction"], "deployed_prediction": d["prediction"] if d else None,
                 "match": same})
consistency = {"model_version": out.get("model_version"), "rows": len(rows), "tolerance_abs": TOLERANCE,
               "max_abs_diff": worst, "mismatches": mism, "pass": mism == 0, "matched_by": "id", "detail": rows}
write_json(EVIDENCE / "consistency.json", consistency)
print(f"consistency: {len(rows)} rows, max |diff| {worst:.2e}, mismatches {mism} -> {'PASS' if mism == 0 else 'FAIL'}")

# ------------------------------------------------------------ 3. latency (client observed)
single_body = json.dumps({"records": [one]})
batch_body = json.dumps({"records": (recs * (100 // len(recs) + 1))[:100]})
for _ in range(3):
    call(single_body)  # warm-up, not counted


def measure(body, n):
    ms = []
    for _ in range(n):
        s, _, t = call(body)
        if s == 200:
            ms.append(t)
    ms.sort()
    pct = lambda q: ms[min(len(ms) - 1, int(round(q * (len(ms) - 1))))]
    return {"calls": n, "ok": len(ms), "p50_ms": round(pct(0.5), 1), "p95_ms": round(pct(0.95), 1),
            "max_ms": round(ms[-1], 1), "mean_ms": round(statistics.mean(ms), 1)}


single = measure(single_body, args.n_single)
batch = measure(batch_body, args.n_batch)
latency = {"model_version": out.get("model_version"), "measured_at": datetime.now(timezone.utc).isoformat(),
           "client": "laptop, sequential HTTPS calls (requests.Session)",
           "single_record": {**single, "target_p95_ms": TARGET_P95_MS_SINGLE,
                             "meets_target": single["p95_ms"] <= TARGET_P95_MS_SINGLE},
           "batch_100_records": {**batch, "target_p95_ms": TARGET_P95_MS_BATCH,
                                 "meets_target": batch["p95_ms"] <= TARGET_P95_MS_BATCH,
                                 "throughput_records_per_s": round(100 / (batch["mean_ms"] / 1000), 1)}}
write_json(EVIDENCE / "latency.json", latency)
print("latency single:", single, "\nlatency batch-100:", batch)
