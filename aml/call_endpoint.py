"""Live demo: send a JSON file or rows of an original CIC-IDS2017 CSV to the endpoint and print the result.

    python aml/call_endpoint.py samples/valid_single.json
    python aml/call_endpoint.py --csv rows_from_instructor.csv
    python aml/call_endpoint.py --print-curl              # prints a curl command (key included, do not share)
"""
import argparse
import json
import math
import sys
import time

import requests

from common import NAMES, ROOT, endpoint_auth, ml_client

ap = argparse.ArgumentParser()
ap.add_argument("json_file", nargs="?")
ap.add_argument("--csv", help="CSV with the original CIC-IDS2017 header row (extra columns are ignored)")
ap.add_argument("--print-curl", action="store_true")
ap.add_argument("--local", help="local scoring URL instead of the Azure endpoint")
args = ap.parse_args()

if args.local:
    uri, headers = args.local, {"Content-Type": "application/json"}
else:
    uri, key = endpoint_auth(ml_client())
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}

if args.print_curl:
    print(f'curl -X POST "{uri}" -H "Content-Type: application/json" -H "Authorization: Bearer <KEY>" '
          f'-d @samples/valid_single.json')
    sys.exit()

if args.csv:
    import pandas as pd
    df = pd.read_csv(args.csv, encoding="ISO-8859-1", dtype=str, keep_default_na=False)
    records = [{k: (v if v != "" else None) for k, v in row.items()} for row in df.to_dict("records")]
    for i, r in enumerate(records):
        r.setdefault("id", f"row{i + 1}")
    body = {"records": records}
else:
    body = json.loads(open(args.json_file or ROOT / "samples" / "valid_single.json").read())

t0 = time.perf_counter()
r = requests.post(uri, data=json.dumps(body, allow_nan=False, default=str), headers=headers, timeout=60)
ms = (time.perf_counter() - t0) * 1000
out = r.json()
if isinstance(out, str):
    out = json.loads(out)
code = r.headers.get("ms-azureml-model-error-statuscode")
print(f"HTTP {r.status_code}{f' (score.py returned {code})' if code else ''} in {ms:.0f} ms | endpoint {NAMES['endpoint']}")
if r.status_code != 200:
    print(json.dumps(out, indent=2))
    sys.exit(1)
print(f"model {out['model_name']} version {out['model_version']} ({out['algorithm']}), threshold {out['threshold']:.4f}")
if out.get("ignored_fields"):
    print("ignored fields:", ", ".join(out["ignored_fields"][:12]), "..." if len(out["ignored_fields"]) > 12 else "")
print(f"{'id':<20}{'P(attack)':>10}  {'prediction':<11}{'1% FPR alert'}")
for p in out["predictions"]:
    print(f"{p['id'][:19]:<20}{p['attack_probability']:>10.4f}  {p['label']:<11}{'yes' if p['alert_1pct_fpr'] else 'no'}")
