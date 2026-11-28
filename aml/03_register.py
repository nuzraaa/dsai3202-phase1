"""Step 3: download the training job's report, register the selected model with its lineage tags.

    python aml/03_register.py               # uses the last job from evidence/state.json
    python aml/03_register.py --job <name>
"""
import argparse
import json
import shutil
from pathlib import Path

from azure.ai.ml.constants import AssetTypes
from azure.ai.ml.entities import Model

from common import EVIDENCE, NAMES, ROOT, load_state, ml_client, save_state, write_json

ap = argparse.ArgumentParser()
ap.add_argument("--job", default=load_state().get("train_job"))
args = ap.parse_args()
if not args.job:
    raise SystemExit("No job name. Run aml/02_train.py first or pass --job.")

ml = ml_client()
job = ml.jobs.get(args.job)
if job.status != "Completed":
    raise SystemExit(f"Job {args.job} is {job.status}, not Completed.")

# 1. Download job artifacts (./outputs of the job)
dl = ROOT / "outputs" / args.job
try:
    ml.jobs.download(name=args.job, download_path=str(dl), all=True)
except Exception as e:  # some workspaces fail here (storage key/SAS); fall back to a manual download
    print(f"Automatic download failed ({type(e).__name__}: {e}).")
    print(f"Manual fallback: in Studio open the job > Outputs + logs, download the 'outputs' folder,")
    print(f"and put its contents (model/ and report/) in: {dl}")
found = {p.name: p for p in dl.rglob("*") if p.is_file()} if dl.exists() else {}
need = ["metrics.json", "model_meta.json", "fixed_inputs.json", "offline_predictions.json"]
missing = [n for n in need if n not in found]
if missing:
    raise SystemExit(f"Not found in job outputs: {missing}")

train_dir = EVIDENCE / "train"
train_dir.mkdir(parents=True, exist_ok=True)
for n in ["metrics.json", "model_meta.json", "error_examples.csv", "error_slices.csv", "rf_top_features.csv",
          "offline_predictions.json"]:
    if n in found:
        shutil.copy(found[n], train_dir / n)
(ROOT / "samples").mkdir(exist_ok=True)
shutil.copy(found["fixed_inputs.json"], ROOT / "samples" / "fixed_inputs.json")
first = json.loads(found["fixed_inputs.json"].read_text())["records"][0]
(ROOT / "samples" / "valid_single.json").write_text(json.dumps({"records": [first]}, indent=1))
metrics = json.loads(found["metrics.json"].read_text())
meta = json.loads(found["model_meta.json"].read_text())

# 2. Register the model folder (model.joblib = preprocessing + model, model_meta.json = thresholds, lineage)
sel = metrics["selected_model"]
tm = metrics["test"][sel]
model = ml.models.create_or_update(Model(
    name=NAMES["model"],
    path=f"azureml://jobs/{args.job}/outputs/artifacts/paths/outputs/model/",
    type=AssetTypes.CUSTOM_MODEL,
    description=f"{sel} for benign vs malicious CIC-IDS2017 flows (sklearn pipeline incl. imputation/scaling)",
    tags={
        "algorithm": sel,
        "git_commit": metrics["git_commit"],
        "training_job": args.job,
        "mlflow_run_id": str(metrics["run_id"]),
        "data_asset": metrics["data_asset"],
        "feature_version": "v1",
        "source_delta_version": str(meta["data"]["delta_version"]),
        "test_macro_f1": f"{tm['macro_f1']:.4f}",
        "test_recall_at_1pct_fpr_thr": f"{tm['recall_at_val_1pct_fpr_threshold']:.4f}",
        "decision_threshold": f"{meta['decision_threshold']:.6f}",
        "hypothesis": metrics["hypothesis"]["verdict"],
        "sklearn": meta["versions"]["sklearn"],
        "limitations": meta["limitations"][:250],
    },
))
print("registered:", f"{model.name}:{model.version}")
write_json(EVIDENCE / "registered_model.json", {
    "name": model.name, "version": model.version, "id": model.id, "path": model.path, "tags": model.tags,
    "training_job": args.job})
save_state(model_name=model.name, model_version=str(model.version))
print("Next: python aml/04_deploy.py")
