"""Shared names and helpers for the aml/ scripts. Edit the NAMES block if your resources are named differently."""
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
STATE = EVIDENCE / "state.json"

NAMES = {
    "storage_account": "stdsai60306303",
    "datastore": "cicids_features",                  # Azure ML datastore -> container "features"
    "data_asset": "cicids2017-features",
    "data_version": "1",
    "data_path": "cicids2017/v1_delta3/",            # written once by src/05_export_snapshot.py
    "environment": "cicids-env",
    "env_version": "1",
    "compute": "cpu-60306303",
    "compute_size": "Standard_DS3_v2",               # 4 vCPU, 14 GB: training
    "experiment": "cicids-phase2",
    "model": "cicids-flow-classifier",
    "endpoint": "cicids-60306303",                   # must be unique in the Azure region
    "deployment": "blue",
    "instance_type": "Standard_DS2_v2",              # 2 vCPU, 7 GB: serving
}


def ml_client():
    """Uses config.json (download it from the Azure ML workspace overview page) in the repo root."""
    from azure.ai.ml import MLClient
    from azure.identity import DefaultAzureCredential
    cred = DefaultAzureCredential(exclude_interactive_browser_credential=False)
    return MLClient.from_config(credential=cred, path=str(ROOT / "config.json"))


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(**kw):
    EVIDENCE.mkdir(exist_ok=True)
    s = load_state()
    s.update(kw)
    STATE.write_text(json.dumps(s, indent=2))
    return s


def git_commit():
    try:
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        dirty = subprocess.check_output(["git", "status", "--porcelain", "--", "src", "deploy", "env"],
                                        cwd=ROOT, text=True).strip()
        return sha, bool(dirty)
    except Exception:
        return "unknown", True


def endpoint_auth(ml):
    ep = ml.online_endpoints.get(NAMES["endpoint"])
    key = ml.online_endpoints.get_keys(NAMES["endpoint"]).primary_key
    return ep.scoring_uri, key


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2))
    print("saved", path.relative_to(ROOT))
