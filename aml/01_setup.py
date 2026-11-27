"""Step 1: create the Azure ML datastore, data asset, environment and compute cluster (safe to rerun).

Needs the same storage connection string as Phase 1 ingestion:
    $env:AZURE_STORAGE_CONNECTION_STRING="<connection string>"     (PowerShell)
    python aml/01_setup.py
"""
import os

from azure.ai.ml.constants import AssetTypes
from azure.ai.ml.entities import (AccountKeyConfiguration, AmlCompute, AzureBlobDatastore, Data,
                                  Environment)
from azure.core.exceptions import ResourceNotFoundError

from common import NAMES, ROOT, ml_client, save_state

ml = ml_client()
print("workspace:", ml.workspace_name)

# 1. Datastore -> storage account container "features" (account key; role assignments are blocked)
conn = os.environ.get("AZURE_STORAGE_CONNECTION_STRING", "")
key = dict(p.split("=", 1) for p in conn.split(";") if "=" in p).get("AccountKey")
if not key:
    raise SystemExit("Set AZURE_STORAGE_CONNECTION_STRING first (same as Phase 1 ingestion).")
ml.datastores.create_or_update(AzureBlobDatastore(
    name=NAMES["datastore"], account_name=NAMES["storage_account"], container_name="features",
    description="CIC-IDS2017 feature snapshots (Phase 2)", credentials=AccountKeyConfiguration(account_key=key)))
print("datastore OK:", NAMES["datastore"])

# 2. Versioned data asset -> the folder written once by 05_export_snapshot (never overwritten)
path = f"azureml://datastores/{NAMES['datastore']}/paths/{NAMES['data_path']}"
try:
    d = ml.data.get(NAMES["data_asset"], version=NAMES["data_version"])
    if d.path.rstrip("/") != path.rstrip("/"):
        raise SystemExit(f"Data asset {d.name}:{d.version} already points to {d.path}. Use a new version.")
    print("data asset exists:", f"{d.name}:{d.version}")
except ResourceNotFoundError:
    d = ml.data.create_or_update(Data(
        name=NAMES["data_asset"], version=NAMES["data_version"], type=AssetTypes.URI_FOLDER, path=path,
        description="features_v1 Delta version 3 exported once as Parquet (train/val/test + manifest.json)",
        tags={"source_table": "dsai3202_databricks.s_60306303.features_v1", "delta_version": "3",
              "feature_version": "v1", "split_rule": "Friday=test; val = pmod(conv(substr(row_hash,1,8),16,10),100)<20"}))
    print("data asset created:", f"{d.name}:{d.version}")

# 3. Environment (same for training and serving)
try:
    env = ml.environments.get(NAMES["environment"], version=NAMES["env_version"])
    print("environment exists:", f"{env.name}:{env.version}")
except ResourceNotFoundError:
    env = ml.environments.create_or_update(Environment(
        name=NAMES["environment"], version=NAMES["env_version"],
        image="mcr.microsoft.com/azureml/openmpi4.1.0-ubuntu22.04:latest",
        conda_file=str(ROOT / "env" / "conda.yaml"),
        description="Python 3.10, scikit-learn 1.5.2, inference server; used for training and the endpoint"))
    print("environment created:", f"{env.name}:{env.version}")

# 4. Compute cluster that scales to zero
try:
    c = ml.compute.get(NAMES["compute"])
    print("compute exists:", c.name, c.size)
except ResourceNotFoundError:
    ml.compute.begin_create_or_update(AmlCompute(
        name=NAMES["compute"], size=NAMES["compute_size"], min_instances=0, max_instances=1,
        idle_time_before_scale_down=120)).result()
    print("compute created:", NAMES["compute"], NAMES["compute_size"])

save_state(data_asset=f"{d.name}:{d.version}", environment=f"{env.name}:{env.version}", compute=NAMES["compute"])
print("Setup done.")
