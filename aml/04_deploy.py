"""Step 4: create the managed online endpoint and deploy the registered model (also used to REDEPLOY).

    python aml/04_deploy.py                  # deploys the model version saved by 03_register.py
    python aml/04_deploy.py --version 1      # deploy a specific registered version
Takes about 10-15 minutes. Run it at least 1 hour before the presentation slot.
"""
import argparse
from datetime import datetime, timezone

from azure.ai.ml.entities import CodeConfiguration, ManagedOnlineDeployment, ManagedOnlineEndpoint
from azure.core.exceptions import ResourceNotFoundError

from common import EVIDENCE, NAMES, ROOT, load_state, ml_client, save_state, write_json

ap = argparse.ArgumentParser()
ap.add_argument("--version", default=load_state().get("model_version"))
args = ap.parse_args()
if not args.version:
    raise SystemExit("No model version. Run aml/03_register.py first or pass --version.")
model_ref = f"azureml:{NAMES['model']}:{args.version}"

ml = ml_client()
try:
    ml.online_endpoints.get(NAMES["endpoint"])
    print("endpoint exists:", NAMES["endpoint"])
except ResourceNotFoundError:
    print("creating endpoint", NAMES["endpoint"], "...")
    ml.online_endpoints.begin_create_or_update(ManagedOnlineEndpoint(
        name=NAMES["endpoint"], auth_mode="key",
        description="CIC-IDS2017 benign vs malicious flow classifier (DSAI3202, 60306303)")).result()

existing = None
try:
    existing = ml.online_deployments.get(NAMES["deployment"], NAMES["endpoint"])
except ResourceNotFoundError:
    pass
same_model = existing is not None and str(existing.model).rstrip("/").endswith(
    f"/models/{NAMES['model']}/versions/{args.version}")
if same_model and existing.provisioning_state == "Succeeded":
    print(f"deployment {NAMES['deployment']} already runs {NAMES['model']}:{args.version} (Succeeded), not redeploying")
else:
    print(f"deploying {model_ref} to {NAMES['endpoint']}/{NAMES['deployment']} on {NAMES['instance_type']} ...")
    dep = ManagedOnlineDeployment(
        name=NAMES["deployment"], endpoint_name=NAMES["endpoint"], model=model_ref,
        environment=f"azureml:{NAMES['environment']}:{NAMES['env_version']}",
        code_configuration=CodeConfiguration(code=str(ROOT / "deploy"), scoring_script="score.py"),
        instance_type=NAMES["instance_type"], instance_count=1,
    )
    ml.online_deployments.begin_create_or_update(dep).result()

ep = ml.online_endpoints.get(NAMES["endpoint"])
ep.traffic = {NAMES["deployment"]: 100}
ml.online_endpoints.begin_create_or_update(ep).result()
ep = ml.online_endpoints.get(NAMES["endpoint"])
d = ml.online_deployments.get(NAMES["deployment"], NAMES["endpoint"])

info = {"endpoint": ep.name, "scoring_uri": ep.scoring_uri, "auth_mode": ep.auth_mode, "traffic": ep.traffic,
        "deployment": d.name, "model": d.model, "environment": d.environment, "instance_type": d.instance_type,
        "instance_count": d.instance_count, "provisioning_state": d.provisioning_state,
        "deployed_at": datetime.now(timezone.utc).isoformat()}
write_json(EVIDENCE / "deployment.json", info)
logs = ml.online_deployments.get_logs(NAMES["deployment"], NAMES["endpoint"], lines=60)
(EVIDENCE / "deployment_logs.txt").write_text(logs)
save_state(deployed_model=d.model, scoring_uri=ep.scoring_uri)
print("deployed:", d.model, "| state:", d.provisioning_state)
print("scoring URI:", ep.scoring_uri)
print("Next: python aml/05_validate.py")
