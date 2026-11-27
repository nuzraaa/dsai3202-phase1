"""Step 6: remove billable resources.

    python aml/06_cleanup.py            # delete the online endpoint (the only always-on cost). Redeploy: aml/04_deploy.py
    python aml/06_cleanup.py --all      # also delete the compute cluster (after grading)
Registered model, data asset, environment and job history are kept (no compute cost), so redeployment works.
"""
import argparse

from azure.core.exceptions import ResourceNotFoundError

from common import NAMES, ml_client

ap = argparse.ArgumentParser()
ap.add_argument("--all", action="store_true")
args = ap.parse_args()
ml = ml_client()

try:
    print("deleting endpoint", NAMES["endpoint"], "(includes its deployments) ...")
    ml.online_endpoints.begin_delete(name=NAMES["endpoint"]).result()
    print("endpoint deleted")
except ResourceNotFoundError:
    print("endpoint not found (already deleted)")

if args.all:
    try:
        ml.compute.begin_delete(NAMES["compute"]).result()
        print("compute deleted:", NAMES["compute"])
    except ResourceNotFoundError:
        print("compute not found")
print("Remaining: storage account (pennies/month) and Databricks tables. Remove them after grading (see README).")
