"""Step 2: submit the training job (src/06_train.py) to Azure ML and wait for it.

    python aml/02_train.py                    # full training data
    python aml/02_train.py --train_frac 0.5   # optional deterministic 50% sample if the job is too slow
Commit your code first: the git commit is stored with the job and the model.
"""
import argparse

from azure.ai.ml import Input, command

from common import NAMES, ROOT, git_commit, ml_client, save_state

ap = argparse.ArgumentParser()
ap.add_argument("--train_frac", type=float, default=1.0)
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--no_wait", action="store_true")
args = ap.parse_args()

sha, dirty = git_commit()
if dirty:
    print("WARNING: src/, deploy/ or env/ has uncommitted changes. Commit and push first for traceability.")
asset = f"{NAMES['data_asset']}:{NAMES['data_version']}"

ml = ml_client()
job = command(
    code=str(ROOT / "src"),
    command=("python 06_train.py --data ${{inputs.data}} --out outputs "
             f"--data_asset {asset} --git_commit {sha} --seed {args.seed} --train_frac {args.train_frac}"),
    inputs={"data": Input(type="uri_folder", path=f"azureml:{asset}", mode="ro_mount")},
    environment=f"azureml:{NAMES['environment']}:{NAMES['env_version']}",
    compute=NAMES["compute"],
    experiment_name=NAMES["experiment"],
    display_name=f"train-lr-rf-seed{args.seed}",
    tags={"git_commit": sha, "data_asset": asset, "feature_version": "v1", "seed": str(args.seed),
          "train_frac": str(args.train_frac)},
)
job = ml.jobs.create_or_update(job)
save_state(train_job=job.name, git_commit=sha)
print("job:", job.name)
print("studio:", job.studio_url)
if not args.no_wait:
    ml.jobs.stream(job.name)   # prints the log until the job ends
    print("status:", ml.jobs.get(job.name).status)
    print("Next: python aml/03_register.py")
