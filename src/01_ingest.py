"""Ingest CIC-IDS2017 CSVs into ADLS Gen2 raw layer (idempotent).

- Uploads to raw/cicids2017/v1/<file>, never overwrites an existing blob.
- Writes raw/cicids2017/v1/manifest.json (name, size, sha256, ingested_at).
- Rerun: files whose sha256 is already in the manifest are skipped.

Usage:
    export AZURE_STORAGE_ACCOUNT=<account>
    az login
    python src/01_ingest.py --src ./MachineLearningCVE
"""
import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from azure.core.exceptions import ResourceNotFoundError
from azure.identity import DefaultAzureCredential
from azure.storage.blob import BlobServiceClient

CONTAINER = "raw"
PREFIX = "cicids2017/v1"
MANIFEST = f"{PREFIX}/manifest.json"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(container) -> dict:
    try:
        data = container.download_blob(MANIFEST).readall()
        return json.loads(data)
    except ResourceNotFoundError:
        return {"dataset": "CIC-IDS2017", "version": "v1", "files": {}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="local folder with CSV files")
    args = ap.parse_args()

    conn = os.environ.get("AZURE_STORAGE_CONNECTION_STRING")
    if conn:  # key-based auth (used when RBAC role assignment is not permitted)
        svc = BlobServiceClient.from_connection_string(conn)
    else:  # Entra ID auth (needs Storage Blob Data Contributor)
        account = os.environ["AZURE_STORAGE_ACCOUNT"]
        svc = BlobServiceClient(
            f"https://{account}.blob.core.windows.net",
            credential=DefaultAzureCredential(),
        )
    container = svc.get_container_client(CONTAINER)
    manifest = load_manifest(container)

    uploaded, skipped = 0, 0
    for p in sorted(Path(args.src).glob("*.csv")):
        digest = sha256(p)
        known = manifest["files"].get(p.name)
        if known and known["sha256"] == digest:
            print(f"SKIP   {p.name} (hash already in manifest)")
            skipped += 1
            continue
        if known and known["sha256"] != digest:
            raise SystemExit(f"STOP: {p.name} differs from preserved source; use a new version path.")
        with p.open("rb") as f:
            container.upload_blob(f"{PREFIX}/{p.name}", f, overwrite=False)
        manifest["files"][p.name] = {
            "size_bytes": p.stat().st_size,
            "sha256": digest,
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        }
        print(f"UPLOAD {p.name} ({p.stat().st_size / 1e6:.1f} MB)")
        uploaded += 1

    container.upload_blob(MANIFEST, json.dumps(manifest, indent=2), overwrite=True)
    print(f"Done. uploaded={uploaded} skipped={skipped}")


if __name__ == "__main__":
    main()
