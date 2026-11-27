# Databricks notebook source
# MAGIC %md
# MAGIC # 05 Export a fixed feature snapshot for Azure ML (Phase 2)
# MAGIC Reads `features_v1` **as of Delta version 3** (the version documented in Phase 1) and writes it once to
# MAGIC `features/cicids2017/v1_delta3/{train,val,test}/` as Parquet, plus `manifest.json` (row counts + checksums).
# MAGIC
# MAGIC - Write mode is `errorifexists`: the folder can never be silently replaced. A changed snapshot must go to a new folder
# MAGIC   (for example `v1_delta4`) and become a new Azure ML data asset version.
# MAGIC - The Azure ML data asset `cicids2017-features:1` points to this folder. The training job re-checks the counts and checksums.
# MAGIC
# MAGIC Cell 1 needs the storage key: paste it, run it, then DELETE the key from the cell.

# COMMAND ----------

# CELL 1: storage access. Paste key, run, then delete the key from this cell. Never commit it.
spark.conf.set("fs.azure.account.key.stdsai60306303.dfs.core.windows.net", "PASTE_KEY_HERE")

# COMMAND ----------

import json
from datetime import datetime, timezone
from pyspark.sql import functions as F

CATALOG, SCHEMA = "dsai3202_databricks", "s_60306303"
TABLE = f"{CATALOG}.{SCHEMA}.features_v1"
DELTA_VERSION = 3                      # features_v1 version documented in Phase 1 (data write = v2, comment = v3)
SNAPSHOT = f"v1_delta{DELTA_VERSION}"
OUT = f"abfss://features@stdsai60306303.dfs.core.windows.net/cicids2017/{SNAPSHOT}"

df = spark.read.option("versionAsOf", DELTA_VERSION).table(TABLE)
print("rows:", f"{df.count():,}", "| columns:", len(df.columns))

# COMMAND ----------
# MAGIC %md
# MAGIC ## Write each split once (fails if the folder already exists)

# COMMAND ----------

# Order-independent checksum: sum of the first 15 hex digits of row_hash. The training job recomputes it in pandas.
checksum = F.sum(F.conv(F.substring("row_hash", 1, 15), 16, 10).cast("decimal(38,0)")).cast("string")

manifest = {"table": TABLE, "delta_version": DELTA_VERSION, "snapshot": SNAPSHOT,
            "created_at": datetime.now(timezone.utc).isoformat(), "splits": {}}
for split in ["train", "val", "test"]:
    part = df.filter(F.col("split") == split)
    part.repartition(4).write.mode("errorifexists").parquet(f"{OUT}/{split}")
    stats = part.agg(F.count("*").alias("rows"), F.sum("label_binary").alias("attacks"),
                     checksum.alias("row_hash_checksum")).first().asDict()
    manifest["splits"][split] = {"rows": int(stats["rows"]), "attacks": int(stats["attacks"]),
                                 "row_hash_checksum": stats["row_hash_checksum"]}
    print(split, manifest["splits"][split])

dbutils.fs.put(f"{OUT}/manifest.json", json.dumps(manifest, indent=2), overwrite=False)
print(json.dumps(manifest, indent=2))

# COMMAND ----------
# MAGIC %md
# MAGIC ## Check what was written (screenshot this cell for the evidence folder)

# COMMAND ----------

for f in dbutils.fs.ls(OUT):
    print(f.name)
for split in ["train", "val", "test"]:
    print(split, f"{spark.read.parquet(f'{OUT}/{split}').count():,}")
