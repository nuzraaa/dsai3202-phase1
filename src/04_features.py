# Databricks notebook source
# MAGIC %md
# MAGIC # 04 Features v1: silver_flows -> features_v1
# MAGIC Selects a small, justified feature set, adds a deterministic train/val/test split label and saves a versioned Delta table.
# MAGIC No scaling or imputation here: those are fitted on the training split only in Phase 2 (avoids leakage).
# MAGIC Reads the registered table, so **no storage key is needed** (the optional Parquet export cell at the end needs it).

# COMMAND ----------

import pandas as pd
from pyspark.sql import functions as F

CATALOG, SCHEMA, VERSION = "dsai3202_databricks", "s_60306303", "v1"
SRC = f"{CATALOG}.{SCHEMA}.silver_flows"
OUT = f"{CATALOG}.{SCHEMA}.features_{VERSION}"
src = spark.table(SRC)

# 34 raw flow features chosen from the EDA (see docs/feature_spec.md for definitions and reasons)
FEATURES = [
    # volume and duration
    "flow_duration", "total_fwd_packets", "total_backward_packets",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    # rates
    "flow_bytes_s", "flow_packets_s", "fwd_packets_s", "bwd_packets_s",
    # packet size
    "fwd_packet_length_max", "fwd_packet_length_mean", "bwd_packet_length_max", "bwd_packet_length_mean",
    "packet_length_mean", "packet_length_std", "down_up_ratio",
    # timing
    "flow_iat_mean", "flow_iat_std", "flow_iat_max", "fwd_iat_mean", "bwd_iat_mean",
    # TCP flags
    "syn_flag_count", "ack_flag_count", "fin_flag_count", "psh_flag_count", "urg_flag_count", "rst_flag_count",
    # window and segment
    "init_win_bytes_forward", "init_win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    # activity
    "active_mean", "idle_mean",
    # protocol
    "protocol",
]
EXCLUDED = {
    "identifiers (hypothesis)": ["flow_id", "source_ip", "destination_ip", "timestamp", "ts"],
    "ports (shortcut risk, see EDA section 7)": ["source_port", "destination_port"],
}
missing = [c for c in FEATURES if c not in src.columns]
assert not missing, f"features not found in silver_flows: {missing}"
print(len(FEATURES), "features selected; excluded:", EXCLUDED)

# COMMAND ----------
# MAGIC %md
# MAGIC ## 1. Redundancy check on the FULL table (share of rows where two columns are equal)
# MAGIC Pairs with 100% equality are redundant, so only one is kept in `FEATURES`.

# COMMAND ----------

PAIRS = [("total_length_of_fwd_packets", "subflow_fwd_bytes"), ("total_backward_packets", "subflow_bwd_packets"),
         ("total_fwd_packets", "subflow_fwd_packets"), ("total_length_of_bwd_packets", "subflow_bwd_bytes"),
         ("fwd_packet_length_mean", "avg_fwd_segment_size"), ("bwd_packet_length_mean", "avg_bwd_segment_size"),
         ("fwd_header_length40", "fwd_header_length61"), ("fwd_psh_flags", "syn_flag_count"),
         ("fwd_urg_flags", "cwe_flag_count"), ("rst_flag_count", "ece_flag_count")]
PAIRS = [(a, b) for a, b in PAIRS if a in src.columns and b in src.columns]
row = src.agg(*[F.avg(F.col(a).eqNullSafe(F.col(b)).cast("int")).alias(f"{a}|{b}") for a, b in PAIRS]).first().asDict()
print(pd.DataFrame({"pair": list(row), "share_equal": [round(v, 6) for v in row.values()]}).to_string(index=False))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 2. Range check: features with negative values (sentinels or errors to handle in Phase 2)

# COMMAND ----------

mins = src.agg(*[F.min(c).alias(c) for c in FEATURES]).first().asDict()
neg = {c: v for c, v in mins.items() if v is not None and v < 0}
negcount = src.agg(*[F.sum((F.col(c) < 0).cast("int")).alias(c) for c in neg]).first().asDict() if neg else {}
print(pd.DataFrame({"feature": list(neg), "min": list(neg.values()), "rows_negative": [negcount[c] for c in neg]})
        .to_string(index=False) if neg else "no negative values")

# COMMAND ----------
# MAGIC %md
# MAGIC ## 3. Build features_v1
# MAGIC - `split`: Friday = `test`; Monday-Thursday = `val` for a deterministic ~20% (hash of `row_hash`), otherwise `train`.
# MAGIC - `flow_rate_missing`: 1 where flow_bytes_s / flow_packets_s were infinite in the source (zero-duration flow) and set to null in ETL.
# MAGIC - `min_seg_size_forward`: negative values (invalid, down to about -5.4e8, 35 rows) are set to null. `init_win_bytes_*` keep their -1 sentinel (no TCP window seen).

# COMMAND ----------

bucket = F.pmod(F.conv(F.substring("row_hash", 1, 8), 16, 10).cast("long"), F.lit(100))
split = F.when(F.col("day") == "Friday", "test").when(bucket < 20, "val").otherwise("train")

n_invalid = src.filter("min_seg_size_forward < 0").count()
print("min_seg_size_forward negative (invalid) rows set to null:", n_invalid)

feat = (src.select("row_hash", "day", "label", "label_binary", *FEATURES)
           .withColumn("min_seg_size_forward",
                       F.when(F.col("min_seg_size_forward") < 0, None).otherwise(F.col("min_seg_size_forward")))
           .withColumn("flow_rate_missing", F.col("flow_bytes_s").isNull().cast("int"))
           .withColumn("split", split)
           .withColumn("feature_version", F.lit(VERSION)))

feat.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(OUT)
spark.sql(f"COMMENT ON TABLE {OUT} IS 'CIC-IDS2017 features {VERSION}: 34 flow features + flow_rate_missing, split by day (Friday=test) and hash (val ~20% of Mon-Thu). Built by 04_features.py from silver_flows.'")
out = spark.table(OUT)
print("columns:", len(out.columns), "| rows:", f"{out.count():,}")
display(spark.sql(f"DESCRIBE HISTORY {OUT}").select("version", "timestamp", "operation").limit(3))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 4. Split accounting

# COMMAND ----------

display(out.groupBy("split")
           .agg(F.count("*").alias("rows"), F.sum("label_binary").alias("attacks"))
           .withColumn("attack_pct", F.round(100 * F.col("attacks") / F.col("rows"), 2))
           .orderBy("split"))
display(out.groupBy("split", "label").count().orderBy("split", "label"))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 5. Leakage screen: correlation of each feature with the label (5% of train split, seed 42)
# MAGIC Any feature with |r| above 0.9 would be a suspect. Output is also a quick relevance ranking.

# COMMAND ----------

SEED, FRAC = 42, 0.05
s = out.filter("split = 'train'").sample(False, FRAC, SEED).select("label_binary", *FEATURES).toPandas()
r = s.corr(numeric_only=True)["label_binary"].drop("label_binary").abs().sort_values(ascending=False)
print("sample rows:", f"{len(s):,}")
print(r.head(15).round(3).to_string())
print("suspects (|r| > 0.9):", list(r[r > 0.9].index))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 6. Optional: export Parquet copy to the `features` container
# MAGIC Needs the storage key in this session (same cell as in 02_etl). Skipped automatically if access fails. Remove the key afterwards.

# COMMAND ----------

try:
    path = f"abfss://features@stdsai60306303.dfs.core.windows.net/cicids2017/{VERSION}"
    out.write.mode("overwrite").parquet(path)
    print("written:", path, "| files:", len(dbutils.fs.ls(path)))
except Exception as e:
    print("Parquet export skipped:", str(e)[:150])
