# Databricks notebook source
# MAGIC %md
# MAGIC # 03 EDA: CIC-IDS2017 silver_flows
# MAGIC Reads the registered table `dsai3202_databricks.s_60306303.silver_flows`, so **no storage key is needed**.
# MAGIC Counts use the full table. Correlations use a documented 5% random sample (seed 42).
# MAGIC Run the cells in order and screenshot each output.

# COMMAND ----------

import numpy as np
import pandas as pd
from pyspark.sql import functions as F

CATALOG, SCHEMA = "dsai3202_databricks", "s_60306303"
df = spark.table(f"{CATALOG}.{SCHEMA}.silver_flows")

META = ["flow_id", "source_ip", "destination_ip", "timestamp", "label", "source_file", "row_hash",
        "day", "ts", "label_binary", "n_nonfinite_repaired", "etl_run_id"]
FEAT = [c for c in df.columns if c not in META]
print("rows:", f"{df.count():,}", "| feature columns:", len(FEAT))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 1. Class balance (binary) per day and overall

# COMMAND ----------

bal = (df.groupBy("day")
         .agg(F.count("*").alias("rows"),
              F.sum("label_binary").alias("attacks"))
         .withColumn("attack_share_pct", F.round(100 * F.col("attacks") / F.col("rows"), 2))
         .orderBy("day"))
display(bal)
tot = df.agg(F.count("*"), F.sum("label_binary")).first()
print(f"overall: {tot[0]:,} rows, {tot[1]:,} attacks ({100 * tot[1] / tot[0]:.2f}%)")

# COMMAND ----------
# MAGIC %md
# MAGIC ## 2. Train/test split check: Friday vs Monday-Thursday attack families

# COMMAND ----------

fri = df.filter("day = 'Friday'").groupBy("label").count().withColumnRenamed("count", "friday")
mon_thu = df.filter("day != 'Friday'").groupBy("label").count().withColumnRenamed("count", "mon_thu")
display(fri.join(mon_thu, "label", "full_outer").fillna(0).orderBy("label"))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 3. Missing values per feature (after ETL repairs)

# COMMAND ----------

nulls = df.agg(*[F.sum(F.col(c).isNull().cast("int")).alias(c) for c in FEAT]).first().asDict()
n = df.count()
null_df = (pd.DataFrame({"column": list(nulls), "nulls": list(nulls.values())})
             .assign(pct=lambda d: (100 * d["nulls"] / n).round(4))
             .sort_values("nulls", ascending=False))
print(null_df[null_df["nulls"] > 0].to_string(index=False) or "no nulls in features")

# COMMAND ----------
# MAGIC %md
# MAGIC ## 4. inf / NaN repairs made in ETL (set to null, counted per row)

# COMMAND ----------

rep = df.filter("n_nonfinite_repaired > 0")
print("rows with at least one repaired value:", f"{rep.count():,}")
display(rep.groupBy("day", "label").agg(F.count("*").alias("rows"),
                                         F.sum("n_nonfinite_repaired").alias("values_repaired"))
           .orderBy(F.desc("rows")))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 5. Zero-variance features and outliers

# COMMAND ----------

std = df.agg(*[F.stddev(c).alias(c) for c in FEAT]).first().asDict()
zero_var = [c for c, s in std.items() if s is None or s == 0]
print("zero-variance features:", len(zero_var))
print(zero_var)

key = [c for c in ["flow_duration", "flow_bytes_s", "flow_packets_s", "total_fwd_packets",
                   "total_length_of_fwd_packets", "packet_length_mean"] if c in FEAT]
qs = df.approxQuantile(key, [0.5, 0.99, 0.999], 0.001)
mx = df.agg(*[F.max(c).alias(c) for c in key]).first().asDict()
print(pd.DataFrame({"column": key,
                    "median": [q[0] for q in qs],
                    "p99": [q[1] for q in qs],
                    "p99.9": [q[2] for q in qs],
                    "max": [mx[c] for c in key]}).to_string(index=False))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 6. Highly correlated features (5% sample, seed 42)

# COMMAND ----------

SAMPLE_FRACTION, SEED = 0.05, 42
keep = [c for c in FEAT if c not in zero_var]
sample = df.sample(False, SAMPLE_FRACTION, SEED).select(*keep).toPandas()
print("sample rows:", f"{len(sample):,}", "| columns:", len(keep))

corr = sample.corr(numeric_only=True).abs()
upper = corr.where(np.triu(np.ones(corr.shape), k=1).astype(bool))
pairs = (upper.stack().reset_index()
              .rename(columns={"level_0": "feature_a", "level_1": "feature_b", 0: "abs_corr"})
              .query("abs_corr >= 0.95")
              .sort_values("abs_corr", ascending=False))
print("pairs with |r| >= 0.95:", len(pairs))
print(pairs.head(30).to_string(index=False))

# COMMAND ----------
# MAGIC %md
# MAGIC ## 7. Leakage suspects: ports and protocol vs. attack rate

# COMMAND ----------

port = (df.groupBy("destination_port")
          .agg(F.count("*").alias("rows"), F.avg("label_binary").alias("attack_rate"))
          .filter("rows >= 5000").orderBy(F.desc("attack_rate")))
display(port.limit(15))

proto = (df.groupBy("protocol")
           .agg(F.count("*").alias("rows"), F.round(F.avg("label_binary"), 4).alias("attack_rate")))
display(proto)

# COMMAND ----------
# MAGIC %md
# MAGIC ## 8. ETL reject summary (from the run log)

# COMMAND ----------

display(spark.table(f"{CATALOG}.{SCHEMA}.etl_runs").orderBy("finished_at"))
