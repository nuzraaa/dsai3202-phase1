# Databricks notebook source
# MAGIC %md
# MAGIC # 02 ETL: CIC-IDS2017 raw -> silver
# MAGIC Order of steps in `run_etl`: manifest check -> read (ISO-8859-1) -> clean column names -> cast types ->
# MAGIC replace inf/NaN with null -> normalise labels -> flag rejects + duplicates -> row accounting ->
# MAGIC quality gates -> publish (only if every gate passes).
# MAGIC
# MAGIC Run the cells in order. Cell 1 needs the storage key: paste it, run the cell, then DELETE the key from the cell.

# COMMAND ----------

# CELL 1: storage access. Paste key, run, then delete the key from this cell. Never commit it.
spark.conf.set("fs.azure.account.key.stdsai60306303.dfs.core.windows.net", "PASTE_KEY_HERE")

# COMMAND ----------

import json, re
from functools import reduce
from datetime import datetime, timezone
from pyspark.sql import functions as F, Window

ACCOUNT = "stdsai60306303"
CATALOG, SCHEMA = "dsai3202_databricks", "s_60306303"
RAW_V1      = f"abfss://raw@{ACCOUNT}.dfs.core.windows.net/cicids2017/v1"
RAW_TEST    = f"abfss://raw@{ACCOUNT}.dfs.core.windows.net/cicids2017/_test_bad"
SILVER      = f"abfss://silver@{ACCOUNT}.dfs.core.windows.net/cicids2017"
SILVER_TEST = f"abfss://silver@{ACCOUNT}.dfs.core.windows.net/cicids2017_test"

# Quality gate settings: any failed gate stops publication
MAX_UNEXPECTED_REJECT_RATE = 0.01   # rejects other than blank rows (bad labels, negative duration, duplicates)
MAX_BLANK_ROW_RATE = 0.15           # sanity cap: this dataset has ~9% empty rows (known source artifact)
EXPECTED_FILES = 8
REQUIRED_COLS = ["flow_id", "source_ip", "destination_port", "protocol", "timestamp", "flow_duration", "label"]
STRING_COLS = ["flow_id", "source_ip", "destination_ip", "timestamp", "label"]

# COMMAND ----------

def clean_names(cols):
    """' Flow Bytes/s' -> 'flow_bytes_s'; duplicate names get _dupN."""
    out, seen = [], {}
    for c in cols:
        n = re.sub(r"[^0-9a-z]+", "_", c.strip().lower()).strip("_")
        if n in seen:
            seen[n] += 1
            n = f"{n}_dup{seen[n]}"
        else:
            seen[n] = 0
        out.append(n)
    return out


def check_manifest(raw_dir):
    manifest = json.loads(spark.read.text(f"{raw_dir}/manifest.json", wholetext=True).first()[0])
    listed = {f.name: f.size for f in dbutils.fs.ls(raw_dir) if f.name.endswith(".csv")}
    problems = []
    if len(manifest["files"]) != EXPECTED_FILES:
        problems.append(f"manifest lists {len(manifest['files'])} files, expected {EXPECTED_FILES}")
    for name, meta in manifest["files"].items():
        if name not in listed:
            problems.append(f"missing file {name}")
        elif listed[name] != meta["size_bytes"]:
            problems.append(f"size mismatch {name}")
    return problems


def log_run(run_id, status, input_dir, n_in, n_acc, n_rej, reasons, failures):
    try:
        row = [(run_id, status, input_dir, int(n_in), int(n_acc), int(n_rej),
                json.dumps(reasons), "; ".join(failures), datetime.now(timezone.utc).isoformat())]
        cols = ("run_id string, status string, input_dir string, rows_in long, rows_accepted long, "
                "rows_rejected long, reject_reasons string, gate_failures string, finished_at string")
        spark.createDataFrame(row, cols).write.mode("append").saveAsTable(f"{CATALOG}.{SCHEMA}.etl_runs")
    except Exception as e:
        print("run log failed:", str(e)[:200])

# COMMAND ----------

def run_etl(input_dir, silver_dir, tag, manifest_check=True):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + tag
    failures = []

    # 1. Manifest / source receipt check (hash was verified at ingestion)
    if manifest_check:
        failures += check_manifest(input_dir)

    # 2. Read everything as strings; add source file name
    df0 = (spark.read.option("header", True).option("encoding", "ISO-8859-1")
           .csv(f"{input_dir}/*.csv"))
    raw = (df0.select("*", F.col("_metadata.file_name").alias("source_file"))
              .toDF(*(clean_names(df0.columns) + ["source_file"])))

    missing = [c for c in REQUIRED_COLS if c not in raw.columns]
    if missing:
        failures.append(f"missing required columns {missing}")
        log_run(run_id, "FAILED", input_dir, 0, 0, 0, {}, failures)
        raise Exception("QUALITY GATE FAILED: " + "; ".join(failures))

    raw_count = raw.count()
    feat_cols = [c for c in raw.columns if c not in STRING_COLS + ["source_file"]]
    hash_cols = [F.col(c) for c in raw.columns if c != "source_file"]

    # 3. Types: numeric features -> double (invalid text becomes null, no crash)
    typed = raw.select(
        *[F.trim(F.col(c)).alias(c) for c in STRING_COLS],
        *[F.expr(f"try_cast(`{c}` as double)").alias(c) for c in feat_cols],
        "source_file",
        F.sha2(F.concat_ws("|", *hash_cols), 256).alias("row_hash"),
    )

    # 4. inf / NaN -> null, count repairs per row
    bad = lambda c: F.isnan(F.col(c)) | F.col(c).isin(float("inf"), float("-inf"))
    n_nonfinite = sum((F.when(bad(c), 1).otherwise(0) for c in feat_cols), F.lit(0))
    typed = typed.select("*", n_nonfinite.alias("n_nonfinite_repaired"))
    typed = typed.select(
        *STRING_COLS,
        *[F.when(bad(c), None).otherwise(F.col(c)).alias(c) for c in feat_cols],
        "source_file", "row_hash", "n_nonfinite_repaired")

    # 5. Labels, day (from file name), timestamp
    df = (typed
          .withColumn("label", F.trim(F.regexp_replace("label", r"[^ -~]+", "-")))
          .withColumn("label_binary", F.when(F.col("label") == "BENIGN", 0).otherwise(1))
          .withColumn("day", F.regexp_extract("source_file", r"(Monday|Tuesday|Wednesday|Thursday|Friday)", 1))
          .withColumn("ts", F.expr("try_to_timestamp(timestamp, 'M/d/yyyy H:mm')")))

    # 6. Reject rules, then duplicates (kept row is deterministic)
    all_blank = reduce(lambda a, b: a & b,
                       [(F.col(c).isNull() | (F.col(c) == "")) for c in STRING_COLS])
    reason = (F.when(all_blank, "blank_row")
               .when(F.col("label").isNull() | (F.col("label") == ""), "missing_label")
               .when(F.col("flow_id").isNull() | (F.col("flow_id") == ""), "missing_flow_id")
               .when(F.col("flow_duration") < 0, "negative_flow_duration"))
    df = df.withColumn("reject_reason", reason)
    w = Window.partitionBy(F.when(F.col("reject_reason").isNull(), F.col("row_hash"))) \
              .orderBy("source_file", "flow_id")
    df = (df.withColumn("_rn", F.row_number().over(w))
            .withColumn("reject_reason", F.coalesce("reject_reason", F.when(F.col("_rn") > 1, F.lit("duplicate"))))
            .drop("_rn"))

    # 7. Stage once, so all counts come from the same computation
    stage = f"{silver_dir}/_staging/{run_id}"
    df.write.format("delta").mode("overwrite").save(stage)
    st = spark.read.format("delta").load(stage)
    total = st.count()
    rej = st.filter("reject_reason is not null")
    acc = st.filter("reject_reason is null")
    reasons = {r["reject_reason"]: r["count"] for r in rej.groupBy("reject_reason").count().collect()}
    n_rej = sum(reasons.values())
    n_acc = total - n_rej

    # 8. Quality gates
    if total == 0:
        failures.append("no rows read")
    if raw_count != total:
        failures.append(f"row accounting mismatch: read {raw_count}, staged {total}")
    n_blank = reasons.get("blank_row", 0)
    n_unexpected = n_rej - n_blank
    if total and n_unexpected / total > MAX_UNEXPECTED_REJECT_RATE:
        failures.append(f"unexpected reject rate {n_unexpected / total:.2%} above {MAX_UNEXPECTED_REJECT_RATE:.0%}")
    if total and n_blank / total > MAX_BLANK_ROW_RATE:
        failures.append(f"blank row rate {n_blank / total:.2%} above {MAX_BLANK_ROW_RATE:.0%}")
    classes = {r[0] for r in acc.select("label_binary").distinct().collect()}
    if classes != {0, 1}:
        failures.append(f"accepted rows must contain both classes, found {sorted(classes)}")

    # 9. Publish only if every gate passed
    status = "FAILED" if failures else "SUCCESS"
    if not failures:
        out_cols = [c for c in acc.columns if c != "reject_reason"]
        (acc.select(*out_cols).withColumn("etl_run_id", F.lit(run_id))
            .write.format("delta").mode("overwrite").option("overwriteSchema", "true")
            .save(f"{silver_dir}/flows"))
        (rej.withColumn("etl_run_id", F.lit(run_id))
            .write.format("delta").mode("overwrite").option("overwriteSchema", "true")
            .save(f"{silver_dir}/rejects"))
    dbutils.fs.rm(stage, True)
    log_run(run_id, status, input_dir, raw_count, n_acc, n_rej, reasons, failures)

    stats = dict(run_id=run_id, status=status, rows_in=raw_count, accepted=n_acc, rejected=n_rej, reasons=reasons)
    print(stats)
    if failures:
        raise Exception("QUALITY GATE FAILED, nothing published: " + "; ".join(failures))
    return stats

# COMMAND ----------
# MAGIC %md
# MAGIC ## Run 1: full dataset, expected SUCCESS (about 2.8M rows read)

# COMMAND ----------

run1 = run_etl(RAW_V1, SILVER, "run1")

# COMMAND ----------
# MAGIC %md
# MAGIC ## Run 2: safe rerun. Same input, expected same counts, silver overwritten not duplicated

# COMMAND ----------

run2 = run_etl(RAW_V1, SILVER, "rerun")
silver_rows = spark.read.format("delta").load(f"{SILVER}/flows").count()
print("silver rows:", silver_rows, "| equals accepted:", silver_rows == run2["accepted"],
      "| same as run1:", run1["accepted"] == run2["accepted"])

# COMMAND ----------
# MAGIC %md
# MAGIC ## Run 3: controlled quality failure on a separate test input (30% of labels blanked)

# COMMAND ----------

src = (spark.read.option("header", True).option("encoding", "ISO-8859-1")
       .csv(f"{RAW_V1}/Monday-WorkingHours.pcap_ISCX.csv").limit(2000))
label_col = src.columns[-1]
bad_input = src.withColumn(label_col, F.when(F.rand(seed=7) < 0.3, F.lit("")).otherwise(F.col(label_col)))
bad_input.coalesce(1).write.mode("overwrite").option("header", True).csv(RAW_TEST)

try:
    run_etl(RAW_TEST, SILVER_TEST, "badtest", manifest_check=False)
except Exception as e:
    print("EXPECTED FAILURE:", e)

try:
    dbutils.fs.ls(f"{SILVER_TEST}/flows")
    print("PROBLEM: flows published from bad input")
except Exception:
    print("OK: nothing published to", SILVER_TEST)

# COMMAND ----------
# MAGIC %md
# MAGIC ## Evidence: run log, labels per day, row accounting

# COMMAND ----------

display(spark.table(f"{CATALOG}.{SCHEMA}.etl_runs").orderBy("finished_at"))

# COMMAND ----------

flows = spark.read.format("delta").load(f"{SILVER}/flows")
display(flows.groupBy("day", "label").count().orderBy("day", "label"))

# COMMAND ----------

display(spark.read.format("delta").load(f"{SILVER}/rejects").groupBy("reject_reason").count())

# COMMAND ----------
# MAGIC %md
# MAGIC ## Evidence: label counts per day as plain text (one screenshot)

# COMMAND ----------

flows = spark.read.format("delta").load(f"{SILVER}/flows")
rows = flows.groupBy("day", "label").count().orderBy("day", "label").collect()
for r in rows:
    print(f"{r['day']:<10} {r['label']:<32} {r['count']:>10,}")
print("TOTAL", f"{sum(r['count'] for r in rows):,}")

# COMMAND ----------
# MAGIC %md
# MAGIC ## Register silver in Unity Catalog
# MAGIC An external table needs an external location on the storage account, which this workspace does not have for the account.
# MAGIC If that is refused, a managed Delta copy is created instead. 04_features and 03_eda read this table.

# COMMAND ----------

FLOWS = f"{SILVER}/flows"
try:
    spark.sql(f"CREATE TABLE IF NOT EXISTS {CATALOG}.{SCHEMA}.silver_flows USING DELTA LOCATION '{FLOWS}'")
    print("external table registered")
except Exception as e:
    print("external failed:", str(e)[:200])
    spark.read.format("delta").load(FLOWS).write.mode("overwrite").saveAsTable(f"{CATALOG}.{SCHEMA}.silver_flows")
    print("managed table created")
display(spark.sql(f"SELECT COUNT(*) AS rows FROM {CATALOG}.{SCHEMA}.silver_flows"))
