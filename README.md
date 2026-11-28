# DSAI3202 Project: Cloud-based detection of malicious network flows (CIC-IDS2017)

Nuzra Fatima (60306303), DSAI3202 Fall 2026, solo project.
Submitted versions: Git tag `phase1-submission` (Phase 1, data pipeline) and Git tag `phase2-submission` (Phase 2, model and endpoint).

Phase 2 sections: [Model and evaluation](#model-and-evaluation), [Traceability and deployment](#traceability-and-deployment), [Verification and resource use](#verification-and-resource-use), [Run Phase 2](#run-phase-2-step-by-step).

More detail is in [docs/lineage.md](docs/lineage.md) (schema and lineage), [docs/eda_findings.md](docs/eda_findings.md) (EDA) and [docs/feature_spec.md](docs/feature_spec.md) (features).

## Project and hypothesis

The project classifies network flows from CIC-IDS2017 as benign or malicious. A SOC analyst would use the result to decide which flows to flag, investigate or block. Missed attacks and false alarms both cost something, so I report both.

- **Target:** `label_binary` (BENIGN = 0, any attack = 1). The original `label` stays in the data for per-family checks.
- **Baseline plan for Phase 2:** Logistic Regression (scaled features, class weights) against Random Forest, using the same day-based split, with an always-benign classifier as a reference. Train on Monday to Thursday, pick thresholds on validation data from those days, test on Friday.
- **Hypothesis:** on the Friday test set, Random Forest gets a Macro-F1 at least 0.05 higher than Logistic Regression and a higher attack recall at a benign false-positive rate of 1% or less. The gain should also show up for at least two of Bot, PortScan and DDoS. If the Macro-F1 gain is under 0.05, or recall at 1% FPR is not higher, the hypothesis is refuted. If a random split and the day-based split give very different results, I will look for leakage.
- **Refinements:** none. Topic, dataset and hypothesis are the same as in my submitted hypothesis document.

Two things from the Phase 1 data matter for Phase 2. Bot, DDoS and PortScan only appear on Friday, so the test measures how well the models handle attack types they never saw in training. And port numbers are left out of the features because they work as a shortcut (details below).

## Dataset and architecture

The data is the labelled-flows version of CIC-IDS2017 (`GeneratedLabelledFlows.zip`, folder `CSVs`) from the Canadian Institute for Cybersecurity: https://www.unb.ca/cic/datasets/ids-2017.html. Citation: Sharafaldin, Lashkari and Ghorbani (2018), ICISSP, pp. 108-116, https://doi.org/10.5220/0006639801080116.

| | |
|---|---|
| Files | 8 CSVs, 1,203 MB (1.12 GiB) uncompressed, about 270 MB zipped |
| Size | 3,119,345 rows, 85 columns (the header `Fwd Header Length` appears twice) |
| Ingestion | Batch, one-time upload. The data is static, so there is no refresh. A new version would go to `raw/cicids2017/v2/` |
| Raw copy | `raw/cicids2017/v1/` with a `manifest.json` (file name, size, SHA-256, time) |

Storage is an ADLS Gen2 account (`stdsai60306303`, Qatar Central, LRS, hierarchical namespace on):

```
raw/cicids2017/v1/*.csv, manifest.json     original files, never overwritten
silver/cicids2017/flows                    Delta, accepted rows
silver/cicids2017/rejects                  Delta, rejected rows and the reason
features/cicids2017/v1                     optional Parquet export of features_v1
```

Tables in Unity Catalog (`dsai3202_databricks.s_60306303`): `silver_flows` (a managed copy of the silver Delta files), `etl_runs` (one row per ETL run) and `features_v1`.

```mermaid
flowchart LR
    A[CIC-IDS2017 CSVs<br/>laptop] -->|01_ingest.py<br/>hash + manifest| B[(ADLS Gen2<br/>raw/v1)]
    B -->|02_etl notebook| C[(ADLS Gen2<br/>silver flows + rejects)]
    C --> D[Unity Catalog<br/>silver_flows, etl_runs]
    D -->|03_eda notebook| E[EDA findings]
    D -->|04_features notebook| F[Unity Catalog<br/>features_v1]
    F -->|05_export_snapshot<br/>Delta v3, written once| G[(ADLS Gen2<br/>features/v1_delta3)]
    G -->|data asset<br/>cicids2017-features:1| H[Azure ML job<br/>06_train.py: LR vs RF]
    H -->|register| I[Model registry<br/>cicids-flow-classifier]
    I -->|04_deploy| J[Managed online endpoint<br/>cicids-60306303 / blue]
    K[Azure Databricks<br/>single-node cluster] --- C
```

| Service | What it does here |
|---|---|
| Azure Data Lake Storage Gen2 | Holds the raw, silver and feature data |
| Azure Databricks (workspace `dsai3202-databricks`) | Runs the ETL, EDA and feature notebooks on a single-node cluster (4 cores, 16 GB) |
| Unity Catalog | Registered tables, schemas, permissions and lineage |
| Azure Machine Learning (Phase 2) | Data asset, environment, training job (compute cluster), model registry, managed online endpoint |

## Run the pipeline

**What you need**
- The course Azure subscription (`UDST-CCIT-DSAI3202-2`) and a resource group (mine is `rg-dsai3202-nuzra-60306303`).
- A storage account made in the portal (Storage accounts > Create): Qatar Central, Standard, LRS, primary service Azure Data Lake Storage Gen2, and on the Advanced tab **Enable hierarchical namespace**. Then add the containers `raw`, `silver` and `features`, and copy a connection string from Access keys. Never commit it.
- Access to the Databricks workspace and a Unity Catalog schema you can write to. The workspace and the catalog `dsai3202_databricks` come from the course; the schema `s_60306303` is mine.
- Python 3.10 or newer on your computer for ingestion (`pip install -r requirements.txt`). The notebooks use the pyspark, pandas and numpy that come with the cluster.

Role assignments were blocked on this subscription, so I used the storage account key. It is not in the repository. Ingestion reads it from an environment variable, and the notebooks take it from one cell that I clear after running it. I will rotate the key after grading.

**Steps**
1. Download `GeneratedLabelledFlows.zip` from the link above and unzip it (folder `TrafficLabelling`, 8 CSVs).
2. Ingest. Run it twice; the second run should skip every file.
   ```
   $env:AZURE_STORAGE_CONNECTION_STRING="<connection string>"   # PowerShell (cmd: set AZURE_STORAGE_CONNECTION_STRING=...)
   python src/01_ingest.py --src "<path to TrafficLabelling>"
   ```
3. Create a Databricks cluster: single node, Standard_D4ds_v5, terminate after 15 minutes ([docs/cluster_config.png](docs/cluster_config.png), [docs/cluster.json](docs/cluster.json)).
4. Import `src/02_etl.py`, `src/03_eda.py` and `src/04_features.py` into the workspace (Create > Import) and attach them to the cluster.
5. `02_etl`: paste the storage key into the first code cell, run it, then run the other cells in order: Run 1 (full data), Run 2 (rerun), Run 3 (controlled failure). Clear the key afterwards. The last cells show the run log and label counts and register `silver_flows`. Registering it as an external table is refused (no external location on the storage account), so a managed copy is created instead.
6. `03_eda`: run all cells. It reads the registered table, so no key is needed.
7. `04_features`: run all cells. No key is needed except for the last, optional cell that exports Parquet.

## Results and features

**Ingestion** ([run 1](docs/ingest_run1.txt), [run 2](docs/ingest_run2.txt), [manifest](docs/manifest.json), [portal view](docs/raw_layout.png))

The first run uploaded all 8 files (`uploaded=8 skipped=0`). The second run skipped all 8 because the hashes were already in the manifest (`uploaded=0 skipped=8`), so nothing in raw is duplicated or overwritten. If a file changes under the same version, the script stops.

**ETL** (`src/02_etl.py`, results in the `etl_runs` table, [screenshot](docs/etl_runlog.png))

The steps run in this order: check the manifest, read the files as text (ISO-8859-1), clean the column names, cast types, turn inf/NaN into null, normalise labels, flag rejects and exact duplicates, check the row counts, run the quality gates, and publish only if every gate passes.

| Run ID | What it was | Rows in | Accepted | Rejected | Result |
|---|---|---|---|---|---|
| 20261120T161514-run1 | First run, 5% reject limit | 3,119,345 | 2,830,425 | 288,920 | Failed (9.26% rejected), nothing published |
| 20261120T162055-run1 | Full run, revised gates | 3,119,345 | 2,830,425 | 288,920 | Success |
| 20261120T162541-rerun | Rerun, same input | 3,119,345 | 2,830,425 | 288,920 | Success, same counts, silver overwritten not duplicated ([screenshot](docs/etl_run2.png)) |
| 20261120T162935-badtest | Test input in `raw/cicids2017/_test_bad` | 2,000 | 1,367 | 633 | Failed on purpose, nothing published ([screenshot](docs/etl_badtest.png)) |

Rejected rows in the full run: 288,602 blank rows, 203 duplicates and 115 with a negative flow duration.

Publishing stops if the manifest does not match the files, a required column is missing, the row counts do not add up, unexpected rejects go above 1% of rows, blank rows go above 15%, or the accepted rows do not contain both classes.

The first run failed because the original gate was a single 5% reject limit, and the 288,602 blank rows (9.26%) tripped it. Those blank rows are a known problem in these files, so the gate now counts them separately and applies the 1% limit to the other rejects (318 rows, 0.010%). The test input is a 2,000-row copy of Monday data with 30% of the labels blanked; it fails the gate (31.65% unexpected rejects, and no attack class left).

**Catalog.** [Table list](docs/catalog_tree.png), [columns](docs/catalog_columns.png), [registration output](docs/catalog_table.png). `silver_flows` has 2,830,425 rows. The table list also shows `gold_reviews`, `silver_reviews` and `silver_reviews_demo`; those are from earlier labs and are not used in this project. Columns, keys, assumptions and the raw-to-features links are in [docs/lineage.md](docs/lineage.md).

**EDA** (`src/03_eda.py`, full write-up in [docs/eda_findings.md](docs/eda_findings.md), [label counts](docs/labels_per_day.txt)). Counts come from the full table. Correlations use a 5% random sample (seed 42, 141,314 rows).

- 557,645 of the 2,830,425 flows are attacks (19.70%). Monday to Thursday has 2,127,232 rows with 12.63% attacks. Friday has 703,193 rows with 41.09% attacks: DDoS 128,027, PortScan 158,930, Bot 1,966. None of those three appear Monday to Thursday.
- 2,863 rows (0.10%) had infinite flow rates, which come from zero-duration flows. They were set to null. 8 features are constant. The values are heavily skewed (flow_bytes_s goes up to 2.07e9, total_fwd_packets up to 219,759).
- 43 pairs of features have a correlation of 0.95 or more, and some are exact or near-duplicates.
- Risks: destination port is a shortcut (port 80 has 61.9% attacks, port 443 has 0.05%). UDP flows contain no attacks at all. `init_win_bytes_*` uses -1 when no window was seen. 35 rows have an invalid negative `min_seg_size_forward`.
- For modeling this means the data is usable if the features leave out identifiers and ports, imputation and scaling are fitted on the training split only, class weights are used, and thresholds picked on validation data are treated as optimistic. Macro-F1 should be reported next to per-family recall and false-positive rate, because the attack share differs between the training days and Friday. Bot has few rows, so its results need the counts next to them.

**Features** (`src/04_features.py`, [specification](docs/feature_spec.md))

- Table `dsai3202_databricks.s_60306303.features_v1`, Delta version 3 (version 2 is the data write at 2026-11-20 17:11 UTC, version 3 is the table comment). It has 2,830,425 rows and 41 columns: 34 flow features, one derived column (`flow_rate_missing`), and `row_hash`, `day`, `label`, `label_binary`, `split`, `feature_version`.
- The specification gives each feature's definition, type, source and whether it is available at prediction time. The features are computed over completed flows, so the endpoint would classify flows that have already finished.
- Split: `train` 1,702,249 rows (12.65% attacks), `val` 424,983 rows (12.57%, a fixed 20% of Monday to Thursday chosen by the hash of `row_hash`), `test` 703,193 rows (Friday, 41.09%).
- Leakage check: the highest correlation between a feature and the label is 0.616 and nothing goes above 0.9. The remaining leakage risks are listed in the specification: unseen test families, ports, protocol, the change in attack share, and fitting on all data.
- Limitation: the validation data comes from the training days, so thresholds picked on it will probably look better than they will on Friday.

## Phase 1 resource use

**Cluster choice.** I used one 4-core node (Standard_D4ds_v5, 16 GB, 1 DBU/h) with auto-terminate set to 15 minutes. The full ETL over 3,119,345 rows took about 3 min 51 s (the start time is in the run ID and the end time in the run log), and the rerun about 3 min 41 s, so roughly 0.06 DBU per run. I did not test a bigger cluster, since this one was fast enough. The default auto-terminate was 4,320 minutes (3 days), which could cost up to 72 DBU-hours if the cluster sat idle. At 15 minutes the most an idle period can cost is 0.25 DBU-hours, which is 288 times less. The cluster did shut itself down after 15 idle minutes while I was working. Storage is LRS, the cheapest redundancy.

**Cleanup**
1. Terminate the cluster (it also stops by itself after 15 idle minutes).
2. Delete the test data: `raw/cicids2017/_test_bad` and `silver/cicids2017_test`.
3. After grading: drop the three tables, delete the storage account `stdsai60306303`, and rotate or delete its access keys.

## Model and evaluation

**Data used.** The Phase 1 table `features_v1` at Delta version 3, exported once by `src/05_export_snapshot.py` to `features/cicids2017/v1_delta3/{train,val,test}` (Parquet) with a `manifest.json` (row counts, attack counts and an order-independent checksum of `row_hash`). The training job stops if the data it reads does not match the manifest. Split membership is the Phase 1 rule, tied to immutable data: Friday = `test`; Monday to Thursday rows with `pmod(conv(substr(row_hash,1,8),16,10),100) < 20` = `val`; the rest = `train`. No sampling of the training data (all 1,702,249 train rows; `--train_frac` exists but was left at 1.0). The random-split leakage check uses a 300,000-row random sample (seed 42).

**Features.** The 34 flow features plus `flow_rate_missing` from [docs/feature_spec.md](docs/feature_spec.md). Identifiers, ports and timestamps are excluded (shortcut and leakage risk, Phase 1 EDA). All features describe one completed flow, so they are available at prediction time and use no future or cross-flow information.

**Models** (`src/06_train.py`, seed 42 everywhere):

| Model | Why | Preprocessing (fitted on `train` only, saved inside the model) | Settings |
|---|---|---|---|
| Always-benign | Reference: what you get by flagging nothing | none | predicts 0 |
| Logistic Regression (baseline) | Simple, linear, fast, well understood; the baseline named in the hypothesis | median imputation + missing indicators, `arcsinh` (log-like transform for the heavy tails, keeps the `-1` "no TCP window" sentinel distinct from 0), standard scaling | `class_weight="balanced"`, `C` chosen on validation from {0.01, 0.1, 1} |
| Random Forest (candidate) | Learns non-linear rules and feature interactions (flag combinations, timing patterns) without scaling; robust to skewed features and outliers | median imputation + missing indicators | 100 trees, `max_depth=16`, `min_samples_leaf=10`, `max_features="sqrt"`, `max_samples=0.5`, `class_weight="balanced_subsample"` |

The forest is capped (depth 16, at least 10 rows per leaf, half the rows per tree) to keep training time, model size and endpoint memory small; this was chosen before looking at the test set.

**Validation strategy.**
- Model choices use validation only: the LR `C`, the model to deploy (highest validation Macro-F1), and two thresholds per model: the one with the best validation Macro-F1 (used for Macro-F1 and as the endpoint's decision threshold) and the lowest one with benign false-positive rate at most 1% on validation (used for "attack recall at 1% FPR").
- The Friday test split is used once, for all models, with those fixed thresholds. Test FPR at the validation 1%-FPR threshold is reported too, because the threshold can drift on new data.
- Metrics: Macro-F1 (primary), attack recall at the 1%-FPR threshold (secondary), plus precision, PR-AUC, ROC-AUC, per-family recall, benign FPR, and a bootstrap 95% interval (200 resamples) for the Macro-F1 difference.
- Leakage check from the hypothesis: the same Random Forest settings on a random 80/20 split over all days.

### Results

Generated from the saved evidence by `aml/07_report.py` (do not edit by hand):

<!-- RESULTS:START -->
Training job `frank_rocket_t72dygj8z2`, commit `123edc40cc`, data `cicids2017-features:1` (rows: train 1,702,249, val 424,983, test 703,193), seed 42, scikit-learn 1.5.2. Total job time 5.5 min.

**Model choice on validation.** LR `C` grid: C=0.01: 0.9078, C=0.1: 0.9112, C=1.0: 0.9118. Selected model (highest validation Macro-F1): **Random Forest**.

| Model | Val Macro-F1 | Threshold (Macro-F1) | Threshold (1% FPR) | **Test Macro-F1** | Test recall @ val 1%-FPR threshold | Test FPR there | Test PR-AUC |
|---|---|---|---|---|---|---|---|
| Always-benign | 0.4665 | 0.5000 | 0.5000 | **0.3707** | 0.00% | 0.00% | n/a |
| Logistic Regression | 0.9118 | 0.8210 | 0.9345 | **0.6657** | 29.51% | 0.53% | 0.8189 |
| Random Forest (selected) | 0.9968 | 0.6911 | 0.2151 | **0.4469** | 28.28% | 1.19% | 0.7966 |

**Per-family results on the Friday test set** (recall for attacks, false-positive rate for BENIGN, at each model's Macro-F1 threshold):

| Label | Rows | Logistic Regression | Random Forest |
|---|---|---|---|
| BENIGN | 414,270 | 2.03% | 0.08% |
| Bot | 1,966 | 24.92% | 0.00% |
| DDoS | 128,027 | 81.43% | 16.69% |
| PortScan | 158,930 | 0.31% | 0.07% |

**Hypothesis: REFUTED.**

| Criterion (from the hypothesis document) | Result | Met |
|---|---|---|
| RF Macro-F1 at least 0.05 above LR | RF 0.4469 vs LR 0.6657: difference -0.2188 (bootstrap 95% CI -0.2199 to -0.2176) | no |
| Higher attack recall at the 1%-FPR threshold | RF 28.28% vs LR 29.51% | no |
| Better on at least 2 of Bot, PortScan, DDoS | Bot: RF not better, PortScan: RF not better, DDoS: RF not better | no |

**Leakage check (random split vs day split, same RF settings, 300,000 sampled rows).** Random split Macro-F1 0.9949, PR-AUC 0.9992; day split (Friday) Macro-F1 0.6184, PR-AUC 0.7966 (both at threshold 0.5).

**Error slices (Random Forest, Friday test, Macro-F1 threshold):**

| Slice | Rows | Attacks | Attack recall | Benign FPR |
|---|---|---|---|---|
| TCP (protocol 6) | 514,224 | 288,916 | 7.43% | 0.14% |
| UDP (protocol 17) | 188,662 | 1 | 0.00% | 0.00% |
| zero-duration flows (flow_rate_missing=1) | 527 | 138 | 0.00% | 0.51% |
| no backward packets | 97,131 | 46,588 | 0.15% | 0.39% |

Representative errors (10 lowest-scored missed attacks, 10 highest-scored false alarms): [evidence/train/error_examples.csv](evidence/train/error_examples.csv).

**Registered model:** `cicids-flow-classifier` version **1** (training job `frank_rocket_t72dygj8z2`). Tags: `algorithm`, `git_commit`, `training_job`, `mlflow_run_id`, `data_asset`, `feature_version`, `source_delta_version`, `test_macro_f1`, `test_recall_at_1pct_fpr_thr`, `decision_threshold`, `hypothesis`, `sklearn`, `limitations`. [evidence/registered_model.json](evidence/registered_model.json)

**Deployment:** endpoint `cicids-60306303`, deployment `blue` (100% traffic), model `cicids-flow-classifier:1`, Standard_DS2_v2 x1, state Succeeded, deployed 2026-11-28T10:48 UTC. [evidence/deployment.json](evidence/deployment.json)

**Functional checks:** 10/10 passed ([evidence/functional_checks.json](evidence/functional_checks.json)).

| Case | Expected (score.py) | Got (score.py) | HTTP from endpoint | Pass |
|---|---|---|---|---|
| valid_single_record | 200 | 200 | 200 | yes |
| valid_batch_fixed_inputs | 200 | 200 | 200 | yes |
| valid_original_csv_headers_extra_fields | 200 | 200 | 200 | yes |
| valid_infinity_rates_as_in_raw_csv | 200 | 200 | 200 | yes |
| valid_bare_object_without_records | 200 | 200 | 200 | yes |
| invalid_missing_field | 400 | 400 | 424 | yes |
| invalid_non_numeric_value | 400 | 400 | 424 | yes |
| invalid_not_json | 400 | 400 | 424 | yes |
| invalid_empty_records | 400 | 400 | 424 | yes |
| invalid_too_many_records | 400 | 400 | 424 | yes |

Azure managed endpoints return a non-200 answer from `score.py` as HTTP 424 and keep the original code in the `ms-azureml-model-error-statuscode` header, so a 400 from `score.py` arrives as 424 + header 400.

**Offline vs deployed consistency:** 32 fixed inputs matched by `id`, tolerance |diff| <= 1e-06 and identical predicted class. Max |diff| = 1.11e-16, mismatches = 0 -> **PASS** (model version 1). [evidence/consistency.json](evidence/consistency.json)

**Latency (client-observed, laptop, sequential HTTPS calls (requests.Session)):** single record p50 40.1 ms, p95 42.8 ms (target <= 500 ms: met); 100-record batch p50 52.8 ms, p95 62.8 ms (target <= 2000 ms: met), about 1838.2 records/s. [evidence/latency.json](evidence/latency.json)

<!-- RESULTS:END -->

### Hypothesis outcome and limitations

**Outcome: REFUTED.** On the Friday test set the Random Forest reached Macro-F1 0.447 versus 0.666 for Logistic Regression (difference -0.219, bootstrap 95% CI -0.220 to -0.218). Its attack recall at the validation 1%-FPR threshold was slightly lower (28.3% vs 29.5%), and it was not better on any of Bot, PortScan or DDoS, so none of the three criteria were met. On validation (Monday to Thursday, the same attack families as training) the forest was almost perfect (Macro-F1 0.997 vs 0.912), which is why it was selected and deployed. On Friday's unseen families it gives low attack probabilities, so its validation threshold (0.69) flags only 7.4% of attacks (DDoS 16.7%, Bot 0%), while the smoother linear score of Logistic Regression transferred better (DDoS 81%, Bot 25%). Neither model detects PortScan (at most 0.3% recall): these are short TCP probes, often with no backward packets, that look like benign failed connections (the "no backward packets" slice has 0.15% recall). The random split reaches Macro-F1 0.995 versus 0.618 on the day split; since every row is unique by `row_hash` and the gap matches the drop on unseen families, I attribute it to unseen attack types (a random split lets the model see Friday attacks) rather than to row leakage. The forest's 1%-FPR threshold produced 1.19% FPR on Friday, showing that thresholds drift on new data. As planned, the deployed model was chosen on validation and was not changed after seeing the test results.

Limitations:
- Bot, PortScan and DDoS appear only on Friday, so the test measures detection of **unseen attack types**; results on known attack types would be higher.
- Validation comes from the same days as training, so thresholds chosen on it can be optimistic on Friday (the Friday FPR at the "1%" threshold shows how much).
- Attack share is 12.6% in training days and 41.1% on Friday; F1 depends on that share. Bot has only 1,966 test rows.
- One lab network recorded in 2017, with known label errors in CIC-IDS2017; protocol is a partial shortcut (no UDP attacks).
- The endpoint classifies **completed** CICFlowMeter flows, not packets in real time.

## Traceability and deployment

| Item | Value | Where it is recorded |
|---|---|---|
| Code | Git commit of this repo (passed to the job as `--git_commit`) | job tag `git_commit`, model tag `git_commit`, `model_meta.json` |
| Data | `cicids2017-features:1` -> `azureml://datastores/cicids_features/paths/cicids2017/v1_delta3/` (written once with `errorifexists`, never replaced; a new snapshot would be `v1_delta4` and data asset version 2) | data asset tags (source table, Delta version 3, split rule), `manifest.json` |
| Features | `features_v1`, Delta version 3, 35 inputs | model tags `feature_version`, `source_delta_version` |
| Environment | `cicids-env:1` ([env/conda.yaml](env/conda.yaml): Python 3.10, scikit-learn 1.5.2, numpy 1.26.4, pandas 2.2.3), used for **both** training and serving | job and deployment definitions |
| Training run | Azure ML job in experiment `cicids-phase2` (MLflow run ID logged) | model tags `training_job`, `mlflow_run_id` |
| Parameters, seeds | seed 42, LR grid, RF settings, thresholds | `model_meta.json`, MLflow params, [evidence/train/metrics.json](evidence/train/metrics.json) |
| Model | `cicids-flow-classifier`: `model.joblib` (one scikit-learn Pipeline = imputer + transforms + model, so preprocessing is never separated from the model) and `model_meta.json` (feature order, thresholds, lineage, versions, limitations) | [evidence/registered_model.json](evidence/registered_model.json) |
| Deployed version | endpoint `cicids-60306303`, deployment `blue`, 100% traffic; every response includes `model_version` | [evidence/deployment.json](evidence/deployment.json) |

### Input contract

`POST <scoring URI>` with headers `Content-Type: application/json` and `Authorization: Bearer <endpoint key>`.

The endpoint accepts **raw flow records as produced by CICFlowMeter** (one row of a CIC-IDS2017 CSV), not pre-scaled features. It applies the same cleaning as Phase 1 itself (`Infinity`/`NaN` -> missing, negative `min_seg_size_forward` -> missing, `flow_rate_missing` computed from `flow_bytes_s`), and the saved pipeline does the imputation and scaling.

Body: `{"records": [ {...}, {...} ]}` with 1 to 1000 records, or one record object on its own. Each record needs these 34 fields (snake_case names, or the original CSV headers such as `" Flow Duration"` or `"Flow Bytes/s"`, which are normalised with the Phase 1 `clean_names` rule):

`flow_duration, total_fwd_packets, total_backward_packets, total_length_of_fwd_packets, total_length_of_bwd_packets, flow_bytes_s, flow_packets_s, fwd_packets_s, bwd_packets_s, fwd_packet_length_max, fwd_packet_length_mean, bwd_packet_length_max, bwd_packet_length_mean, packet_length_mean, packet_length_std, down_up_ratio, flow_iat_mean, flow_iat_std, flow_iat_max, fwd_iat_mean, bwd_iat_mean, syn_flag_count, ack_flag_count, fin_flag_count, psh_flag_count, urg_flag_count, rst_flag_count, init_win_bytes_forward, init_win_bytes_backward, act_data_pkt_fwd, min_seg_size_forward, active_mean, idle_mean, protocol`

| Rule | Behaviour |
|---|---|
| Types | number or numeric string; `null`, `"NaN"`, `"Infinity"` = missing (imputed with the training median) |
| `id` (optional) | any string, echoed back; default is the record's position |
| Extra fields (IPs, ports, `Label`, other CSV columns) | ignored and listed in `ignored_fields` |
| Missing field, non-numeric value, invalid JSON, empty list, more than 1000 records | `score.py` returns **400** `{"error": ..., "details": [...]}`, nothing is scored. Azure managed endpoints pass any non-200 answer on as HTTP **424** with header `ms-azureml-model-error-statuscode: 400` and the same error body |
| Unexpected server failure | `score.py` returns 500 `{"error": ...}` (arrives as 424 with header 500) |

Response (HTTP 200):

```json
{"model_name": "cicids-flow-classifier", "model_version": "1", "algorithm": "random_forest",
 "threshold": 0.43, "alert_threshold_1pct_fpr": 0.81, "n": 1, "ignored_fields": [],
 "predictions": [{"id": "r1", "attack_probability": 0.97, "prediction": 1, "label": "MALICIOUS", "alert_1pct_fpr": true}]}
```

`prediction`/`label` use the validation Macro-F1 threshold; `alert_1pct_fpr` uses the stricter validation 1%-FPR threshold (fewer false alarms). Examples: [samples/valid_single.json](samples/valid_single.json), [samples/fixed_inputs.json](samples/fixed_inputs.json). To score rows of an original CIC-IDS2017 CSV: `python aml/call_endpoint.py --csv rows.csv`.

### Deployment configuration

[aml/04_deploy.py](aml/04_deploy.py): managed online endpoint `cicids-60306303` (key auth), deployment `blue`, model `cicids-flow-classifier:<version>`, environment `cicids-env:1`, scoring script [deploy/score.py](deploy/score.py), `Standard_DS2_v2` x 1 instance, default request settings. Resource names are in [aml/common.py](aml/common.py).

### Run Phase 2 (step by step)

Prerequisites: Phase 1 done; an Azure ML workspace in `rg-dsai3202-nuzra-60306303`; its `config.json` (workspace Overview page > *Download config.json*) saved in the repo root (git-ignored); Python 3.10+; `pip install -r aml/requirements.txt`; `az login` (or a browser sign-in opens automatically).

| Step | Command / action | Time |
|---|---|---|
| 1 | Databricks: import and run `src/05_export_snapshot.py` (paste the storage key in cell 1, clear it after) | ~3 min |
| 2 | `$env:AZURE_STORAGE_CONNECTION_STRING="<connection string>"` then `python aml/01_setup.py` (datastore, data asset, environment, compute) | ~2 min |
| 3 | Commit and push, then `python aml/02_train.py` (environment image builds on first use) | ~20-30 min |
| 4 | `python aml/03_register.py` (downloads the report to `evidence/train/`, registers the model) | ~1 min |
| 5 | `python aml/04_deploy.py` | ~10-15 min |
| 6 | `python aml/05_validate.py` (functional, consistency and latency evidence) | ~1 min |
| 7 | `python aml/07_report.py` (fills the results tables above), commit `evidence/`, tag `phase2-submission` | - |
| Demo | `python aml/call_endpoint.py samples/valid_single.json` or `--csv <file>` | seconds |

`evidence/state.json` passes the job name and model version between steps.

**Redeploy** (after cleanup, before the D2L window or the presentation): `python aml/04_deploy.py` then `python aml/05_validate.py`. The registered model, environment and data asset are kept, so nothing is retrained.

**Cleanup:** `python aml/06_cleanup.py` deletes the endpoint (the only resource billed while idle). `python aml/06_cleanup.py --all` also deletes the compute cluster. After grading: delete the Azure ML workspace, the storage account `stdsai60306303` (rotate its keys first) and the Databricks tables.

**Access.** The repository is public. The instructor can view the Azure resources through the course subscription. No keys are in the repository or its history (the notebooks contain only `PASTE_KEY_HERE`; `config.json` and `.env` are git-ignored).

## Verification and resource use

The results of `aml/05_validate.py` are in the Results section above and in `evidence/`:

- **Functional checks** ([evidence/functional_checks.json](evidence/functional_checks.json)): 5 valid cases (single record, the fixed batch, original CSV headers with extra columns, `Infinity` rates, a bare object) must return 200; 5 invalid cases (missing field, non-numeric value, not JSON, empty list, 1,001 records) must get 400 from `score.py` (delivered by Azure as HTTP 424 with header `ms-azureml-model-error-statuscode: 400`). Each case stores the request, status, response and model version.
- **Offline vs deployed consistency** ([evidence/consistency.json](evidence/consistency.json)): the training job reloads the *saved* `model.joblib` and scores fixed inputs (5 rows per Friday label and 1 per other label, chosen by smallest `row_hash`). The same file is sent to the endpoint. Rows are matched by `id`; a row passes if the predicted class is identical and |probability difference| <= 1e-6. Both sides use the same environment, so differences should be 0.
- **Performance** ([evidence/latency.json](evidence/latency.json)): targets are p95 <= 500 ms for one record and <= 2,000 ms for 100 records, measured from my laptop (client-observed, includes the network), 50 single calls and 10 batch calls after 3 warm-up calls.

**Cost and performance choice.** Serving uses one `Standard_DS2_v2` instance (2 vCPU, 7 GB), the smallest general-purpose size offered for managed endpoints, because the model is a few hundred trees at most and one flow takes milliseconds to score; batching up to 1000 records per call raises throughput without more instances. Training uses a `Standard_DS3_v2` cluster (4 vCPU, 14 GB) with `min_instances=0` and a 120-second idle scale-down, so it costs nothing between jobs. The endpoint is billed for every hour it exists, even idle, so it is deleted between the graded windows and redeployed from the registered model with one command. No autoscaling: one instance meets the latency target for a demo load.

## Contributions and reused code

**Contributions.** This is a solo project. I ran every step of Phase 1 and Phase 2 in my own resource group of the course subscription.

**Reused code and adaptations.** No lab code or data was reused. Knowledge and methods from Lab-3 to Lab-7 (hash manifest and safe re-ingestion, reject reasons with balanced row accounting, quality gates before publishing, versioned features with a leakage check) were applied to the CIC-IDS2017 dataset. The four code files (`src/01_ingest.py`, `src/02_etl.py`, `src/03_eda.py`, `src/04_features.py`) were drafted with the help of AI (Claude). The AI use section below covers what I asked, what it returned and what I changed.

Phase 2: no lab code was copied. The Azure ML SDK v2 pattern from Lab 10 (environment, command job, model registration, managed online endpoint with a `score.py`) was adapted to this project: my own data asset and snapshot, the day-based split, threshold selection on validation, hypothesis test, input validation in `score.py`, and the consistency and latency checks. The Phase 2 files (`src/05_export_snapshot.py`, `src/06_train.py`, `deploy/score.py`, `aml/*.py`, `env/conda.yaml`) were drafted with the help of AI (Claude), see below.

## AI use

| Tool | What I asked | What it returned | What I changed |
|---|---|---|---|
| ChatGPT | Ideas for a cloud-based AI project | CIC-IDS2017 attack detection with Logistic Regression and Random Forest | Refined it into a testable hypothesis with a day-based split |
| Claude | Dataset and project ideas for my CV | Backblaze Drive Stats | Rejected it and chose CIC-IDS2017 |
| Claude (Phase 1 session) | Help to draft the four code files (`01_ingest.py`, `02_etl.py`, `03_eda.py`, `04_features.py`) and the documentation for my Phase 1 pipeline on my hypothesis: ingestion, ETL with quality gates, catalog registration, EDA, features | Code for `01_ingest.py`, `02_etl.py`, `03_eda.py`, `04_features.py`, the feature specification, EDA write-up, this README and the lineage document, plus portal and troubleshooting instructions |I independently configured the Azure resources, implemented, executed and validated all pipeline stages, verified outputs and debugged errors in the initially drafted code. After the first ETL run failed due to blank rows, I redesigned the quality gates, excluded port-related fields from the feature set, implemented sentinel and invalid-value handling, and converted 35 invalid `min_seg_size_forward` values to null. I also refined the ETL validation logic, checked catalog registration, EDA and engineered features, and updated the documentation and lineage to reflect the final implementation. Claude was used only to assist with the initial drafting of code and documentation.|
| Claude (Phase 2 session) | Used Claude to review and verify the correctness of my Phase 2 code, including snapshot export, model training/evaluation, scoring script and input contract, Azure ML setup, registration, deployment, validation and cleanup scripts | Verification and feedback on code correctness, logic and implementation across the Phase 2 workflow | I independently implemented and executed the Phase 2 workflow, including snapshot export, model training and evaluation, model registration, endpoint deployment and validation. I checked the outputs at each stage, troubleshot and corrected implementation issues, verified the endpoint against offline predictions, tested valid and invalid inputs, measured latency, reviewed the model evaluation results and documented the hypothesis outcome. Claude was used primarily as a verification tool to check the correctness of my implementation, not as the primary author of my code.|
