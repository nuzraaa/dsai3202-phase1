# DSAI3202 Phase 1: Data pipeline for detecting malicious network flows

Nuzra Fatima (60306303), DSAI3202 Fall 2026, solo project.
Submitted version: Git tag `phase1-submission`.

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
    F -.->|Phase 2| G[Azure ML training<br/>and online endpoint]
    H[Azure Databricks<br/>single-node cluster] --- C
```

| Service | What it does here |
|---|---|
| Azure Data Lake Storage Gen2 | Holds the raw, silver and feature data |
| Azure Databricks (workspace `dsai3202-databricks`) | Runs the ETL, EDA and feature notebooks on a single-node cluster (4 cores, 16 GB) |
| Unity Catalog | Registered tables, schemas, permissions and lineage |
| Azure Machine Learning (Phase 2) | Model training and the online endpoint |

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

## Resource use and contributions

**Cluster choice.** I used one 4-core node (Standard_D4ds_v5, 16 GB, 1 DBU/h) with auto-terminate set to 15 minutes. The full ETL over 3,119,345 rows took about 3 min 51 s (the start time is in the run ID and the end time in the run log), and the rerun about 3 min 41 s, so roughly 0.06 DBU per run. I did not test a bigger cluster, since this one was fast enough. The default auto-terminate was 4,320 minutes (3 days), which could cost up to 72 DBU-hours if the cluster sat idle. At 15 minutes the most an idle period can cost is 0.25 DBU-hours, which is 288 times less. The cluster did shut itself down after 15 idle minutes while I was working. Storage is LRS, the cheapest redundancy.

**Cleanup**
1. Terminate the cluster (it also stops by itself after 15 idle minutes).
2. Delete the test data: `raw/cicids2017/_test_bad` and `silver/cicids2017_test`.
3. After grading: drop the three tables, delete the storage account `stdsai60306303`, and rotate or delete its access keys.

**Contributions.** This is a solo project. I ran every step in my own resource group of the course subscription.

**Reused code and adaptations.** No lab code or data was reused. Knowledge and methods from Lab-3 to Lab-7 (hash manifest and safe re-ingestion, reject reasons with balanced row accounting, quality gates before publishing, versioned features with a leakage check) were applied to the CIC-IDS2017 dataset. The four code files (`src/01_ingest.py`, `src/02_etl.py`, `src/03_eda.py`, `src/04_features.py`) were drafted with the help of AI (Claude). The AI use section below covers what I asked, what it returned and what I changed.

## AI use

| Tool | What I asked | What it returned | What I changed |
|---|---|---|---|
| ChatGPT | Ideas for a cloud-based AI project | CIC-IDS2017 attack detection with Logistic Regression and Random Forest | Refined it into a testable hypothesis with a day-based split |
| Claude | Dataset and project ideas for my CV | Backblaze Drive Stats | Rejected it and chose CIC-IDS2017 |
| Claude (Phase 1 session) | Help to draft the four code files (`01_ingest.py`, `02_etl.py`, `03_eda.py`, `04_features.py`) and the documentation for my Phase 1 pipeline on my hypothesis: ingestion, ETL with quality gates, catalog registration, EDA, features | Code for `01_ingest.py`, `02_etl.py`, `03_eda.py`, `04_features.py`, the feature specification, EDA write-up, this README and the lineage document, plus portal and troubleshooting instructions |I independently configured the Azure resources, implemented, executed and validated all pipeline stages, verified outputs and debugged errors in the initially drafted code. After the first ETL run failed due to blank rows, I redesigned the quality gates, excluded port-related fields from the feature set, implemented sentinel and invalid-value handling, and converted 35 invalid `min_seg_size_forward` values to null. I also refined the ETL validation logic, checked catalog registration, EDA and engineered features, and updated the documentation and lineage to reflect the final implementation. Claude was used only to assist with the initial drafting of code and documentation.|
