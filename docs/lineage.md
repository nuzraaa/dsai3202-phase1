# Lineage, schema and assumptions

## Lineage (raw to features)

| Step | Code | Input | Output | Identified by |
|---|---|---|---|---|
| 1 Ingest | `src/01_ingest.py` | 8 CSVs from `GeneratedLabelledFlows.zip` | `abfss://raw@stdsai60306303.dfs.core.windows.net/cicids2017/v1/*.csv` and `manifest.json` | SHA-256 per file in the manifest |
| 2 ETL | `src/02_etl.py` | raw `v1` | `silver/cicids2017/flows` (Delta, accepted rows), `silver/cicids2017/rejects` (Delta, rejected rows with `reject_reason`), table `etl_runs` | `etl_run_id` column on every silver and reject row; run IDs in `etl_runs` |
| 3 Register | `02_etl.py` (last cells) | silver Delta files | `dsai3202_databricks.s_60306303.silver_flows` (managed copy; external table refused: no external location) | Delta table history |
| 4 EDA | `src/03_eda.py` | `silver_flows`, `etl_runs` | printed findings, `docs/eda_findings.md` | notebook version in Git |
| 5 Features | `src/04_features.py` | `silver_flows` | `dsai3202_databricks.s_60306303.features_v1` (Delta version 3) | `feature_version = v1`, Delta version |

```
CSV (8 files) -> raw/cicids2017/v1 + manifest -> [ETL + gates] -> silver/flows -> silver_flows -> [features] -> features_v1
                                                              \-> silver/rejects
                                                              \-> etl_runs (run log)
```

Unity Catalog also records table-level lineage for the notebook reads and writes (Catalog > table > Lineage).

## silver_flows: 92 columns

| Column(s) | Type | Meaning |
|---|---|---|
| `row_hash` | string | SHA-256 of all 85 source columns. **Primary key** of silver (unique among accepted rows) |
| `flow_id`, `source_ip`, `destination_ip`, `timestamp` | string | Source identifiers. `flow_id` is **not unique** (the same 5-tuple repeats over time), so it is not a key. Excluded from model features |
| `source_port`, `destination_port`, `protocol` | double | Ports and IP protocol number |
| 77 flow measurements (for example `flow_duration`, `total_fwd_packets`, `flow_bytes_s`) | double | CICFlowMeter features; names lower-cased with non-alphanumerics replaced by `_` |
| `label` | string | Original label, text normalised (non-ASCII dash replaced by `-`) |
| `label_binary` | int | 0 = BENIGN, 1 = any attack |
| `day` | string | Weekday taken from the source file name |
| `ts` | timestamp | Parsed `timestamp` (`M/d/yyyy H:mm`); null if unparsable. Not used as a feature |
| `source_file` | string | Source CSV name |
| `n_nonfinite_repaired` | int | Number of inf/NaN values set to null in the row |
| `etl_run_id` | string | Run that produced the row |

## features_v1: 41 columns

Key `row_hash`. 34 raw features, `flow_rate_missing`, `label`, `label_binary`, `day`, `split`, `feature_version`. Definitions, types, sources and availability: [feature_spec.md](feature_spec.md).

## etl_runs

`run_id`, `status`, `input_dir`, `rows_in`, `rows_accepted`, `rows_rejected`, `reject_reasons` (JSON), `gate_failures`, `finished_at`. Key: `run_id`.

## Assumptions

1. Files are read as ISO-8859-1 text because the label column contains a non-UTF-8 dash in the Web Attack labels. All columns are read as strings first, then cast, so a bad value becomes null instead of stopping the job.
2. Numeric casting uses `try_cast`: invalid text becomes null. Infinite and NaN values become null and are counted per row.
3. Rows where every identifier and the label are empty are `blank_row` rejects. They are an artefact of the labelled-flow files and are counted separately from data-quality rejects.
4. A row with a missing label, a missing Flow ID or a negative `flow_duration` is rejected. Exact duplicates (same hash across all source columns) are rejected after the first occurrence, ordered by `source_file`, `flow_id`.
5. `day` comes from the file name. Source labels are used as they are; the known label errors of CIC-IDS2017 are not corrected.
6. Raw data is never modified. Silver is rebuilt (overwritten) from raw on each successful run, so a rerun cannot duplicate rows.
7. Nothing is published unless all quality gates pass: manifest and file sizes match, 8 files present, required columns present, input row count equals staged count, unexpected rejects at most 1%, blank rows at most 15%, both classes present in accepted rows.
8. Feature scaling, imputation and selection are not done in Phase 1; they are fitted on the training split in Phase 2.
