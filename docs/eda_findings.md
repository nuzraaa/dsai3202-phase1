# EDA findings (CIC-IDS2017, silver_flows)

Population counts use the full table (2,830,425 rows). Correlations use a 5% random sample, seed 42
(141,314 rows, 72 columns after removing zero-variance ones). Notebook: `src/03_eda.py`.

## Population and row accounting
- Read 3,119,345 rows from 8 CSVs. Accepted 2,830,425 (90.74%). Rejected 288,920.
- Rejected: 288,602 blank rows (9.25%, a known artefact of the labelled-flow files), 203 duplicates, 115 negative flow durations. Unexpected rejects: 318 rows (0.010%).
- Run log (`etl_runs`): run 1 FAILED a first 5% reject gate because blank rows were counted as rejects; the gate was redesigned to treat blank rows separately and cap unexpected rejects at 1%. Then SUCCESS, a SUCCESS rerun with identical counts, and a FAILED run on the controlled bad input (31.65% unexpected rejects, no attack class).

## Class balance and split
| Day | Rows | Attacks | Attack % |
|---|---|---|---|
| Monday | 529,869 | 0 | 0.00 |
| Tuesday | 445,888 | 13,835 | 3.10 |
| Wednesday | 692,665 | 252,671 | 36.48 |
| Thursday | 458,810 | 2,216 | 0.48 |
| Friday (test) | 703,193 | 288,923 | 41.09 |
| Monday-Thursday (train) | 2,127,232 | 268,722 | 12.63 |
| Overall | 2,830,425 | 557,645 | 19.70 |

- Friday attacks: DDoS 128,027, PortScan 158,930, Bot 1,966 (0.28% of Friday). **None of these families appear Monday-Thursday**, so the test set measures generalisation to unseen attack types.
- Training attacks come from 11 other families: DoS Hulk 231,072, GoldenEye 10,293, slowloris 5,796, Slowhttptest 5,499, FTP-Patator 7,938, SSH-Patator 5,897, Web Brute Force 1,507, XSS 652, Infiltration 36, SQL Injection 21, Heartbleed 11.

## Missing values, invalid values, outliers
- 2,863 rows (0.10%) had infinite flow_bytes_s and flow_packets_s (zero-duration flows). ETL set them to null (5,726 values). Highest counts: DoS Hulk 949 rows, Monday benign 434.
- 8 features are constant and are dropped: bwd_psh_flags, bwd_urg_flags, fwd/bwd avg_bytes_bulk, avg_packets_bulk, avg_bulk_rate.
- Heavy tails. flow_bytes_s: median 4.6e3, p99 1.2e7, max 2.07e9. total_fwd_packets: median 2, p99 49, max 219,759. flow_duration is capped at 1.2e8 microseconds (120 s).

## Correlation and redundancy
- 43 feature pairs have |r| >= 0.95 in the sample. Equality measured on the full table (`04_features.py`): subflow_fwd_bytes, subflow_bwd_packets, subflow_fwd_packets equal their total_* counterparts in 100% of rows, subflow_bwd_bytes in 99.995%; avg_fwd/bwd_segment_size equal the packet length means in 97.8% / 98.5%; fwd_header_length40 = fwd_header_length61 in 100% (the source CSV has this header twice); fwd_psh_flags = syn_flag_count and fwd_urg_flags = cwe_flag_count in 100%; rst_flag_count = ece_flag_count in 99.9999%. One of each pair is dropped.
- Near-duplicates (for example flow_duration vs fwd_iat_total, 0.9987) are kept only when they carry different information; Random Forest is robust to them and Logistic Regression needs regularisation.

## Data risks
- **Ports are a shortcut.** Attack rate: port 80 61.9% (618,898 rows), port 21 60.5%, port 22 36.2%; ports 443 and 53 under 0.05%. Excluded from features v1.
- **Protocol.** TCP: 1,829,236 flows, 30.5% attacks. UDP: 999,493 flows, 0% attacks. The model can learn "UDP means benign".
- **Prevalence shift.** 12.63% attacks in training days, 41.09% in the test day.
- **Sentinel and invalid values.** init_win_bytes_forward is -1 in 1,001,189 rows (the non-TCP flows) and init_win_bytes_backward is -1 in 1,441,352 rows (no TCP window seen). min_seg_size_forward has 35 invalid negative values (down to about -5.4e8), set to null in features v1.
- **Tiny classes.** Bot (1,966 test rows) will give wide confidence intervals; SQL Injection (21), Heartbleed (11) and Infiltration (36) are nearly unlearnable.
- **Monday is benign only**, so benign diversity is limited to one clean day plus the benign flows of other days.

## Readiness for modeling
The data is ready for Phase 2 with these conditions: use identifiers- and port-free features (features_v1);
fit imputation and scaling on `train` only; use class weights; choose thresholds on `val` and report them
as optimistic because validation comes from the training days; report Macro-F1 together with per-family
recall (Bot, PortScan, DDoS) and false-positive rate, because Friday's prevalence and unseen families
change F1; and report Bot results with counts. A large gap between a random split and the day-based split
is expected by design (unseen families), so leakage should be judged with the port and protocol ablations
rather than by the gap alone.
