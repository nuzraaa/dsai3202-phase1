# Feature specification: features_v1

Table: `dsai3202_databricks.s_60306303.features_v1` (Delta, built by `src/04_features.py` from `silver_flows`).
Target: `label_binary` (BENIGN = 0, any attack = 1). Original `label` is kept for per-family analysis.
Grain: one row per network flow. Key: `row_hash` (SHA-256 of the raw row).

## Availability at prediction time
All features come from CICFlowMeter and are computed over a **completed flow** (flow end or timeout, max 120 s).
They are available when the flow record is exported, not at the first packet. The deployed endpoint therefore
classifies finished flows (near-real-time, not inline blocking). No feature uses the label, the day, other flows, or future data.

## Features (34 raw + 1 derived)

| Feature | Definition | Type | Source column (silver_flows) | Why included |
|---|---|---|---|---|
| flow_duration | Flow length, microseconds | double | flow_duration | DoS and scans differ strongly in duration |
| total_fwd_packets | Packets source to destination | double | total_fwd_packets | Volume |
| total_backward_packets | Packets destination to source | double | total_backward_packets | Reply volume (scans get none) |
| total_length_of_fwd_packets | Bytes source to destination | double | total_length_of_fwd_packets | Volume |
| total_length_of_bwd_packets | Bytes destination to source | double | total_length_of_bwd_packets | Volume |
| flow_bytes_s | Bytes per second | double | flow_bytes_s | Rate; null when duration is 0 |
| flow_packets_s | Packets per second | double | flow_packets_s | Rate; null when duration is 0 |
| fwd_packets_s | Forward packets per second | double | fwd_packets_s | Rate |
| bwd_packets_s | Backward packets per second | double | bwd_packets_s | Rate |
| fwd_packet_length_max | Largest forward packet | double | fwd_packet_length_max | Payload shape |
| fwd_packet_length_mean | Mean forward packet size | double | fwd_packet_length_mean | Payload shape |
| bwd_packet_length_max | Largest backward packet | double | bwd_packet_length_max | Payload shape |
| bwd_packet_length_mean | Mean backward packet size | double | bwd_packet_length_mean | Payload shape |
| packet_length_mean | Mean packet size, both directions | double | packet_length_mean | Payload shape |
| packet_length_std | Std of packet size | double | packet_length_std | Payload variability |
| down_up_ratio | Backward / forward packet ratio | double | down_up_ratio | Asymmetry |
| flow_iat_mean | Mean gap between packets | double | flow_iat_mean | Timing |
| flow_iat_std | Std of gap between packets | double | flow_iat_std | Timing regularity (bots, brute force) |
| flow_iat_max | Longest gap between packets | double | flow_iat_max | Timing (slow DoS) |
| fwd_iat_mean | Mean forward gap | double | fwd_iat_mean | Timing |
| bwd_iat_mean | Mean backward gap | double | bwd_iat_mean | Timing |
| syn_flag_count | Packets with SYN | double | syn_flag_count | Connection setup (scans, floods) |
| ack_flag_count | Packets with ACK | double | ack_flag_count | Established traffic |
| fin_flag_count | Packets with FIN | double | fin_flag_count | Clean teardown |
| psh_flag_count | Packets with PSH | double | psh_flag_count | Data pushes |
| urg_flag_count | Packets with URG | double | urg_flag_count | Rare flag use |
| rst_flag_count | Packets with RST | double | rst_flag_count | Refused connections (scans) |
| init_win_bytes_forward | Initial forward TCP window; -1 when no window was seen (1,001,189 rows, equal to the non-TCP flows) | double | init_win_bytes_forward | Client stack fingerprint |
| init_win_bytes_backward | Initial backward TCP window; -1 when none (1,441,352 rows: non-TCP flows and TCP flows with no reply) | double | init_win_bytes_backward | Server response |
| act_data_pkt_fwd | Forward packets with payload | double | act_data_pkt_fwd | Payload presence |
| min_seg_size_forward | Smallest forward segment header; 35 invalid negative values (down to about -5.4e8) set to null | double | min_seg_size_forward | Stack fingerprint |
| active_mean | Mean active time | double | active_mean | Activity pattern |
| idle_mean | Mean idle time | double | idle_mean | Activity pattern |
| protocol | IP protocol number (6 TCP, 17 UDP) | double | protocol | Context; see leakage risk 3 |
| flow_rate_missing (derived) | 1 if flow_bytes_s was infinite in source | int | flow_bytes_s is null | Keeps the information that the flow had zero duration |

Also stored: `row_hash` (key), `day`, `label`, `label_binary`, `split`, `feature_version`.

## Split
- `test`: all Friday rows (Bot, DDoS, PortScan, benign).
- `val`: deterministic ~20% of Monday-Thursday rows (`pmod(conv(substr(row_hash,1,8),16,10),100) < 20`), used to choose thresholds.
- `train`: remaining Monday-Thursday rows.

| Split | Rows | Attacks | Attack % |
|---|---|---|---|
| train | 1,702,249 | 215,321 | 12.65 |
| val | 424,983 | 53,401 | 12.57 |
| test (Friday) | 703,193 | 288,923 | 41.09 |

Rare families are tiny in `val` (Heartbleed 4, Infiltration 5, SQL Injection 7), so per-family validation results for them are not meaningful.
Validation comes from the training days, so thresholds chosen on it are likely optimistic for the Friday test. This is a stated limitation.

## Deliberately excluded
| Excluded | Reason |
|---|---|
| flow_id, source_ip, destination_ip, timestamp | Identifiers (hypothesis). Identify hosts and times, not behaviour |
| source_port | Ephemeral port; no behavioural meaning |
| destination_port | Port 80 has 61.9% attack rate, port 21 60.5%, port 22 36.2%, ports 443 and 53 under 0.05%. In this single-network capture the port acts as a shortcut for the attack tool used. Kept in silver for a Phase 2 ablation |
| 8 zero-variance columns | bwd_psh_flags, bwd_urg_flags and six *_bulk features are constant |
| Duplicates of kept features | Measured as equal on the full table: subflow_fwd_bytes, subflow_bwd_packets, subflow_fwd_packets (100%), subflow_bwd_bytes (99.995%), fwd_header_length61 (100%, duplicate source column), fwd_psh_flags and fwd_urg_flags (100% equal to syn_flag_count and cwe_flag_count), ece_flag_count (99.9999% equal to rst_flag_count). avg_fwd/bwd_segment_size are equal to the packet length means in 97.8% / 98.5% of rows (r about 1) and are dropped as near-duplicates |

## Leakage risks
1. **Unseen attack families in test.** Bot, DDoS and PortScan occur only on Friday, so the test measures generalisation to new attacks. A random split would put them in training, which is why the hypothesis uses it only as a leakage check.
2. **Ports and identifiers** are excluded for the reason above.
3. **Protocol.** UDP flows have 0% attacks in this dataset (all attacks are TCP), so the model can learn "UDP means benign". Acceptable for this scope, flagged for the README and for ablation.
4. **Prevalence shift.** Attack share is 12.6% in Monday-Thursday and 41.1% on Friday. F1 depends on prevalence, so report per-family recall and false-positive rate next to Macro-F1.
5. **Fitting on all data.** Scaling, imputation and any feature selection must be fitted on `train` only, in Phase 2.
6. **Duplicate and near-duplicate flows** were reduced in ETL (203 exact duplicates removed), but near-duplicates across the split can remain.

## Known handling for Phase 2
- Null flow_bytes_s / flow_packets_s (2,863 rows, 0.10%): impute with the train median plus `flow_rate_missing`.
- Heavy tails (flow_bytes_s max 2.07e9, total_fwd_packets max 219,759): apply log1p before Logistic Regression; Random Forest needs no transform.
- Class imbalance: class weights; no resampling of the test split.
- `init_win_bytes_*` = -1 is a sentinel (no TCP window), not a measurement: add an indicator or treat as its own category for Logistic Regression. It overlaps with `protocol` (forward -1 matches non-TCP flows exactly).
- Leakage screen (5% of train, seed 42): the highest |r| with the label is 0.616 (packet_length_std). No feature exceeds 0.9.
