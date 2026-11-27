"""Original CIC-IDS2017 CSV headers (TrafficLabelling files) for the 34 input fields.
The endpoint accepts either these or the snake_case names; both normalise to the same field."""
ORIGINAL_HEADER = {
    "flow_duration": " Flow Duration", "total_fwd_packets": " Total Fwd Packets",
    "total_backward_packets": " Total Backward Packets", "total_length_of_fwd_packets": "Total Length of Fwd Packets",
    "total_length_of_bwd_packets": " Total Length of Bwd Packets", "flow_bytes_s": "Flow Bytes/s",
    "flow_packets_s": " Flow Packets/s", "fwd_packets_s": "Fwd Packets/s", "bwd_packets_s": " Bwd Packets/s",
    "fwd_packet_length_max": " Fwd Packet Length Max", "fwd_packet_length_mean": " Fwd Packet Length Mean",
    "bwd_packet_length_max": "Bwd Packet Length Max", "bwd_packet_length_mean": " Bwd Packet Length Mean",
    "packet_length_mean": " Packet Length Mean", "packet_length_std": " Packet Length Std",
    "down_up_ratio": " Down/Up Ratio", "flow_iat_mean": " Flow IAT Mean", "flow_iat_std": " Flow IAT Std",
    "flow_iat_max": " Flow IAT Max", "fwd_iat_mean": " Fwd IAT Mean", "bwd_iat_mean": " Bwd IAT Mean",
    "syn_flag_count": " SYN Flag Count", "ack_flag_count": " ACK Flag Count", "fin_flag_count": "FIN Flag Count",
    "psh_flag_count": " PSH Flag Count", "urg_flag_count": " URG Flag Count", "rst_flag_count": " RST Flag Count",
    "init_win_bytes_forward": "Init_Win_bytes_forward", "init_win_bytes_backward": " Init_Win_bytes_backward",
    "act_data_pkt_fwd": " act_data_pkt_fwd", "min_seg_size_forward": " min_seg_size_forward",
    "active_mean": "Active Mean", "idle_mean": "Idle Mean", "protocol": " Protocol",
}
