import random
import time
from scapy.all import wrpcap
from nfstream import NFStreamer

from config import (
    OUTPUT_DIR, PCAP_OUTPUT_FILE, CSV_OUTPUT_FILE, VICTIM_IP,
    NORMAL_USER_IP_POOL, ATTACKER_IP_POOL,
    SIMULATION_DURATION_HOURS, NORMAL_FLOWS_COUNT, PACKET_DELAY_SECONDS
)
from packet_builder import create_tcp_handshake_and_data, create_syn_scan, create_xss_attack

def generate_traffic_pcap():
    print(f"[*] Starting traffic generation (Public IPs)...")
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    timed_events = []
    total_seconds = SIMULATION_DURATION_HOURS * 3600

    # 1. Normal Traffic
    print(f"   - Generating {NORMAL_FLOWS_COUNT} normal sessions...")
    payload = b"GET /style.css HTTP/1.1\r\nHost: target.global\r\n\r\n"
    for _ in range(NORMAL_FLOWS_COUNT):
        src_ip = random.choice(NORMAL_USER_IP_POOL)
        event_time = random.uniform(0, total_seconds)
        pkts = create_tcp_handshake_and_data(src_ip, VICTIM_IP, 80, payload)
        timed_events.append((event_time, pkts))

    # 2. Attacks - Unique IPs
    available_attackers = list(ATTACKER_IP_POOL)
    random.shuffle(available_attackers)

    total_attackers = len(available_attackers)
    syn_limit = total_attackers // 2
    web_limit = total_attackers - syn_limit

    syn_attackers = available_attackers[:syn_limit]
    web_attackers = available_attackers[syn_limit:]

    print(f"   - Generating attacks: {len(syn_attackers)} SYN Scan + {len(web_attackers)} Web Attack (Unique IPs).")

    # Generate SYN Scans
    for src_ip in syn_attackers:
        event_time = random.uniform(0, total_seconds)
        pkts = create_syn_scan(src_ip, VICTIM_IP, ports_to_scan=random.randint(1, 3))
        timed_events.append((event_time, pkts))

    # Generate Web Attacks
    for src_ip in web_attackers:
        event_time = random.uniform(0, total_seconds)
        pkts = create_xss_attack(src_ip, VICTIM_IP)
        timed_events.append((event_time, pkts))

    # Sort and assign timestamps
    timed_events.sort(key=lambda x: x[0])

    all_packets = []
    base_time = time.time()

    for start_offset, pkts in timed_events:
        current_time = base_time + start_offset
        for pkt in pkts:
            pkt.time = current_time
            all_packets.append(pkt)
            current_time += PACKET_DELAY_SECONDS

    print(f"[*] Saving {len(all_packets)} packets to {PCAP_OUTPUT_FILE}...")
    wrpcap(str(PCAP_OUTPUT_FILE), all_packets)
    print(f"[+] PCAP file ready.")
    return PCAP_OUTPUT_FILE

def pcap_to_labeled_csv(pcap_path, csv_path):
    print(f"[*] Converting PCAP to CSV using NFStream...")

    streamer = NFStreamer(source=str(pcap_path), statistical_analysis=True)
    df = streamer.to_pandas()

    print(f"   - Detected {len(df)} flows.")

    # Labeling based on IP pool
    attacker_set = set(ATTACKER_IP_POOL)

    def get_label(src_ip):
        if src_ip in attacker_set:
            return "malicious"  # Malicious
        return "normal"  # Benign

    df['label'] = df['src_ip'].apply(get_label)

    features_to_keep = [
        'src_ip', 'dst_ip',
        'bidirectional_duration_ms',
        'bidirectional_packets',
        'bidirectional_bytes',
        'src_port',
        'dst_port',
        'protocol',
        'bidirectional_mean_ps',
        'bidirectional_stddev_ps',
        'label'
    ]

    final_df = df[features_to_keep]
    final_df.to_csv(csv_path, index=False)
    print(f"[+] Training data saved to: {csv_path}")
    print(f"   - Class distribution:\n{final_df['label'].value_counts()}")

if __name__ == "__main__":
    pcap_file = generate_traffic_pcap()
    pcap_to_labeled_csv(pcap_file, CSV_OUTPUT_FILE)