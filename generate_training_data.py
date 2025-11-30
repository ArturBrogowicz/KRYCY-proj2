import random
import time
from pathlib import Path
from scapy.all import RandShort, Raw, wrpcap
from scapy.layers.inet import IP, TCP
from nfstream import NFStreamer

# --- KONFIGURACJA ---
OUTPUT_DIR = Path("simulation_data")
PCAP_OUTPUT_FILE = OUTPUT_DIR / "training_traffic.pcap"
CSV_OUTPUT_FILE = OUTPUT_DIR / "training_data.csv"

# Konfiguracja "Ofiary" (Serwer, który jest atakowany - może mieć publiczne IP)
VICTIM_IP = "203.0.113.50"  # Przykładowy publiczny IP serwera (zakres TEST-NET-3)

# --- PULE ADRESÓW PUBLICZNYCH (REALNE ZAKRESY DLA GEOIP) ---

# Normalni użytkownicy (np. Polska, Niemcy, USA - "bezpieczne" kraje)
NORMAL_USER_IP_POOL = [
                          f"83.144.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(20)  # Orange PL
                      ] + [
                          f"213.180.141.{random.randint(1, 254)}" for _ in range(10)  # Onet PL
                      ] + [
                          f"104.20.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(20)  # USA
                      ]

# Atakujący (np. Chiny, Rosja, Iran, Korea Północna - dla kontrastu na mapie)
ATTACKER_IP_POOL = [
                       f"223.5.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(20)  # Chiny (Alibaba)
                   ] + [
                       f"185.17.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(20)  # Rosja
                   ] + [
                       f"175.45.176.{random.randint(1, 254)}" for _ in range(5)  # Korea Północna (Ryugyong-dong)
                   ] + [
                       f"5.200.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(10)  # Iran
                   ]

# Parametry symulacji
SIMULATION_DURATION_HOURS = 1
NORMAL_FLOWS_COUNT = 600
ATTACK_EVENTS_COUNT = 300
PACKET_DELAY_SECONDS = 0.001


# --- GENERATORY PAKIETÓW (SCAPY) ---

def create_tcp_handshake_and_data(src_ip, dst_ip, dst_port, payload_data):
    """Generuje pełną sesję TCP"""
    sport = random.randint(1024, 65535)
    seq_num = random.randint(1000, 9000)
    packets = []

    # SYN
    syn_pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dst_port, flags="S", seq=seq_num)
    packets.append(syn_pkt)

    # SYN-ACK
    ack_num = seq_num + 1
    server_seq = random.randint(1000, 9000)
    syn_ack_pkt = IP(src=dst_ip, dst=src_ip) / TCP(sport=dst_port, dport=sport, flags="SA", seq=server_seq, ack=ack_num)
    packets.append(syn_ack_pkt)

    # ACK
    seq_num += 1
    ack_num = server_seq + 1
    ack_pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dst_port, flags="A", seq=seq_num, ack=ack_num)
    packets.append(ack_pkt)

    # DATA
    if payload_data:
        data_pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dst_port, flags="PA", seq=seq_num,
                                                    ack=ack_num) / Raw(load=payload_data)
        packets.append(data_pkt)
        seq_num += len(payload_data)

        # Server ACK
        server_ack_pkt = IP(src=dst_ip, dst=src_ip) / TCP(sport=dst_port, dport=sport, flags="A", seq=ack_num,
                                                          ack=seq_num)
        packets.append(server_ack_pkt)

    # FIN
    fin_pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dst_port, flags="FA", seq=seq_num, ack=ack_num)
    packets.append(fin_pkt)

    return packets


def create_syn_scan(src_ip, dst_ip, ports_to_scan=10):
    """Generuje sekwencję pakietów SYN (skanowanie)"""
    pkts = []
    start_port = random.randint(1000, 60000)
    target_ports = range(start_port, start_port + ports_to_scan)

    for port in target_ports:
        syn_pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=RandShort(), dport=port, flags="S")
        pkts.append(syn_pkt)
    return pkts


def create_xss_attack(src_ip, dst_ip):
    """Generuje sesję HTTP z ładunkiem XSS"""
    xss_payloads = [
        b"GET /?q=<script>alert(1)</script> HTTP/1.1\r\nHost: target.global\r\n\r\n",
        b"POST /login HTTP/1.1\r\n\r\nuser=admin&pass=%27%20OR%201%3D1"
    ]
    payload = random.choice(xss_payloads)
    return create_tcp_handshake_and_data(src_ip, dst_ip, 80, payload)


def generate_traffic_pcap():
    print(f"[*] Rozpoczynam generowanie ruchu sieciowego (Publiczne IP)...")
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    timed_events = []
    total_seconds = SIMULATION_DURATION_HOURS * 3600

    # 1. Ruch Normalny
    print(f"   - Generowanie {NORMAL_FLOWS_COUNT} normalnych sesji (PL/DE/US)...")
    payload = b"GET /style.css HTTP/1.1\r\nHost: target.global\r\n\r\n"
    for _ in range(NORMAL_FLOWS_COUNT):
        src_ip = random.choice(NORMAL_USER_IP_POOL)
        event_time = random.uniform(0, total_seconds)
        pkts = create_tcp_handshake_and_data(src_ip, VICTIM_IP, 80, payload)
        timed_events.append((event_time, pkts))

    # 2. Ataki SYN Scan
    syn_count = ATTACK_EVENTS_COUNT // 2
    print(f"   - Generowanie {syn_count} sesji SYN Scan (CN/RU/KP/IR)...")
    for _ in range(syn_count):
        src_ip = random.choice(ATTACKER_IP_POOL)
        event_time = random.uniform(0, total_seconds)
        pkts = create_syn_scan(src_ip, VICTIM_IP, ports_to_scan=random.randint(5, 20))
        timed_events.append((event_time, pkts))

    # 3. Ataki Webowe
    xss_count = ATTACK_EVENTS_COUNT - syn_count
    print(f"   - Generowanie {xss_count} sesji ataków aplikacyjnych (CN/RU/KP/IR)...")
    for _ in range(xss_count):
        src_ip = random.choice(ATTACKER_IP_POOL)
        event_time = random.uniform(0, total_seconds)
        pkts = create_xss_attack(src_ip, VICTIM_IP)
        timed_events.append((event_time, pkts))

    # Sortowanie i przypisywanie timestampów
    timed_events.sort(key=lambda x: x[0])

    all_packets = []
    base_time = time.time()

    for start_offset, pkts in timed_events:
        current_time = base_time + start_offset
        for pkt in pkts:
            pkt.time = current_time
            all_packets.append(pkt)
            current_time += PACKET_DELAY_SECONDS

    print(f"[*] Zapisywanie {len(all_packets)} pakietów do {PCAP_OUTPUT_FILE}...")
    wrpcap(str(PCAP_OUTPUT_FILE), all_packets)
    print(f"[+] Plik PCAP gotowy.")
    return PCAP_OUTPUT_FILE


# --- KONWERSJA NA CSV ---

def pcap_to_labeled_csv(pcap_path, csv_path):
    print(f"[*] Konwersja PCAP na CSV z użyciem NFStream...")

    streamer = NFStreamer(source=str(pcap_path), statistical_analysis=True)
    df = streamer.to_pandas()

    print(f"   - Wykryto {len(df)} przepływów (flows).")

    # Etykietowanie na podstawie puli IP
    def get_label(src_ip):
        if src_ip in ATTACKER_IP_POOL:
            return 1  # Malicious
        return 0  # Benign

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
    print(f"[+] Zapisano dane treningowe do: {csv_path}")
    print(f"   - Rozkład klas:\n{final_df['label'].value_counts()}")


if __name__ == "__main__":
    pcap_file = generate_traffic_pcap()
    pcap_to_labeled_csv(pcap_file, CSV_OUTPUT_FILE)