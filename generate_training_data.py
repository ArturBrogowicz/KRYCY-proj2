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

VICTIM_IP = "203.0.113.50"  # Cel ataków

# --- PULE ADRESÓW (REALNE DANE) ---

# Normalni użytkownicy (Tło - tutaj duplikaty są OK, symulują ruch)
NORMAL_USER_IP_POOL = [
                          f"83.144.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(50)
                      ] + [
                          f"213.180.141.{random.randint(1, 254)}" for _ in range(30)
                      ] + [
                          f"104.20.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(50)
                      ]

# Atakujący - Unikalna lista znanych złośliwych IP (Mix High Risk + Medium Risk)
# Dzięki temu każdy atak w symulacji będzie miał unikalne źródło.
ATTACKER_IP_POOL = [
    # Znane Skanery / High Risk (Score ~100%)
    "45.227.254.10", "185.196.10.106", "5.188.62.140", "141.98.11.11",
    "193.163.125.215", "80.94.95.212", "185.220.101.43", "92.118.39.234",
    "77.247.110.163", "185.165.171.79", "192.166.82.180", "179.0.178.137",
    "151.115.107.93", "108.174.63.2", "67.101.117.231", "38.130.96.186",
    "160.16.72.33", "89.116.209.99", "34.242.217.72", "4.190.184.75",
    "162.241.225.12", "116.72.220.52", "109.133.196.233", "89.47.53.19",
    "75.231.255.4", "189.50.142.82", "122.117.102.125", "106.75.154.117",

    # Medium Risk / Cloud / Podejrzane (Score 20-80%)
    "103.94.7.50", "3.134.148.59", "4.210.177.131", "45.33.80.243",
    "5.101.64.6", "36.64.68.99", "72.239.84.98", "45.25.142.155",
    "35.147.139.229", "16.98.28.140", "64.227.97.118", "14.63.196.175",
    "111.26.67.36", "45.82.78.102", "162.221.58.168", "98.206.240.100",
    "98.165.1.15", "98.27.2.248", "74.196.59.239", "98.127.33.6",
    "98.194.225.224", "73.197.44.96", "107.13.167.6", "72.200.88.229",
    "69.116.137.233", "66.168.91.210", "149.120.34.56", "50.53.78.95",
    "45.78.138.229", "45.49.5.10", "24.5.225.80", "216.82.196.222",
    "97.220.127.178", "23.93.134.27", "76.133.12.162", "47.37.172.104"
]

# Parametry symulacji
SIMULATION_DURATION_HOURS = 1
NORMAL_FLOWS_COUNT = 600
# UWAGA: Liczba ataków jest teraz ograniczona liczbą unikalnych IP w puli, aby uniknąć duplikatów
ATTACK_EVENTS_COUNT = len(ATTACKER_IP_POOL)
PACKET_DELAY_SECONDS = 0.005  # Lekko przyspieszamy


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


def create_syn_scan(src_ip, dst_ip, ports_to_scan=5):
    """Generuje sekwencję pakietów SYN (skanowanie).
       Zmniejszono liczbę portów, aby nie generować zbyt wielu alertów dla jednego IP."""
    pkts = []
    start_port = random.randint(1000, 60000)
    # Skanujemy losowe porty w zakresie
    target_ports = random.sample(range(10, 65000), ports_to_scan)

    for port in target_ports:
        syn_pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=RandShort(), dport=port, flags="S")
        pkts.append(syn_pkt)
    return pkts


def create_xss_attack(src_ip, dst_ip):
    """Generuje sesję HTTP z ładunkiem XSS"""
    xss_payloads = [
        b"GET /?q=<script>alert(1)</script> HTTP/1.1\r\nHost: target.global\r\n\r\n",
        b"POST /login HTTP/1.1\r\n\r\nuser=admin&pass=%27%20OR%201%3D1",
        b"GET /admin.php?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1\r\nHost: target.global\r\n\r\n"
    ]
    payload = random.choice(xss_payloads)
    return create_tcp_handshake_and_data(src_ip, dst_ip, 80, payload)


def generate_traffic_pcap():
    print(f"[*] Rozpoczynam generowanie ruchu sieciowego (Publiczne IP)...")
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    timed_events = []
    total_seconds = SIMULATION_DURATION_HOURS * 3600

    # 1. Ruch Normalny
    print(f"   - Generowanie {NORMAL_FLOWS_COUNT} normalnych sesji...")
    payload = b"GET /style.css HTTP/1.1\r\nHost: target.global\r\n\r\n"
    for _ in range(NORMAL_FLOWS_COUNT):
        src_ip = random.choice(NORMAL_USER_IP_POOL)
        event_time = random.uniform(0, total_seconds)
        pkts = create_tcp_handshake_and_data(src_ip, VICTIM_IP, 80, payload)
        timed_events.append((event_time, pkts))

    # 2. Ataki - UNIKALNE IP
    # Kopiujemy i mieszamy listę, aby brać IP po kolei (bez powtórzeń)
    available_attackers = list(ATTACKER_IP_POOL)
    random.shuffle(available_attackers)

    total_attackers = len(available_attackers)
    syn_limit = total_attackers // 2
    web_limit = total_attackers - syn_limit

    syn_attackers = available_attackers[:syn_limit]
    web_attackers = available_attackers[syn_limit:]

    print(f"   - Generowanie ataków: {len(syn_attackers)} SYN Scan + {len(web_attackers)} Web Attack (Unikalne IP).")

    # Generowanie SYN Scan
    for src_ip in syn_attackers:
        event_time = random.uniform(0, total_seconds)
        # 1-3 porty, żeby nie zaśmiecać raportu setkami alertów na jeden skan
        pkts = create_syn_scan(src_ip, VICTIM_IP, ports_to_scan=random.randint(1, 3))
        timed_events.append((event_time, pkts))

    # Generowanie Web Attack
    for src_ip in web_attackers:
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
    # Ponieważ lista jest teraz długa, używamy set dla szybkości
    attacker_set = set(ATTACKER_IP_POOL)

    def get_label(src_ip):
        if src_ip in attacker_set:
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