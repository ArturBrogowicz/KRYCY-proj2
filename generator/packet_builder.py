import random
from scapy.all import RandShort, Raw
from scapy.layers.inet import IP, TCP

def create_tcp_handshake_and_data(src_ip, dst_ip, dst_port, payload_data):
    """Generates a full TCP session."""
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
    """Generates SYN scan sequence."""
    pkts = []
    # Scan random ports
    target_ports = random.sample(range(10, 65000), ports_to_scan)

    for port in target_ports:
        syn_pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=RandShort(), dport=port, flags="S")
        pkts.append(syn_pkt)
    return pkts


def create_xss_attack(src_ip, dst_ip):
    """Generates HTTP session with XSS payload."""
    xss_payloads = [
        b"GET /?q=<script>alert(1)</script> HTTP/1.1\r\nHost: target.global\r\n\r\n",
        b"POST /login HTTP/1.1\r\n\r\nuser=admin&pass=%27%20OR%201%3D1",
        b"GET /admin.php?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1\r\nHost: target.global\r\n\r\n"
    ]
    payload = random.choice(xss_payloads)
    return create_tcp_handshake_and_data(src_ip, dst_ip, 80, payload)