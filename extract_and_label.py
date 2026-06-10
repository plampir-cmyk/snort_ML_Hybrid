from scapy.all import PcapReader, IP, TCP, UDP, ICMP
import csv
import sys

print("Loading Scapy and opening Test_dataset.pcap...")
print("This will take a few minutes due to the high volume of hping3 packets.")

output_file = "labeled_dataset.csv"
benign_count = 0
malicious_count = 0

with open(output_file, 'w', newline='') as f:
    writer = csv.writer(f)
    # Write the CSV headers
    writer.writerow(['timestamp', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'proto', 'length', 'label'])
    
    try:
        # PcapReader loads packets one by one to save RAM
        for pkt in PcapReader('Test_dataset.pcap'):
            if IP in pkt:
                ts = float(pkt.time)
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                proto = pkt[IP].proto
                length = len(pkt)
                
                src_port = 0
                dst_port = 0
                label = 0 # Default to Benign
                
                if TCP in pkt:
                    src_port = pkt[TCP].sport
                    dst_port = pkt[TCP].dport
                elif UDP in pkt:
                    src_port = pkt[UDP].sport
                    dst_port = pkt[UDP].dport
                    
                # -- HEURISTIC LABELING RULES --
                # Rule 1: ICMP (Ping Flood) is Malicious
                if proto == 1:
                    label = 1
                # Rule 2: Nmap Scans (Any traffic targeting a port other than 1234)
                elif dst_port != 1234 and dst_port != 0:
                    label = 1
                # Rule 3: hping3 TCP Flood (Targets 1234 but uses small default window sizes/flags)
                # To ensure clean data, any packet to 1234 that isn't standard TCP PUSH/ACK is flagged
                elif dst_port == 1234 and TCP in pkt and pkt[TCP].flags == 'S':
                    # This flags the millions of raw SYN packets from the hping3 flood
                    label = 1
                    
                writer.writerow([ts, src_ip, src_port, dst_ip, dst_port, proto, length, label])
                
                if label == 1:
                    malicious_count += 1
                else:
                    benign_count += 1
                    
                total = benign_count + malicious_count
                if total % 100000 == 0:
                    print(f"Processed {total} packets...")
                    
    except Exception as e:
        print(f"Error parsing pcap: {e}")

print(f"\nDone! Saved to {output_file}")
print(f"Total Packets: {benign_count + malicious_count}")
print(f"Benign (0): {benign_count}")
print(f"Malicious (1): {malicious_count}")