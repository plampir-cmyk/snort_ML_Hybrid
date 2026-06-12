
LAB REPRODUCIBILITY GUIDE


This guide outlines how to regenerate the lab environment, attacks, and detection pipeline.

The IPs used should be changed according to your machine.

--- PHASE 1: ENVIRONMENT SETUP & TRAFFIC GENERATION ---
1. Deploy two VMs on a Host-Only network adapter:
   - Attacker Node: Kali Linux (192.168.207.130)
   - Target Node: Kali Linux (192.168.207.129)
2. On the Target, start the custom Python web service:
   `python3 -m http.server 1234`
3. On the Attacker, run Wireshark/tcpdump to begin capturing traffic to a file named 'Test_dataset.pcap'.
4. Execute the following attack commands from the Attacker:
   - Benign Traffic: `while true; do curl http://192.168.207.129:1234; sleep 2; done`
   - Nmap OS Scan: `nmap -A 192.168.207.129`
   - Nmap Stealth Scan: `nmap -sS -T1 -p 1234 192.168.207.129`
   - Nmap Enumeration: `nmap -sV --script=http-enum -p 1234 192.168.207.129`
   - ICMP Flood: `ping -f 192.168.207.129`
   - TCP SYN Flood: `sudo hping3 -S -p 1234 --flood 192.168.207.129`
5. Stop the packet capture.

--- PHASE 2: SIGNATURE DETECTION (SNORT) ---
1. Ensure Snort 3 is installed. 
2. Place 'custom.rules' and 'Test_dataset.pcap' in the same directory.
3. Execute Snort in offline mode with the custom rules:
   `sudo snort -c /etc/snort/snort.lua -R custom.rules -r Test_dataset.pcap -A alert_fast`

--- PHASE 3: ML FEATURE EXTRACTION & TRAINING ---
1. Install dependencies: `pip3 install scapy pandas scikit-learn`
2. Run the extraction script to build the CSV from the PCAP:
   `python3 extract_and_label.py`
3. Train the Random Forest model and view accuracy metrics:
   `python3 train_model.py`

--- PHASE 4: HYBRID FUSION LAYER ---
1. Execute the fusion engine to combine Snort and ML metrics:
   `python3 fusion_engine.py`
2. Open the resulting 'ranked_incidents.csv' to view the prioritized SOC alerts.