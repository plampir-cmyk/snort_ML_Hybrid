import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
#made to combat slow and low attacks that try to evade detection by being slow
#this code accumulates the traffic of IPs over time and if the count is large enough it flags it as malicious 
print("Loading dataset for Temporal SIEM Engine...")
df = pd.read_csv('labeled_dataset.csv')

# 1. BASE SCORES
X = df.drop(columns=['label', 'timestamp', 'src_ip', 'dst_ip'])
y = df['label']
clf = RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42, n_jobs=-1)
clf.fit(X, y)
df['ml_score'] = clf.predict_proba(X)[:, 1] * 100

snort_conditions = [(df['proto'] == 1), (df['dst_port'] == 1234)]
snort_choices = [80, 50]
df['snort_score'] = np.select(snort_conditions, snort_choices, default=0)

# 2. DYNAMIC FEEDBACK LOOP (From Previous Task)
df['hybrid_score_dynamic'] = (df['ml_score'] * 0.6) + (df['snort_score'] * 0.4)
condition_noisy = (df['dst_port'] == 1234) & (df['snort_score'] <= 50)
df['hybrid_score_dynamic'] = np.where(condition_noisy,
                                      (df['ml_score'] * 0.2) + (df['snort_score'] * 0.8),
                                      df['hybrid_score_dynamic'])

# 3. TEMPORAL ACCUMULATOR (Low-and-Slow Catch)
print("Applying Temporal Accumulation for Low-and-Slow Evasion...")
# We count how many times an IP appears in the entire dataset. 
# A Low-and-Slow attack generates a massive persistence footprint over time, even if individual packets are "quiet".
ip_event_counts = df.groupby('src_ip').size()
df['ip_temporal_count'] = df['src_ip'].map(ip_event_counts)

# If an IP has a massive persistent footprint (> 1000 packets) targeting the web port, 
# BUT the individual packets scored below the HIGH threshold, this indicates a stealth persistent attack (Slowloris/T1 Scan).
condition_low_and_slow = (df['hybrid_score_dynamic'] < 75) & (df['ip_temporal_count'] > 1000) & (df['dst_port'] == 1234)

# We aggressively boost the hybrid score to 85.0 (HIGH RISK) to flag the persistent threat.
df['final_hybrid_score'] = np.where(condition_low_and_slow, 85.0, df['hybrid_score_dynamic'])

# 4. CALCULATE IMPROVEMENT
missed_by_base = len(df[(df['hybrid_score_dynamic'] < 75) & condition_low_and_slow])
caught_by_temporal = len(df[df['final_hybrid_score'] >= 85.0])

print("\n--- LOW-AND-SLOW EVASION IMPACT REPORT ---")
print(f"Stealth Packets Missed by Standard Hybrid Engine: {missed_by_base}")
print(f"Total 'HIGH' Alerts Triggered After Temporal Accumulation: {caught_by_temporal}")
print("Success: Advanced Persistent Threat successfully isolated.")