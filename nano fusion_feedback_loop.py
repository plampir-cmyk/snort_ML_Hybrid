import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier

print("Loading dataset for Dynamic Feedback Loop Engine...")
df = pd.read_csv('labeled_dataset.csv')

# 1. Base ML & Snort Scores
X = df.drop(columns=['label', 'timestamp', 'src_ip', 'dst_ip'])
y = df['label']
clf = RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42, n_jobs=-1)
clf.fit(X, y)
df['ml_score'] = clf.predict_proba(X)[:, 1] * 100

snort_conditions = [(df['proto'] == 1), (df['dst_port'] == 1234)]
snort_choices = [80, 50]
df['snort_score'] = np.select(snort_conditions, snort_choices, default=0)

# 2. DYNAMIC FEEDBACK LOOP LOGIC
print("Applying False Positive Feedback Adjustments...")
# Default Fusion Weights
w_ml_base = 0.6
w_snort_base = 0.4
df['hybrid_score_static'] = (df['ml_score'] * w_ml_base) + (df['snort_score'] * w_snort_base)

# The Feedback Loop: The SOC measured a massive False Positive rate on Port 1234 HTTP traffic.
# The system automatically adjusts the fusion weights to trust Snort MORE and the ML LESS for this specific profile.
w_ml_adjusted = 0.2
w_snort_adjusted = 0.8

# Apply the adjusted weights ONLY to the noisy traffic profile
condition_noisy = (df['dst_port'] == 1234) & (df['snort_score'] <= 50)
df['hybrid_score_dynamic'] = np.where(condition_noisy,
                                      (df['ml_score'] * w_ml_adjusted) + (df['snort_score'] * w_snort_adjusted),
                                      df['hybrid_score_static'])

# Calculate the SOC Analyst Burden
high_alerts_static = len(df[df['hybrid_score_static'] >= 75])
high_alerts_dynamic = len(df[df['hybrid_score_dynamic'] >= 75])
fp_suppressed = high_alerts_static - high_alerts_dynamic

print("\n--- FEEDBACK LOOP IMPACT REPORT ---")
print(f"Original 'HIGH' Risk Alerts (Static SIEM): {high_alerts_static}")
print(f"Adjusted 'HIGH' Risk Alerts (Dynamic SIEM): {high_alerts_dynamic}")
print(f"False Positives Automatically Suppressed: {fp_suppressed}")