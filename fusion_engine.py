import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier

print("Loading dataset and initializing Fusion Engine...")
df = pd.read_csv('labeled_dataset.csv')

# 1. GET ML PROBABILITIES (Task 4)
X = df.drop(columns=['label', 'timestamp', 'src_ip', 'dst_ip'])
y = df['label']
clf = RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42, n_jobs=-1)
clf.fit(X, y)
# predict_proba returns an array of probabilities [Prob_Class_0, Prob_Class_1]
# We multiply by 100 to get a 0-100 ML Score
df['ml_score'] = clf.predict_proba(X)[:, 1] * 100

# 2. GET SNORT SEVERITY (Task 3)
# We map your custom Snort rules to a 0-100 severity scale
snort_conditions = [
    (df['proto'] == 1),         # Rule 2: ICMP Flood (High Severity)
    (df['dst_port'] == 1234)    # Rule 1 & 3: HTTP/Nmap Probes (Medium Severity)
]
snort_choices = [80, 50]
df['snort_score'] = np.select(snort_conditions, snort_choices, default=0)

# 3. HYBRID FUSION FORMULA
# We apply a 60/40 weighted matrix leaning slightly toward the ML behavioral analysis
df['hybrid_score'] = (df['ml_score'] * 0.6) + (df['snort_score'] * 0.4)

# 4. POLICY THRESHOLDS
risk_conditions = [
    (df['hybrid_score'] >= 75),
    (df['hybrid_score'] >= 50) & (df['hybrid_score'] < 75),
    (df['hybrid_score'] < 50)
]
risk_choices = ['HIGH', 'MEDIUM', 'LOW']
df['risk_level'] = np.select(risk_conditions, risk_choices, default='LOW')

# 5. GENERATE RANKED EVENT LIST
# Filter out benign traffic and sort by highest risk
incidents = df[df['risk_level'] != 'LOW'].sort_values(by='hybrid_score', ascending=False).round(2)
output_columns = ['timestamp', 'src_ip', 'dst_ip', 'snort_score', 'ml_score', 'hybrid_score', 'risk_level']

incidents[output_columns].head(50).to_csv('ranked_incidents.csv', index=False)

print("\n--- TOP 10 INCIDENTS (FUSION COMPLETE) ---")
print(incidents[['src_ip', 'snort_score', 'ml_score', 'hybrid_score', 'risk_level']].head(10))
print("\nSuccess: Top 50 ranked incidents saved to 'ranked_incidents.csv'.")