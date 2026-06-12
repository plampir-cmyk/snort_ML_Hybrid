import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix

print("Loading dataset for Advanced ML Comparison...")
df = pd.read_csv('labeled_dataset.csv')

# Drop IPs and Timestamps to prevent leakage
X = df.drop(columns=['label', 'timestamp', 'src_ip', 'dst_ip'])
y = df['label']

print("Training Unsupervised Isolation Forest...")
# Isolation Forest expects an 'contamination' parameter (estimated percentage of anomalies)
# We set it to 0.5 to cast a wide net, similar to an active attack scenario.
iso_forest = IsolationForest(n_estimators=100, contamination=0.5, random_state=42, n_jobs=-1)

# Fit and predict. It returns 1 for inliers (normal) and -1 for outliers (anomalies).
preds = iso_forest.fit_predict(X)

# Convert -1/1 to 1/0 to match our dataset labels (1 = Malicious, 0 = Benign)
y_pred = [1 if p == -1 else 0 for p in preds]

print("\n--- ISOLATION FOREST PERFORMANCE ---")
print("Confusion Matrix:")
print(confusion_matrix(y, y_pred))
print("\nClassification Report:")
print(classification_report(y, y_pred, digits=4))