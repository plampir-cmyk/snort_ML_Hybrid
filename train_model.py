import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
#i chose RandomForestClassifier because it is robust and easy to train 
#and it is a good starting point for network intrusion detection systems

print("Loading dataset...")
df = pd.read_csv('labeled_dataset.csv')

# PREPROCESSING & LEAKAGE PREVENTION
#I drop IP addresses the model doesnt just memorize the attacker's IP.
# I drop Timestamps so the model doesnt overfit to the exact time of day the lab was run.
print("Dropping spatial and temporal identifiers to prevent data leakage...")
X = df.drop(columns=['label', 'timestamp', 'src_ip', 'dst_ip'])
y = df['label']

# TRAIN/TEST SPLIT
# I use a strict 70/30 split. 'stratify=y' ensures the ratio of benign to malicious 
# traffic remains perfectly balanced in both the training and testing sets.
print("Splitting data into 70% Training and 30% Testing sets...")
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)

# MODEL TRAINING
# I use Random Forest. max_depth is limited to 10 to prevent the model from memorizing 
# the training data (overfitting).
print("Training Random Forest Classifier...")
clf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, n_jobs=-1)
clf.fit(X_train, y_train)

# EVALUATION
print("\nPredicting on unseen test data...")
y_pred = clf.predict(X_test)

print("\n--- MODEL PERFORMANCE ---")
print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))
print("\nClassification Report:")
print(classification_report(y_test, y_pred, digits=4))