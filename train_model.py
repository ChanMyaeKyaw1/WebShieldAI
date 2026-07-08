import os
import ssl
import joblib
import pandas as pd
import requests
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from core.utils import extract_url_features

# Global macOS SSL Bypass patch
ssl._create_default_https_context = ssl._create_unverified_context

print("📥 Step 1: Downloading verified academic URL datasets...")

# Secure repository paths (Using the exact working links we verified in R)
bad_url_source = "https://raw.githubusercontent.com/AdarshVajpayee19/Phishing/master/verified_online.csv"
good_url_source = "https://raw.githubusercontent.com/AdarshVajpayee19/Phishing/master/tranco_list.csv"

try:
    print(" -> Fetching malicious URLs...")
    bad_resp = requests.get(bad_url_source, timeout=15)
    bad_lines = bad_resp.text.splitlines()
    df_bad = pd.DataFrame({"url": bad_lines, "label": 1})
    print(f"    Loaded {len(df_bad)} malicious entries.")

    print(" -> Fetching legitimate URLs...")
    good_resp = requests.get(good_url_source, timeout=15)
    good_lines = [line.split(',')[1] for line in good_resp.text.splitlines() if ',' in line]
    df_good = pd.DataFrame({"url": good_lines, "label": 0})
    print(f"    Loaded {len(df_good)} safe entries.")

    # Combine data structures
    df = pd.concat([df_bad, df_good], ignore_index=True).dropna()

except Exception as e:
    print(f"❌ Network stream failed: {e}")
    print("Bypassing to local creation fallback...")
    exit()

# Balance and sample 4,000 items exactly like we did in RStudio
print("⚖️ Balancing dataset allocations...")
df_bad_sampled = df[df['label'] == 1].sample(n=2000, random_state=42, replace=True)
df_good_sampled = df[df['label'] == 0].sample(n=2000, random_state=42, replace=True)
df_balanced = pd.concat([df_bad_sampled, df_good_sampled]).sample(frac=1, random_state=42)

print("🧠 Step 2: Extracting structural metrics via Python vector loops...")
X = []
y = []

for index, row in df_balanced.iterrows():
    features = extract_url_features(str(row['url']))
    X.append(features)
    y.append(row['label'])

print("✂️ Step 3: Generating Train/Test split parameters (80/20 partitioning)...")
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print("🤖 Step 4: Growing the Random Forest Classifier Trees...")
model = RandomForestClassifier(n_estimators=50, random_state=42)
model.fit(X_train, y_train)

# Calculate testing metrics
predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)
print(f"📊 Step 5: Python Model Verification Accuracy: {accuracy * 100:.2f}%")

# Export model parameters directly into your Django workspace
joblib.dump(model, 'malicious_url_model.pkl')
print("💾 Smart AI brain exported successfully to 'malicious_url_model.pkl'")
