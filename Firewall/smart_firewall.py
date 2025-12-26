import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix, classification_report
import matplotlib.pyplot as plt
import seaborn as sns

df = pd.read_csv(r"C:\Users\abder\OneDrive\Desktop\Smart Firewall\Firewall\dataset.csv")

protocol_map = {"TCP": 0, "UDP": 1, "ICMP": 2}
df["protocol"] = df["protocol"].astype(str).str.upper().map(protocol_map)

df["src_port"] = pd.to_numeric(df["src_port"], errors="coerce")
df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce")
df["label"] = pd.to_numeric(df["label"], errors="coerce")
df["payload"] = df["payload"].fillna("")
df["packet_length"] = pd.to_numeric(df["packet_length"], errors="coerce")

df = df.dropna()

keywords = ["attack", "virus", "ddos", "exploit", "phishing", "cmd", "malware"]
def keyword_score(p):
    t = str(p).lower()
    return sum(1 for k in keywords if k in t)

df["keyword_score"] = df["payload"].apply(keyword_score)

X = df[["src_port", "dst_port", "protocol", "packet_length", "keyword_score"]]
y = df["label"]

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.20, random_state=42, stratify=y
)

model = RandomForestClassifier(random_state=42)
model.fit(X_train, y_train)

y_pred = model.predict(X_test)

cm = confusion_matrix(y_test, y_pred)
print("Confusion Matrix:")
print(cm)

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

plt.figure(figsize=(6,4))
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues")
plt.title("Confusion Matrix")
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.tight_layout()
plt.show()

importances = model.feature_importances_
labels = ["src_port", "dst_port", "protocol", "packet_length", "keyword_score"]

plt.figure(figsize=(7,5))
plt.bar(labels, importances)
plt.title("Feature Importance")
plt.ylabel("Importance")
plt.xlabel("Feature")
plt.tight_layout()
plt.show()
