import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

# Load dataset
df = pd.read_csv("dataset_phishing.csv")

# 🔥 Drop URL column if it exists
if "url" in df.columns:
    df = df.drop(columns=["url"])

# Last column is label
X = df.iloc[:, :-1]
y = df.iloc[:, -1]

# Convert labels (-1 → 0)
y = y.replace(-1, 0)

# Split data
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# Train model
model = RandomForestClassifier(
    n_estimators=200,
    random_state=42
)

model.fit(X_train, y_train)

# Evaluate
predictions = model.predict(X_test)

print("Accuracy:", accuracy_score(y_test, predictions))
print(classification_report(y_test, predictions))

# Save model
joblib.dump(model, "ml_model.pkl")

print("🔥 ADVANCED ML MODEL TRAINED & SAVED")