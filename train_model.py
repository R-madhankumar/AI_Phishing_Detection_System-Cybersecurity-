import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from xgboost import XGBClassifier
import pickle

# ---- LOAD DATASET ----
df = pd.read_csv('dataset.csv')
print("Dataset loaded! Shape:", df.shape)

# ---- DROP NON-NUMERIC COLUMNS ----
# 'url' column is text — model can't use text directly
# 'status' is our label — separate it out
df = df.drop('url', axis=1)

# ---- SEPARATE FEATURES AND LABEL ----
X = df.drop('status', axis=1)

# Convert text labels to numbers
# legitimate = 1 (safe), phishing = 0
y = df['status'].map({'legitimate': 1, 'phishing': 0})

print("Features shape:", X.shape)
print("Labels:", y.value_counts().to_dict())

# ---- SPLIT DATA ----
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

print(f"\nTraining samples: {len(X_train)}")
print(f"Testing samples : {len(X_test)}")

# ---- TRAIN MODEL ----
model = XGBClassifier(
    n_estimators=100,
    max_depth=6,
    learning_rate=0.1,
    random_state=42
)

print("\nTraining model... please wait ⏳")
model.fit(X_train, y_train)
print("Training complete! ✅")

# ---- TEST ACCURACY ----
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)
print(f"\nModel Accuracy: {accuracy * 100:.2f}%")

print("\nDetailed Report:")
print(classification_report(y_test, y_pred,
      target_names=['Phishing', 'Legitimate']))

# ---- SAVE FEATURE COLUMN NAMES ----
# We save this so app.py knows exact column order
feature_columns = X.columns.tolist()
with open('feature_columns.pkl', 'wb') as f:
    pickle.dump(feature_columns, f)

# ---- SAVE MODEL ----
with open('phishing_model.pkl', 'wb') as f:
    pickle.dump(model, f)

print("\nModel saved as phishing_model.pkl ✅")
print("Features saved as feature_columns.pkl ✅")