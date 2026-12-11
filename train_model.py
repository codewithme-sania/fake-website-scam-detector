
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

from detector import extract_features, FEATURE_NAMES


# STEP 1: Load dataset
print("Loading dataset...")

data = pd.read_csv("phishing_url_dataset.csv")

print("Dataset loaded successfully!")
print("Total records:", len(data))


# STEP 2: Clean dataset
data = data.dropna(subset=["URL", "Label"])

data["URL"] = data["URL"].astype(str)

# STEP 3: Extract URL features
print("Extracting URL features...")

features = []

for url in data["URL"]:
    extracted = extract_features(url)
    features.append(extracted)

X = pd.DataFrame(features, columns=FEATURE_NAMES)

# STEP 4: Get target labels
# 0 = Phishing
# 1 = Legitimate

y = data["Label"].astype(int)

print("Feature extraction completed!")


# STEP 5: Split training and testing data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Training records:", len(X_train))
print("Testing records:", len(X_test))


# STEP 6: Create Random Forest model
print("Training Machine Learning model...")

model = RandomForestClassifier(
    n_estimators=150,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

# STEP 7: Train the model
model.fit(X_train, y_train)

print("Model training completed!")


# STEP 8: Test the model
predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\nMODEL PERFORMANCE")
print("-------------------------")

print("Accuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["Phishing", "Legitimate"]
))

print("Confusion Matrix:")
print(confusion_matrix(y_test, predictions))


# STEP 9: Save trained model
joblib.dump(model, "phishing_model.pkl")

print("\nModel saved as phishing_model.pkl")

print("Training process completed successfully!")
