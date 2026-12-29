import pandas as pd
import joblib
import tldextract
import json
from datetime import datetime, timezone
from sklearn.metrics import precision_score, recall_score, f1_score


from pathlib import Path
from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score
)

from ml.features.url_features import extract_url_features


BASE_DIR = Path(__file__).resolve().parents[1]

DATASET_PATH = BASE_DIR / "datasets" / "real_urls.csv"

def get_registered_domain(url):
    extracted = tldextract.TLDExtract(suffix_list_urls=())(url)
    return extracted.top_domain_under_public_suffix or extracted.domain

def train_model():

    print("Loading dataset...")

    df = pd.read_csv(DATASET_PATH)
    required_columns = {"url", "label", "source", "label_type"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            f"Dataset missing columns: {required_columns - set(df.columns)}"
        )

    print("\nDataset source distribution:")
    print(df.groupby(["source", "label_type"]).size())

    print("Extracting URL features...")

    features = []

    for url in df["url"]:
        features.append(extract_url_features(url))

    X = pd.DataFrame(features)
    y = df["label"]

    if not set(y.unique()).issubset({0, 1}):
        raise ValueError("Labels must be 0 or 1.")

    if y.nunique() < 2:
        raise ValueError("Dataset must contain both classes.")

    print("Splitting dataset...")

    groups = df["url"].apply(get_registered_domain)
    print("\nUnique registered domains:", groups.nunique())
    print("Duplicate domain records:", groups.duplicated().sum())

    if groups.eq("").any():
        raise ValueError("Some URLs have no valid registered domain.")

    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=42
    )

    train_indices, test_indices = next(
        splitter.split(X, y, groups=groups)
    )

    X_train, X_test = X.iloc[train_indices], X.iloc[test_indices]
    y_train, y_test = y.iloc[train_indices], y.iloc[test_indices]
    if y_train.nunique() < 2 or y_test.nunique() < 2:
     raise ValueError(
        "Both training and testing sets must contain phishing "
        "and legitimate samples."
    )

    assert set(groups.iloc[train_indices]).isdisjoint(
        set(groups.iloc[test_indices])
    )
    print("\nTraining class distribution:")
    print(y_train.value_counts().sort_index())

    print("\nTesting class distribution:")
    print(y_test.value_counts().sort_index())

    print("Training Random Forest model...")

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced"
    )

    model.fit(X_train, y_train)
    print("\nTraining samples:", len(X_train))
    print("Testing samples:", len(X_test))

    print("\nClass distribution in test set:")
    print(y_test.value_counts().sort_index())

    predictions = model.predict(X_test)
    accuracy = accuracy_score(y_test, predictions)

    precision = precision_score(
        y_test, predictions, zero_division=0
    )

    recall = recall_score(
        y_test, predictions, zero_division=0
    )

    f1 = f1_score(
        y_test, predictions, zero_division=0
    )
    cm = confusion_matrix(y_test, predictions)

    model_path = BASE_DIR / "training" / "phishguard_model.joblib"
    metadata_path = BASE_DIR / "training" / "model_metadata.json"

    joblib.dump(model, model_path)
    metadata = {
        "model_name": "PhishGuard AI URL Classifier",
        "version": "0.1.0",
        "algorithm": "RandomForestClassifier",
        "framework": "scikit-learn",
        "status": "experimental_baseline",
        "features": X.columns.tolist(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "total_records": len(df),
            "phishing_records": int((y == 1).sum()),
            "legitimate_reference_records": int((y == 0).sum()),
            "unique_registered_domains": int(groups.nunique())
        },
        "evaluation": {
            "split_strategy": "GroupShuffleSplit",
            "training_samples": len(X_train),
            "testing_samples": len(X_test),
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1_score": float(f1),
"confusion_matrix": cm.tolist(),
"classification_labels": {
    "0": "legitimate",
    "1": "phishing"
},
"independently_validated": False
        },
        "limitations": [
            "Dataset source bias",
            "Small evaluation dataset",
            "Tranco records are unverified reference candidates",
            "Not validated for real-world detection"
        ]
    }

    with open(metadata_path, "w", encoding="utf-8") as metadata_file:
        json.dump(metadata, metadata_file, indent=4)

    print(f"\nModel saved to: {model_path}")
    print(f"Model metadata saved to: {metadata_path}")

    print("\nModel Evaluation")
    print("----------------")

    print("Accuracy:", accuracy_score(y_test, predictions))

    print("\nClassification Report:")
    print(classification_report(y_test, predictions))

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))


if __name__ == "__main__":
    train_model()