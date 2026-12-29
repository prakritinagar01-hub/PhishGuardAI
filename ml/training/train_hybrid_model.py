
import json
import joblib
import pandas as pd

from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


BASE_DIR = Path(__file__).resolve().parents[1]

DATASET_PATH = (
    BASE_DIR / "datasets" / "phiusiil" / "phishguard_features.csv"
)

MODEL_PATH = BASE_DIR / "training" / "phishguard_hybrid_model.joblib"

METADATA_PATH = (
    BASE_DIR / "training" / "hybrid_model_metadata.json"
)


NUMERIC_FEATURES = [
    "url_length",
    "url_entropy",
    "domain_length",
    "subdomain_count",
    "path_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "has_at_symbol",
    "encoded_char_count",
    "has_punycode",
    "suspicious_tld",
    "question_mark_count",
    "equal_count",
    "digit_count",
    "has_ip_address",
    "has_https",
    "has_shortener",
    "brand_lookalike_count",
    "suspicious_word_count",
]


def get_hostname(url):
    return (urlparse(url).hostname or "").lower().rstrip(".")


def train_model():

    print("Loading dataset...")

    df = pd.read_csv(DATASET_PATH)

    required_columns = {"url", "label", *NUMERIC_FEATURES}

    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            f"Dataset missing columns: {missing_columns}"
        )

    df = df.dropna(subset=["url", "label", *NUMERIC_FEATURES])
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    df["label"] = df["label"].astype(int)

    if not set(df["label"].unique()).issubset({0, 1}):
        raise ValueError("Labels must be 0 or 1.")

    if df["label"].nunique() != 2:
        raise ValueError("Dataset must contain both classes.")

    df["hostname"] = df["url"].apply(get_hostname)

    df = df[df["hostname"] != ""].reset_index(drop=True)

    X = df[["url"] + NUMERIC_FEATURES]
    y = df["label"]
    groups = df["hostname"]

    print("Total records:", len(df))
    print("\nClass distribution:")
    print(y.value_counts().sort_index())

    print("\nSplitting by hostname...")

    splitter = GroupShuffleSplit(
        n_splits=10,
        test_size=0.20,
        random_state=42
    )

    train_indices = None
    test_indices = None

    for train_idx, test_idx in splitter.split(X, y, groups):
        if (
            y.iloc[train_idx].nunique() == 2
            and y.iloc[test_idx].nunique() == 2
        ):
            train_indices = train_idx
            test_indices = test_idx
            break

    if train_indices is None:
        raise ValueError(
            "Could not create a valid grouped split containing both classes."
        )

    X_train = X.iloc[train_indices]
    X_test = X.iloc[test_indices]

    y_train = y.iloc[train_indices]
    y_test = y.iloc[test_indices]

    train_hosts = set(groups.iloc[train_indices])
    test_hosts = set(groups.iloc[test_indices])

    assert train_hosts.isdisjoint(test_hosts)

    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))
    print("Shared hostnames:", len(train_hosts & test_hosts))

    transformers = ColumnTransformer(
        transformers=[
            (
                "url_char_tfidf",
                TfidfVectorizer(
                    analyzer="char",
                    ngram_range=(3, 5),
                    min_df=2,
                    max_features=100000,
                    sublinear_tf=True
                ),
                "url"
            ),
            (
                "numeric",
                StandardScaler(),
                NUMERIC_FEATURES
            )
        ]
    )

    model = Pipeline(
        steps=[
            ("features", transformers),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=42
                )
            )
        ]
    )

    print("\nTraining hybrid model...")
    model.fit(X_train, y_train)

    print("\nEvaluating model...")

    predictions = model.predict(X_test)
        # Identify phishing URLs incorrectly predicted as legitimate
    false_negatives = X_test.loc[
        (y_test == 1) & (predictions == 0),
        ["url"]
    ].copy()

    false_negatives["actual_label"] = 1
    false_negatives["predicted_label"] = 0
    false_negatives["predicted_phishing_probability"] = (
        model.predict_proba(
            X_test.loc[false_negatives.index]
        )[:, list(model.classes_).index(1)] * 100
    )

    false_negative_path = (
        BASE_DIR / "evaluation" / "false_negatives.csv"
    )

    false_negative_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    false_negatives.to_csv(
        false_negative_path,
        index=False
    )

    print("False negatives:", len(false_negatives))
    print("False-negative audit saved:", false_negative_path)
        # Identify legitimate URLs incorrectly predicted as phishing
    false_positives = X_test.loc[
        (y_test == 0) & (predictions == 1),
        ["url"]
    ].copy()

    false_positives["actual_label"] = 0
    false_positives["predicted_label"] = 1
    false_positives["predicted_phishing_probability"] = (
        model.predict_proba(
            X_test.loc[false_positives.index]
        )[:, list(model.classes_).index(1)] * 100
    )

    false_positive_path = (
        BASE_DIR / "evaluation" / "false_positives.csv"
    )

    false_positives.to_csv(
        false_positive_path,
        index=False
    )

    print("False positives:", len(false_positives))
    print("False-positive audit saved:", false_positive_path)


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

    cm = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    )

    metadata = {
        "model_name": "PhishGuard AI Hybrid URL Classifier",
        "version": "0.2.0",
        "algorithm": "Character TF-IDF + Logistic Regression",
        "status": "experimental",
        "features": NUMERIC_FEATURES,
        "text_features": {
            "analyzer": "char",
            "ngram_range": [3, 5],
            "max_features": 100000
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "total_records": len(df),
            "legitimate_records": int((y == 0).sum()),
            "phishing_records": int((y == 1).sum())
        },
        "evaluation": {
            "split_strategy": "GroupShuffleSplit by hostname",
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
            "Dataset labels may contain noise",
            "Evaluation uses a single grouped holdout split",
            "Hostname grouping does not guarantee independence "
            "between related domains",
            "Real-world performance is not independently validated"
        ]
    }

    joblib.dump(model, MODEL_PATH)

    with open(METADATA_PATH, "w", encoding="utf-8") as file:
        json.dump(metadata, file, indent=4)

    print("\nModel saved:", MODEL_PATH)
    print("Metadata saved:", METADATA_PATH)

    print("\nMODEL EVALUATION")
    print("----------------")
    print("Accuracy:", round(accuracy, 4))
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1 Score:", round(f1, 4))

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Legitimate", "Phishing"],
            zero_division=0
        )
    )

    print("\nConfusion Matrix:")
    print(cm)


if __name__ == "__main__":
    train_model()
