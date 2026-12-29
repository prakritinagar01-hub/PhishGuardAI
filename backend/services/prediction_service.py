
import joblib
import pandas as pd

from pathlib import Path
from ml.features.url_features import extract_url_features


MODEL_PATH = (
    Path(__file__).resolve().parents[2]
    / "ml"
    / "training"
    / "phishguard_hybrid_model.joblib"
)


model = joblib.load(MODEL_PATH)


def generate_explanations(features):

    explanations = []

    checks = {
        "has_ip_address": "The URL uses an IP address instead of a domain name.",
        "has_punycode": "The domain contains encoded characters that may imitate another website.",
        "suspicious_tld": "The URL uses a potentially suspicious top-level domain.",
        "has_at_symbol": "The URL contains an @ symbol, which can hide the actual destination.",
        "has_shortener": "The URL uses a URL shortening service.",
    }

    for feature, message in checks.items():
        if features.get(feature) == 1:
            explanations.append(message)

    if features.get("has_https") == 0:
        explanations.append(
            "The URL does not use HTTPS encryption."
        )

    if features.get("brand_lookalike_count", 0) > 0:
        explanations.append(
            "The domain contains characters or patterns that may imitate a trusted brand."
        )

    if features.get("suspicious_word_count", 0) > 0:
        explanations.append(
            "The URL contains words commonly associated with suspicious links."
        )

    return explanations


def predict_url(url: str):

    features = extract_url_features(url)
    explanations = generate_explanations(features)

    # Hybrid model requires original URL + numerical features
    feature_data = pd.DataFrame([
        {
            "url": url,
            **features
        }
    ])

    prediction = int(model.predict(feature_data)[0])

    probabilities = model.predict_proba(feature_data)[0]

    phishing_probability = float(
        probabilities[list(model.classes_).index(1)]
    )

    return {
        "url": url,
        "prediction": prediction,
        "verdict": (
            "phishing" if prediction == 1 else "legitimate"
        ),
        "phishing_probability": round(
            phishing_probability * 100, 2
        ),
        "explanations": explanations
    }
