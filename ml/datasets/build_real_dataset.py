
import pandas as pd
from pathlib import Path
from urllib.parse import urlparse
from datetime import datetime, timezone

BASE_DIR = Path(__file__).parent

PHISHING_FILE = BASE_DIR / "openphish_feed.txt"
TRANCO_FILE = BASE_DIR / "tranco_data" / "top-1m.csv"
OUTPUT_FILE = BASE_DIR / "real_urls.csv"


def normalize_domain(url):
    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        return (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def build_dataset():
    if not PHISHING_FILE.exists():
        raise FileNotFoundError(PHISHING_FILE)

    if not TRANCO_FILE.exists():
        raise FileNotFoundError(TRANCO_FILE)

    # Load phishing feed
    phishing_urls = [
        line.strip()
        for line in PHISHING_FILE.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]

    phishing_domains = {
        normalize_domain(url)
        for url in phishing_urls
    }

    phishing_domains.discard("")

    # Load Tranco reference domains
    tranco = pd.read_csv(
        TRANCO_FILE,
        header=None,
        names=["rank", "domain"],
        nrows=50000
    )

    tranco["domain"] = tranco["domain"].astype(str).str.lower().str.strip()

    # Exclude domains appearing in phishing feed
    reference_domains = tranco[
        ~tranco["domain"].isin(phishing_domains)
    ]["domain"].drop_duplicates()

    # Use domain homepage URLs as reference candidates
    legitimate_urls = [
        "https://" + domain
        for domain in reference_domains
    ]

    phishing_data = pd.DataFrame({
    "url": phishing_urls,
    "label": 1,
    "source": "OpenPhish",
    "label_type": "phishing_feed"
})

    legitimate_data = pd.DataFrame({
    "url": legitimate_urls,
    "label": 0,
    "source": "Tranco",
    "label_type": "unverified_reference"
})
    # Balance the dataset for an initial baseline experiment
    legitimate_data = legitimate_data.sample(
        n=min(len(legitimate_data), len(phishing_data)),
        random_state=42
    )

    dataset = pd.concat(
        [phishing_data, legitimate_data],
        ignore_index=True
    )

    dataset = dataset.drop_duplicates(subset=["url"])
    dataset = dataset.sample(frac=1, random_state=42).reset_index(drop=True)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(OUTPUT_FILE, index=False)

    print("\nDataset source distribution:")
    print(dataset.groupby(["source", "label_type"]).size())
    print("\nDataset created successfully!")
    print("Downloaded at (UTC):", datetime.now(timezone.utc).isoformat())
    print("Phishing URLs:", (dataset["label"] == 1).sum())
    print("Legitimate reference candidates:", (dataset["label"] == 0).sum())
    print("Total records:", len(dataset))
    print("Saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    build_dataset()
