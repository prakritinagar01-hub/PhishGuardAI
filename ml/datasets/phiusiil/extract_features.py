import pandas as pd

from pathlib import Path
from ml.features.url_features import extract_url_features


DATA_DIR = Path(__file__).parent

INPUT_FILE = DATA_DIR / "phishguard_urls.csv"
OUTPUT_FILE = DATA_DIR / "phishguard_features.csv"

print("Loading dataset...")

df = pd.read_csv(INPUT_FILE)

records = []
invalid = 0

print("Extracting URL features...")

for index, row in df.iterrows():
    try:
        features = extract_url_features(row["URL"])

        records.append({
    "url": row["URL"],
    **features,
    "label": int(row["label"])
})

    except ValueError:
        invalid += 1

    if (index + 1) % 10000 == 0:
        print(f"Processed: {index + 1}/{len(df)}")

result = pd.DataFrame(records)

result.to_csv(OUTPUT_FILE, index=False)

print("\nFeature extraction complete!")
print("Valid records:", len(result))
print("Invalid records:", invalid)
print("Feature columns:", len(result.columns) - 1)
print("Saved to:", OUTPUT_FILE)